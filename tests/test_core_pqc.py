from __future__ import annotations

import os
import random
import time

import pytest

import synth
from crypto_finder.core import pqc
from crypto_finder.core.catalog import serialize, TableSpec
from crypto_finder.core.errors import ScanCancelled
from crypto_finder.core.families import Level
from crypto_finder.core.inventory import build_inventory
from crypto_finder.core.pqc import PqcBudget, PqcHit, PqcUsage, build_sets, pqc_tables, scan_window
from crypto_finder.core.scan import ScanBudget, scan_bytes, select_pqc


def _bytes(table, order):
    return serialize(TableSpec(table.name, table.family, table.values, table.width, table.signed), order)


def _embed(data: bytes, seed: int = 1, size: int = 0x6000, offset: int = 0x800) -> bytes:
    buf = synth.filler(random.Random(seed), size)
    buf[offset:offset + len(data)] = data
    return bytes(buf)


@pytest.mark.parametrize("table", pqc_tables(), ids=lambda t: f"{t.name}-w{t.width}")
@pytest.mark.parametrize("order", ["le", "be"])
def test_ordered_and_shuffled_tables_are_found(catalog, table, order):
    raw = _bytes(table, order)
    result = scan_bytes(_embed(raw), catalog)
    assert any(h.address == 0x800 and h.complete for h in result.hits)  # the exact catalog pattern
    assert [(h.address, h.table, h.representation, h.width, h.byte_order, h.ordered) for h in result.pqc] == \
        [(0x800, table.table, table.representation, table.width, order, True)]
    shuffled = synth.shuffled_blocks(raw, table.width, random.Random(len(raw)))
    result = scan_bytes(_embed(shuffled, seed=2), catalog)
    assert not result.hits
    (hit,) = result.pqc
    assert hit.address == 0x800 and hit.coverage >= 0.9 and not hit.ordered and hit.scheme == table.family
    assert hit.representation == table.representation and hit.name == table.name and hit.length == len(raw)


def test_reference_style_zetas_with_a_zero_first_entry(catalog):
    """pq-crystals ref/ntt.c stores zetas[0] = 0; no NTT reads that element, so the table is the canonical one."""
    table = next(t for t in pqc_tables() if t.name == "MLDSA_ZETAS_MONT_SIGNED")
    values = (0,) + table.values[1:]
    raw = serialize(TableSpec("R", "mldsa", values, 4, True), "le")
    result = scan_bytes(_embed(raw), catalog)
    (hit,) = result.pqc
    assert hit.address == 0x800 and 0.99 < hit.coverage < 1 and hit.ordered
    exact = [h for h in result.hits if h.address == 0x800 and h.complete]
    assert [catalog.patterns[h.pid].name for h in exact] == ["MLDSA_ZETAS_MONT_SIGNED"]
    (record,) = build_inventory(catalog, result.hits, result.pqc).tables
    assert record.level == Level.HIGH and record.complete and record.name == "MLDSA_ZETAS_MONT_SIGNED"


@pytest.mark.parametrize("name", ["MLKEM_ZETAS_MONT_SIGNED", "MLKEM_ZETAS_INV", "MLDSA_ZETAS_INV_MONT"])
def test_the_element_no_ntt_reads_is_a_wildcard(catalog, name):
    """zetas[0] (and the last element of an inverse table) may hold anything; the rest must be in order."""
    table = next(t for t in pqc_tables() if t.name == name and t.width == (2 if "MLKEM" in name else 4))
    wild = len(table.values) - 1 if "INV" in name else 0
    values = list(table.values)
    values[wild] = 7  # neither the canonical value nor 0
    raw = serialize(TableSpec("R", table.family, tuple(values), table.width, True), "le")
    (hit,) = scan_bytes(_embed(raw), catalog).pqc
    assert hit.ordered and hit.address == 0x800
    values[wild + (1 if wild == 0 else -1)] = 9  # a second wrong element is not ignored
    raw = serialize(TableSpec("R", table.family, tuple(values), table.width, True), "le")
    assert not any(h.ordered for h in scan_bytes(_embed(raw), catalog).pqc)


def test_text_zero_runs_and_small_integers_are_rejected(catalog):
    text = ("The quick brown fox jumps over the lazy dog. " * 400).encode("utf-16-le")
    rng = random.Random(5)
    small = b"".join(rng.randrange(3329).to_bytes(2, "little") for _ in range(8000))
    wide = b"".join(rng.randrange(8380417).to_bytes(4, "little") for _ in range(4000))
    for data in (text, bytes(0x20000), small, wide, b"\xff" * 0x8000):
        assert not scan_bytes(data, catalog).pqc


def test_run_caps_and_cancellation(catalog):
    sets = catalog.pqc_sets
    table = next(t for t in pqc_tables() if t.name == "MLKEM_ZETAS")
    raw = _bytes(table, "le")
    data = (bytes(64) + raw + b"\xff\x7f" * 8) * 3
    found, limits = scan_window(data, len(data), sets, PqcBudget(max_runs=1))
    assert len(found) == 1 and limits and limits[0].name == "pqc-runs"
    found, limits = scan_window(bytes(64) + raw, 64 + len(raw), sets, PqcBudget(max_run_elements=100))
    assert not found and "pqc-run-elements" in [l.name for l in limits]
    with pytest.raises(ScanCancelled):
        scan_window(data, len(data), sets, should_cancel=lambda: True)
    polls = []
    with pytest.raises(ScanCancelled):  # also between the chunks of one long run
        scan_window(data, len(data), sets, should_cancel=lambda: polls.append(1) or len(polls) > 1)
    found, _limits = scan_window(raw, 0, sets)
    assert not found  # nothing starts in the accepted part


def test_region_scan_limits_and_overlap_selection(catalog):
    table = next(t for t in pqc_tables() if t.name == "MLKEM_ZETAS_MONT_SIGNED")
    raw = _bytes(table, "le")
    data = _embed(raw * 2, size=0x4000)
    result = scan_bytes(data, catalog, budget=ScanBudget(window=0x900, sub_block=0x400))
    assert [h.address for h in result.pqc] == [0x800, 0x800 + len(raw)]
    hits = [PqcHit(0, None, "raw", "mlkem", "zetas", "plain", 2, "le", 128, 128, 1.0, False, "A"),
            PqcHit(10, None, "raw", "mlkem", "zetas", "plain", 2, "le", 128, 120, 0.94, False, "B"),
            PqcHit(400, None, "raw", "mlkem", "zetas", "plain", 2, "le", 128, 120, 0.94, False, "C")]
    assert [h.name for h in select_pqc(hits)] == ["A", "C"]
    result = scan_bytes(data, catalog)  # the default 1 MiB window: both copies lie in one chunk of one window
    assert [h.address for h in result.pqc] == [0x800, 0x800 + len(raw)]


def _implausible(size: int) -> bytearray:
    """Filler whose 16- and 32-bit elements have a top byte no root table has, so it never joins a run."""
    return bytearray(b"\x00\x40" * (size // 2))


def test_nearby_copies_of_one_table_are_all_found(catalog):
    """Two reordered copies, and a reordered copy followed by the canonical one, in one chunk of one window."""
    table = next(t for t in pqc_tables() if t.name == "MLKEM_ZETAS_MONT_SIGNED" and t.width == 2)
    raw = _bytes(table, "le")
    first = synth.shuffled_blocks(raw, 2, random.Random(1))
    second = synth.shuffled_blocks(raw, 2, random.Random(2))
    buf = _implausible(0x800)
    buf[0x80:0x80 + len(first)] = first
    buf[0x180:0x180 + len(second)] = second
    result = scan_bytes(bytes(buf), catalog)
    assert [(h.address, h.ordered, h.coverage) for h in result.pqc] == [(0x80, False, 1.0), (0x180, False, 1.0)]
    values = list(table.values)
    values[0] = 7  # zetas[0] is never read, so the canonical copy may hold anything there
    canonical = serialize(TableSpec("R", table.family, tuple(values), 2, True), "le")
    buf = _implausible(0x1000)
    buf[0x800:0x800 + len(first)] = first
    buf[0x900:0x900 + len(canonical)] = canonical
    result = scan_bytes(bytes(buf), catalog)
    assert not result.hits  # the changed first element hides the exact pattern
    assert [(h.address, h.ordered, h.coverage) for h in result.pqc] == [(0x800, False, 1.0), (0x900, True, 0.9922)]
    many = b"".join(synth.shuffled_blocks(raw, 2, random.Random(seed)) for seed in range(16))  # 16 copies, one chunk
    buf = _implausible(0x4000)
    buf[0x100:0x100 + len(many)] = many
    usage = PqcUsage()
    found, limits = scan_window(bytes(buf), len(buf), catalog.pqc_sets, usage=usage)
    assert [offset for offset, *_rest in found] == [0x100 + i * len(raw) for i in range(16)] and not limits
    assert 0 < usage.work < PqcBudget().max_work
    polls = []
    with pytest.raises(ScanCancelled):  # also between the passes over one chunk (after the alignment and chunk checks)
        scan_window(bytes(buf), len(buf), catalog.pqc_sets, should_cancel=lambda: polls.append(1) or len(polls) > 2)
    assert len(polls) == 3


def test_a_copy_in_the_accepted_part_is_kept_when_a_better_one_starts_after_it(catalog):
    """The best window of a chunk belongs to the next window of the region; a weaker copy before it belongs here."""
    target = next(s for s in catalog.pqc_sets if s.table.name == "MLKEM_ZETAS_MONT_SIGNED" and s.table.width == 2)
    rng = random.Random(6)
    weak = list(target.ordered)
    rng.shuffle(weak)
    junk = [v for v in range(1, 3329) if v not in target.members][:6]  # plausible elements that are no root
    for index, value in zip(range(0, 128, 21), junk):
        weak[index] = value  # 122 of the 128 roots: above the 90% the search needs
    strong = list(target.ordered)
    rng.shuffle(strong)
    data = b"".join(v.to_bytes(2, "little") for v in weak + strong) + bytes(_implausible(64))
    found, limits = scan_window(data, 2 * len(weak), catalog.pqc_sets)  # the strong copy starts at accept_end
    assert [(offset, s.table.name, covered, ordered) for offset, s, _order, covered, _n, ordered in found] == [
        (0, "MLKEM_ZETAS_MONT_SIGNED", 122, False)] and not limits


def _reference_best_window(values, target):
    """The straightforward sliding window over every element (the first window with the most distinct roots)."""
    best, best_at = 0, 0
    for start in range(0, len(values) - target.length + 1):
        covered = len(target.members.intersection(values[start:start + target.length]))
        if covered > best:
            best, best_at = covered, start
    return best, best_at


def test_the_root_position_window_equals_the_full_sliding_window(catalog):
    rng = random.Random(11)
    targets = [s for s in catalog.pqc_sets if s.table.width == 2][:6]
    for _ in range(150):
        target = rng.choice(targets)
        pool = list(target.members) + [rng.randrange(1 << 16) for _ in range(40)]
        values = [rng.choice(pool) if rng.random() < rng.choice((0.05, 0.5, 0.95)) else rng.randrange(1 << 16)
                  for _ in range(rng.randrange(0, 600))]
        covered, at, work = pqc._best_window(values, target)
        assert (covered, at) == _reference_best_window(values, target)
        assert work == sum(v in target.members for v in values) if len(values) >= target.length else work == 0


def test_runs_of_one_repeated_element_cost_no_work(catalog):
    for data in (bytes(0x40000), b"\xff" * 0x40000, b"\x01\x00" * 0x20000):
        usage = PqcUsage()
        found, limits = scan_window(data, len(data), catalog.pqc_sets, usage=usage)
        assert not found and not limits and usage.work == 0 and usage.runs == 0


def test_shared_usage_caps_stop_the_search(catalog):
    table = next(t for t in pqc_tables() if t.name == "MLKEM_ZETAS")
    raw = _bytes(table, "le")
    shuffled = synth.shuffled_blocks(raw, 2, random.Random(1))
    data = _embed(shuffled * 40, size=0x4000)  # several 4096-element chunks, so several window counts
    usage = PqcUsage()
    found, limits = scan_window(data, len(data), catalog.pqc_sets, PqcBudget(max_work=100), usage)
    assert [l.name for l in limits] == ["pqc-work"] and usage.stopped and len(found) == 1
    assert scan_window(data, len(data), catalog.pqc_sets, usage=usage) == ([], [])  # later windows do nothing
    result = scan_bytes(data, catalog, budget=ScanBudget(pqc=PqcBudget(max_hits=1)))
    assert len(result.pqc) == 1 and "pqc-hits" in [l.name for l in result.limits]


def _dense_tables(size: int, seed: int, spoil: float = 0.0) -> bytes:
    """Hostile input: shuffled 16-bit ML-KEM tables packed back to back.

    ``spoil`` of the elements are replaced by small numbers that are no root:
    the runs stay plausible and every chunk passes the gate, but no window
    holds 90% of a table, so no hit cap ever stops the search.
    """
    rng = random.Random(seed)
    tables = [t for t in pqc_tables() if t.width == 2]
    roots = {v & 0xFFFF for t in tables for v in t.values}
    fillers = [v for v in range(3329) if v not in roots]
    out = bytearray()
    while len(out) < size:
        values = [v & 0xFFFF for v in rng.choice(tables).values]
        rng.shuffle(values)
        values = [rng.choice(fillers) if rng.random() < spoil else v for v in values]
        out += b"".join(v.to_bytes(2, "little") for v in values)
    return bytes(out[:size])


@pytest.mark.parametrize("spoil, limit, work", [(0.0, "pqc-hits", PqcBudget().max_work), (0.5, "pqc-work", 1 << 21)])
def test_dense_hostile_tables_are_capped_in_time(catalog, spoil, limit, work):
    """4 MiB of packed reordered tables once took minutes in quadratic, uncancellable selection; now a cap stops it
    (the hit cap for complete copies, the work cap for copies that never reach 90%)."""
    data = _dense_tables(4 << 20, 3, spoil)
    # CPU-time algorithmic-regression guard, not a benchmark: process_time ignores other processes' load.
    started = time.process_time()
    result = scan_bytes(data, catalog, budget=ScanBudget(pqc=PqcBudget(max_work=work)))
    inventory = build_inventory(catalog, result.hits, result.pqc)
    elapsed = time.process_time() - started
    assert limit in [l.name for l in result.limits] and len(result.pqc) <= PqcBudget().max_hits
    assert len(inventory.tables) <= PqcBudget().max_hits + len(result.hits)
    if os.environ.get("CRYPTO_FINDER_PERF"):
        assert elapsed < 60, f"{elapsed:.1f} s"


def test_select_pqc_is_fast_on_many_hits():
    rng = random.Random(2)
    hits = [PqcHit(rng.randrange(1 << 30), None, "raw", "mlkem", "zetas", "plain", 2, "le", 128, 120,
                   round(rng.uniform(0.9, 1.0), 4), rng.random() < 0.5, "X") for _ in range(50_000)]
    # CPU-time algorithmic-regression guard, not a benchmark: process_time ignores other processes' load.
    started = time.process_time()
    chosen = select_pqc(hits)
    if os.environ.get("CRYPTO_FINDER_PERF"):
        assert time.process_time() - started < 10
    ends = [(h.address, h.address + h.length) for h in chosen]
    assert all(a_end <= b_start for (_a, a_end), (b_start, _b) in zip(ends, ends[1:]))
    with pytest.raises(ScanCancelled):
        select_pqc(hits, should_cancel=lambda: True)


def test_representations_and_inverse_tables():
    zetas = pqc.mlkem_zetas()
    assert pqc.represent(zetas, 3329, "signed", 16)[3] == 3289 - 3329
    assert pqc.represent(zetas, 3329, "mont", 16)[0] == (1 << 16) % 3329
    inverse = pqc.inverse_table(zetas, 3329)
    assert inverse[-1] == 3328 and inverse[0] == (-zetas[127]) % 3329
    with pytest.raises(ValueError):
        pqc.represent(zetas, 3329, "other", 16)
    sets = build_sets(pqc_tables())
    assert all(s.need == -(-9 * len(s.members) // 10) for s in sets)
    names = {t.name for t in pqc_tables()}
    assert {"MLKEM_ZETAS", "MLKEM_GAMMAS_MONT_SIGNED_32", "MLDSA_ZETAS_INV_MONT"} <= names
