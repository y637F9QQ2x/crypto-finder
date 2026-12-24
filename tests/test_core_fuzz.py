"""Seeded mutation fuzzing: malformed input only ever raises ParseError, results keep their invariants, nothing hangs."""

from __future__ import annotations

import copy
import os
import random
import time

import synth
from crypto_finder.core.bytesrc import Region, clip_regions, merge_regions
from crypto_finder.core.catalog import TableSpec, serialize, sha_constants
from crypto_finder.core.cbom import cbom
from crypto_finder.core.code import FunctionFacts, score_function
from crypto_finder.core.errors import ParseError
from crypto_finder.core.families import Level
from crypto_finder.core.inventory import NameTable, TypeTable, annotation_plan, build_inventory
from crypto_finder.core.options import ScanOptions, options_from_values
from crypto_finder.core.pqc import PqcBudget, PqcHit, pqc_tables, scan_window
from crypto_finder.core.report import markdown_report, plaintext_report, report_json
from crypto_finder.core.scan import ScanBudget, TableHit, scan_bytes
from crypto_finder.core.state import Applied, State

ITERATIONS = 2500
#: Generous CPU-time bound per iteration, checked only when CRYPTO_FINDER_PERF is set (see _timed): a CPU-time
#: algorithmic-regression guard, not a benchmark (process_time ignores other processes' load). By default no time
#: is compared; what keeps a hostile input from hanging is the core's per-input work caps, which the tests assert
#: functionally (bounded results, the limits they report, ParseError), never with a clock.
PER_ITERATION = 2.0
INTERESTING = (0, 1, 2, 3, 4, 7, 8, 64, 127, 128, 255, 256, 4096, 65535, 1 << 31, 1 << 32, (1 << 63) - 1, 1 << 64,
               -1, -(1 << 63), 1.0, 2.0, 4.0, 8.0, -0.0, float("nan"), float("inf"), float("-inf"))


def mutate(rng: random.Random, data: bytes, specials: bytes = b"") -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        if not buf:
            buf += bytes([rng.randrange(256)])
        position = rng.randrange(len(buf))
        choice = rng.random()
        if choice < 0.3:
            buf[position] ^= 1 << rng.randrange(8)
        elif choice < 0.5:
            buf[position] = rng.choice(b"\x00\xff" + specials) if specials else rng.choice((0, 0xFF, rng.randrange(256)))
        elif choice < 0.65:
            del buf[position:position + rng.randint(1, 64)]
        elif choice < 0.8:
            buf[position:position] = rng.randbytes(rng.randint(1, 64))
        elif choice < 0.9:
            del buf[rng.randrange(len(buf)):]
        else:
            start = rng.randrange(len(buf))
            buf[start:start] = bytes(buf[start:start + rng.randint(1, 256)])  # duplicated run
    return bytes(buf)


def _timed(function, *args, **kwargs):
    started = time.process_time()
    result = function(*args, **kwargs)
    if os.environ.get("CRYPTO_FINDER_PERF"):
        assert time.process_time() - started < PER_ITERATION, "an iteration took too much CPU time"
    return result


def test_fuzz_table_scan(catalog):
    rng = random.Random(0xC0FFEE)
    names = [("AES_TE0", "le"), ("SHA256_K", "be"), ("CRC32_TABLE", "le"), ("MD4_IV", "le"), ("DES_S1", "u8"),
             ("KECCAK_RC", "hl_le"), ("P256_GX", "w4_ms_le"), ("BLAKE2S_SIGMA", "u8")]
    seeds = []
    for name, layout in names:
        item = synth.pattern(catalog, name, layout)
        decoy = synth.flipped(item.data, item.anchor_off)
        seeds.append(rng.randbytes(64) + item.data + rng.randbytes(32) + decoy[:200] + item.data[:item.min_bytes])
    anchors = b"".join(synth.pattern(catalog, n, l).anchor for n, l in names)
    budget = ScanBudget(window=4096, sub_block=1024)
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds), anchors)
        result = _timed(scan_bytes, data, catalog, 0x1000, budget, pqc=False)
        seen = set()
        for hit in result.hits:
            pattern = catalog.patterns[hit.pid]
            assert 0x1000 <= hit.address and hit.address + hit.matched_bytes <= 0x1000 + len(data)
            assert pattern.min_bytes <= hit.matched_bytes <= pattern.length
            assert data[hit.address - 0x1000:hit.address - 0x1000 + hit.matched_bytes] == pattern.data[:hit.matched_bytes]
            assert (hit.pid, hit.address) not in seen
            seen.add((hit.pid, hit.address))
        assert result.bytes_scanned == len(data)


def test_fuzz_pqc_multiset_scan(catalog):
    rng = random.Random(0xFEED)
    tables = [t for t in pqc_tables() if t.representation in ("plain", "mont_signed")]
    seeds = []
    for table in tables[:6]:
        size = table.width
        raw = b"".join((v & ((1 << (8 * size)) - 1)).to_bytes(size, "little") for v in table.values)
        seeds.append(rng.randbytes(16) + synth.shuffled_blocks(raw, size, rng) + bytes(64))
    budget = PqcBudget(max_runs=16, max_run_elements=4096)
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds))
        found, _limits = _timed(scan_window, data, len(data), catalog.pqc_sets, budget)
        for offset, target, order, covered, elements, ordered in found:
            assert 0 <= offset < len(data) and order in ("le", "be") and covered <= len(target.members)
            assert covered >= target.need and elements == target.length and isinstance(ordered, bool)


def _state_doc():
    applied = Applied(((0x1000, "AES_TE0"),), ((0x1000, "uint32_t[0x100]"),), (0x1000,), (0x2000,), (0x1000,))
    return State(0x400000, applied, ((0x2000, ((0x5A827999, 4, "SHA1_K0"),)),),
                 {"format": "crypto-finder-report", "tables": [{"address": "0x1000", "name": "AES_TE0"}]}).to_json()


def _mutate_tree(rng: random.Random, node, depth: int = 0):
    if isinstance(node, dict) and node:
        key = rng.choice(list(node))
        action = rng.random()
        if action < 0.2:
            del node[key]
        elif action < 0.5:
            node[key] = _junk(rng, depth)
        else:
            _mutate_tree(rng, node[key], depth + 1)
    elif isinstance(node, list) and node:
        index = rng.randrange(len(node))
        action = rng.random()
        if action < 0.2:
            del node[index]
        elif action < 0.4:
            # Inflated lists, now and then past the caps loading enforces (MAX_ENTRIES, MAX_RENDER_*).
            node.extend([node[index]] * rng.choice((1, 10, 1000, 4097) if rng.random() < 0.97 else (100_001, 200_001)))
        elif action < 0.6:
            node[index] = _junk(rng, depth)
        else:
            _mutate_tree(rng, node[index], depth + 1)


def _junk(rng: random.Random, depth: int):
    choice = rng.randrange(10)
    if choice == 0:
        return rng.choice(INTERESTING)
    if choice == 1:
        return "0x" + "f" * rng.randint(0, 40)
    if choice == 2:
        return "".join(chr(rng.randrange(0x110000)) for _ in range(rng.randint(0, 300))).encode(
            "utf-8", "surrogatepass").decode("utf-8", "replace")
    if choice == 3:
        return None
    if choice == 4:
        return [] if depth > 3 else [_junk(rng, depth + 1)]
    if choice == 5:
        nested: dict = {}
        node = nested
        for _ in range(rng.choice((1, 10, 80))):
            node["x"] = {}
            node = node["x"]
        return nested
    if choice == 6:
        return rng.random()
    if choice == 7:
        return True
    if choice == 8:
        return "x" * rng.choice((0, 128, 129, 5000))
    return {"k": rng.randrange(1 << 70)}


def test_fuzz_state_from_json():
    rng = random.Random(0xBEEF)
    base = _state_doc()
    accepted = 0
    for _ in range(ITERATIONS):
        doc = copy.deepcopy(base)
        for _round in range(rng.randint(1, 4)):
            _mutate_tree(rng, doc)
        try:
            state = _timed(State.from_json, doc)
        except ParseError:
            continue
        accepted += 1
        assert State.from_json(state.to_json()).applied == state.applied
        moved = state.rebased(rng.choice((0, 1, -1, 1 << 40)))
        assert State.from_json(moved.bounded().to_json()).applied == moved.applied
    assert accepted  # some mutations are harmless


#: Where a hostile value is planted in a stored state: (path, ...) with list indexes and dictionary keys.
_STATE_SPOTS = (("format",), ("version",), ("image_base",), ("applied", "symbols", 0, 0), ("applied", "symbols", 0, 1),
                ("applied", "data_vars", 0, 0), ("applied", "data_tags", 0), ("applied", "function_tags", 0),
                ("applied", "comments", 0), ("render", 0, 0), ("render", 0, 1, 0, 0), ("render", 0, 1, 0, 1),
                ("render", 0, 1, 0, 2), ("report", "tables", 0, "address"), ("report", "format"))
_HUGE = tuple(sign * 10 ** digits for digits in (4300, 5000, 20000) for sign in (1, -1))


def _deep(depth: int) -> list:
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


#: Built once and never changed (planting the same list again is harmless): str() of the deepest raises
#: RecursionError on every supported Python, of the shallower one on 3.10 and 3.11.
_DEEP = (_deep(1100), _deep(100_000))


def _hostile(rng: random.Random):
    """A value whose str() raises: an integer of thousands of digits or a list nested thousands deep."""
    return rng.choice(_HUGE) if rng.random() < 0.5 else rng.choice(_DEEP)


def test_fuzz_state_from_json_with_huge_and_deeply_nested_values():
    """Hostile values planted anywhere in a stored state (on top of random mutations): only ParseError is raised."""
    rng = random.Random(0x5EA7)
    base = _state_doc()
    for _ in range(FUZZ_ITERATIONS):
        doc = copy.deepcopy(base)
        if rng.random() < 0.3:
            _mutate_tree(rng, doc)
        for _plant in range(rng.randint(1, 3)):
            *path, last = rng.choice(_STATE_SPOTS)
            node = doc
            try:
                for key in path:
                    node = node[key]
                node[last] = _hostile(rng)
            except (KeyError, IndexError, TypeError):
                continue  # an earlier mutation removed or replaced that spot
        try:
            state = _timed(State.from_json, doc)
        except ParseError:
            continue
        assert State.from_json(state.to_json()).applied == state.applied


def test_fuzz_function_facts_and_scoring(catalog):
    rng = random.Random(0xFACE)
    constants = list(sha_constants()["SHA256_K"]) + list(sha_constants()["MD5_T"]) + [0x9E3779B9, 0x61C88647]
    halves = [x for v in sha_constants()["SHA512_K"][:10] for x in (v >> 32, v & 0xFFFFFFFF)]
    ops = ["rol", "ror", "shl", "shr", "xor", 7, None]
    for _ in range(ITERATIONS):
        items = []
        for _c in range(rng.randint(0, 40)):
            value = rng.choice(constants + halves + list(INTERESTING) + [rng.randrange(1 << 64)])
            width = rng.choice((1, 2, 4, 8, 3, 16, 0, -1, "4"))
            items.append(rng.choice(((value, width, 0), (value, width), [value, width, rng.randrange(1 << 64)])))
        op_items = [(rng.choice(ops), rng.choice((0, 1, 5, 7, 31, 63, 64, 100, -3)), rng.choice((4, 8, 2, 5)))
                    for _o in range(rng.randint(0, 12))]
        try:
            facts = _timed(FunctionFacts.create, rng.choice((0x1000, -1, "x")), rng.choice(("f", None)), items, op_items)
        except ParseError:
            continue
        finding = _timed(score_function, facts, catalog)
        if finding is None:
            continue
        families = [f for claim in finding.claims for f in claim.families]
        assert len(families) == len(set(families)) and finding.level in (Level.LOW, Level.MEDIUM, Level.HIGH)
        for claim in finding.claims:
            assert claim.level >= Level.LOW and all(m.label for m in claim.matches)


def test_fuzz_rendering_of_hostile_names(catalog):
    rng = random.Random(0xD00D)
    pieces = ["|", "`", "\n", "\r", "\x00", "<script>", "#", "*", "_", "[", "]", "\\", "&", "\u2028", "\x7f", "a", " "]
    te = synth.pattern(catalog, "AES_TE0", "le")
    from crypto_finder.core.scan import TableHit

    for index in range(ITERATIONS):
        name = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 60)))
        if index % 100 == 0:
            name *= 2000
        facts = FunctionFacts.create(0x1000, name, [(v, 4, 0) for v in sha_constants()["SHA1_K"]], [("rol", 5, 4)])
        inventory = build_inventory(catalog, [TableHit(0x2000, None, "segment", te.pid, te.length, True)],
                                    findings=[score_function(facts, catalog)],
                                    table_refs={0x2000: [(0x3000, name)]})
        markdown = _timed(markdown_report, inventory, name, name)
        for line in markdown.split("\n"):
            assert "`" not in line and "\r" not in line and "\x00" not in line
            if line.startswith("| 0x"):
                cells = line.replace("\\|", "").count("|")
                assert cells in (4, 7), line
        text = plaintext_report(inventory, name, name)
        assert all(ord(c) >= 32 for line in text.split("\n") for c in line)
        assert len(max(text.split("\n"), key=len)) < 2000
        report_json(inventory, {"name": name}, {})
        cbom(inventory, {"name": name}, "1.0.0", "t")
        edits = annotation_plan(inventory, Level.LOW)
        assert edits and all("\n" not in getattr(edit, "text", "") for edit in edits)


# ---------------------------------------------------------------------------
# Window edges, NTT regions, plans, options and region merging

FUZZ_ITERATIONS = 2000


def _check_result(result, data: bytes, catalog, base: int) -> None:
    for hit in result.hits:
        pattern = catalog.patterns[hit.pid]
        start = hit.address - base
        assert 0 <= start and start + hit.matched_bytes <= len(data)
        assert pattern.min_bytes <= hit.matched_bytes <= pattern.length
        assert data[start:start + hit.matched_bytes] == pattern.data[:hit.matched_bytes]
    spans = sorted((h.address - base, h.address - base + h.length) for h in result.pqc)
    for (_start, end), (next_start, _next_end) in zip(spans, spans[1:]):
        assert end <= next_start  # selected tables never overlap
    for hit in result.pqc:
        assert 0 <= hit.address - base and hit.address - base + hit.length <= len(data) and hit.coverage >= 0.9
    assert result.bytes_scanned == len(data)


def test_fuzz_table_scan_across_window_edges_with_pqc(catalog):
    """Small windows, tables straddling every window and sub-block boundary, the ML-KEM/ML-DSA search on."""
    rng = random.Random(0x5EED)
    budget = ScanBudget(window=512, sub_block=256)
    items = [synth.pattern(catalog, n, l) for n, l in (("AES_SBOX", "u8"), ("SHA256_K", "be"), ("DES_S1", "u8"),
                                                        ("MD5_T", "le"), ("MLKEM_ZETAS", "le"), ("CRC16_ARC_TABLE", "le"))]
    seeds = []
    for item in items:
        for edge in (512, 1024, 1536):
            for shift in (-item.anchor_off - 3, -7, -1, 0, 5):
                buf = synth.filler(rng, 2304)
                offset = max(0, edge + shift)
                buf[offset:offset + item.length] = item.data
                seeds.append(bytes(buf[:max(2304, offset + item.length)]))
    anchors = b"".join(item.anchor for item in items)
    for _ in range(FUZZ_ITERATIONS):
        data = mutate(rng, rng.choice(seeds), anchors)
        _check_result(_timed(scan_bytes, data, catalog, 0x4000, budget), data, catalog, 0x4000)


def test_fuzz_every_ntt_table_through_the_region_scan(catalog):
    """Every ML-KEM/ML-DSA table, both byte orders, ordered and reordered, through scan_region and select_pqc."""
    rng = random.Random(0xAB)
    seeds = []
    for table in pqc_tables():
        for order in ("le", "be"):
            raw = serialize(TableSpec(table.name, table.family, table.values, table.width, table.signed), order)
            body = raw if rng.random() < 0.5 else synth.shuffled_blocks(raw, table.width, rng)
            seeds.append(rng.randbytes(rng.choice((0, 2, 3, 64))) + body + rng.randbytes(48))
    budget = ScanBudget(window=768, sub_block=512)
    found = 0
    for _ in range(FUZZ_ITERATIONS):
        data = mutate(rng, rng.choice(seeds))
        result = _timed(scan_bytes, data, catalog, 0x10000, budget)
        _check_result(result, data, catalog, 0x10000)
        found += len(result.pqc)
    assert found  # most mutations leave a table to find


def _random_hits(rng: random.Random, catalog, kinds=("segment", "unmapped", "raw")):
    patterns = catalog.patterns
    table_hits = []
    for _ in range(rng.randrange(0, 40)):
        pattern = patterns[rng.randrange(len(patterns))]
        matched = rng.choice((pattern.length, max(1, rng.randrange(1, pattern.length + 1))))
        address = 0x1000 + rng.randrange(0, 0x2000)
        table_hits.append(TableHit(address, rng.choice((None, address)), rng.choice(kinds), pattern.pid, matched,
                                   matched == pattern.length))
    tables = pqc_tables()
    pqc_hits = []
    for _ in range(rng.randrange(0, 12)):
        table = rng.choice(tables)
        covered = rng.randrange(1, len(table.values) + 1)
        pqc_hits.append(PqcHit(0x1000 + rng.randrange(0, 0x2000), None, rng.choice(kinds), table.family, table.table,
                               table.representation, table.width, rng.choice(("le", "be")), len(table.values), covered,
                               round(covered / len(table.values), 4), rng.random() < 0.3, table.name))
    return table_hits, pqc_hits


def test_fuzz_inventory_plan_and_stored_state(catalog):
    """Random overlapping table and ML-KEM/ML-DSA hits, functions and references: always a consistent inventory,
    a plan, reports and a stored state that loads again, each in bounded time."""
    rng = random.Random(0x1A7)
    constants = list(sha_constants()["SHA1_K"]) + list(sha_constants()["MD5_T"][:8]) + [0x9E3779B9]
    for _ in range(FUZZ_ITERATIONS):
        table_hits, pqc_hits = _random_hits(rng, catalog)
        findings = []
        for index in range(rng.randrange(0, 4)):
            facts = FunctionFacts.create(0x5000 + 16 * index, f"f{index}",
                                         [(rng.choice(constants), 4, 0) for _ in range(rng.randrange(0, 6))],
                                         [("rol", rng.choice((5, 30, 7)), 4)])
            finding = score_function(facts, catalog)
            if finding is not None:
                findings.append(finding)
        refs = {hit.address: [(0x5000, "f0")] for hit in table_hits[:3]}
        inventory = _timed(build_inventory, catalog, table_hits, pqc_hits, findings, refs)
        assert len(inventory.tables) <= len(table_hits) + len(pqc_hits)
        for level in (Level.LOW, Level.MEDIUM, Level.HIGH):
            plan = annotation_plan(inventory, level, rng.choice(("le", "be")))
            for edit in plan:
                if isinstance(edit, TypeTable):
                    assert edit.width in (1, 2, 4, 8) and edit.count >= 0
                if isinstance(edit, NameTable):
                    assert edit.name
        document = report_json(inventory, {"name": "x", "image_base": 0x1000}, {})
        stored = State(0x1000, Applied(), (), document).bounded().to_json()
        assert State.from_json(stored).report["format"] == "crypto-finder-report"
        markdown_report(inventory, "t", "f")
        cbom(inventory, {"name": "f"}, "1.0.0", "t", rng.choice((Level.LOW, Level.MEDIUM)))


def test_fuzz_options_from_values():
    rng = random.Random(0x0B7)
    keys = ("scanData", "scanUnmapped", "scanCode", "scanPqc", "minConfidence", "maxFunctions", "renderConstants",
            "showReport", "unknown")
    for _ in range(FUZZ_ITERATIONS):
        values = {rng.choice(keys): rng.choice((_junk(rng, 3), True, False, "low", " HIGH ", 5, 5.0, 2.5))
                  for _ in range(rng.randrange(0, 8))}
        options, warnings = options_from_values(values)
        assert isinstance(options, ScanOptions) and isinstance(warnings, tuple)
        assert 0 <= options.max_functions <= 10_000_000 and all(isinstance(w, str) for w in warnings)


def test_fuzz_regions_merge_and_clip():
    rng = random.Random(0x4E6)
    for _ in range(FUZZ_ITERATIONS):
        regions = []
        for _r in range(rng.randrange(0, 8)):
            start = rng.choice((rng.randrange(0, 0x400), -1, True, 2 ** 64, 1.5))
            length = rng.choice((rng.randrange(0, 0x200), -5, None))
            kind = rng.choice(("segment", "unmapped", "raw", "heap"))
            offset = rng.choice((None, rng.randrange(0, 0x1000), -1, "0"))
            try:
                regions.append(Region(start, length, kind, offset, rng.choice(("a", "b+", 3))))
            except ParseError:
                continue
        merged = merge_regions(regions)
        for kind in ("segment", "unmapped", "raw"):
            spans = [(r.start, r.end) for r in merged if r.kind == kind]
            assert spans == sorted(spans) and all(a_end <= b_start for (_a, a_end), (b_start, _b) in
                                                  zip(spans, spans[1:]))
        assert sum(r.length for r in merged) <= sum(r.length for r in regions)
        cap = rng.randrange(0, 0x800)
        kept, limits = clip_regions(merged, cap)
        assert sum(r.length for r in kept) == min(cap, sum(r.length for r in merged))
        assert bool(limits) == (sum(r.length for r in merged) > cap)
