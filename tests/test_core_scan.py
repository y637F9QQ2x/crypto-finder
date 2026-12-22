from __future__ import annotations

import os
import random
import time
from dataclasses import replace

import pytest

import synth
from crypto_finder.core.bytesrc import Region, merge_regions
from crypto_finder.core.errors import ParseError, ScanCancelled
from crypto_finder.core.families import Level
from crypto_finder.core.inventory import build_inventory
from crypto_finder.core.scan import ScanBudget, ScanTally, TableHit, scan_bytes, scan_region, suppress_nested


def _found(result, catalog):
    return {(h.address, catalog.patterns[h.pid].name, catalog.patterns[h.pid].layout, h.complete) for h in result.hits}


@pytest.mark.parametrize("align, seed", [(16, 1), (1, 2), (3, 3)])
def test_every_pattern_is_found_at_aligned_and_unaligned_offsets(catalog, align, seed):
    items = [(p.labels[0][1], p.layout) for p in catalog.patterns]
    data, placed = synth.image(catalog, items, seed=seed, size=0x60000, align=align, gap=37)
    result = scan_bytes(data, catalog, base=0x10000, pqc=False)
    found = _found(result, catalog)
    for offset, item in placed:
        assert (0x10000 + offset, item.name, item.layout, True) in found, (item.name, item.layout, offset)
    assert len(result.hits) == len(placed) and not result.limits
    assert result.bytes_scanned == len(data)


def test_hits_carry_file_offsets_and_region_kind(catalog):
    data, placed = synth.image(catalog, [("AES_SBOX", "u8")])
    region = Region(0x401000, len(data), "segment", 0x600, "text")
    result = scan_region(region, lambda a, n: data[a - 0x401000:a - 0x401000 + n], catalog)
    hit = result.hits[0]
    assert hit.address == 0x401000 + placed[0][0] and hit.file_offset == 0x600 + placed[0][0]
    assert hit.region_kind == "segment" and hit.matched_bytes == 256 and hit.complete


def test_a_flipped_byte_inside_min_bytes_hides_the_table(catalog):
    rng = random.Random(7)
    buf = synth.filler(rng, 0x4000)
    for name, layout in (("AES_TE0", "le"), ("SHA256_K", "be"), ("BLOWFISH_S0", "le"), ("DES_S1", "u8")):
        item = synth.pattern(catalog, name, layout)
        for index in (0, item.anchor_off, item.min_bytes - 1):
            buf[0x100:0x100 + item.length] = synth.flipped(item.data, index)
            assert not scan_bytes(bytes(buf), catalog, pqc=False).hits, (name, index)


def test_truncated_tables_report_their_coverage(catalog):
    item = synth.pattern(catalog, "AES_TE1", "be")
    rng = random.Random(3)
    buf = synth.filler(rng, 0x2000)
    buf[0x200:0x200 + 300] = item.data[:300]
    (hit,) = scan_bytes(bytes(buf), catalog, pqc=False).hits
    assert hit.matched_bytes >= 300 and not hit.complete and hit.address == 0x200
    tail = bytes(buf[0x400:0x1000]) + item.data[:100]  # cut by the end of the region
    (hit,) = scan_bytes(tail, catalog, pqc=False).hits
    assert hit.matched_bytes == 100 and not hit.complete


def test_repeated_tables_are_all_found(catalog):
    item = synth.pattern(catalog, "CRC32_TABLE", "le")
    data = (bytes(100) + item.data) * 5
    assert [h.address for h in scan_bytes(data, catalog, pqc=False).hits] == [100 + i * (100 + 1024) for i in range(5)]


def test_nested_hits_are_suppressed(catalog):
    sha1_iv = synth.pattern(catalog, "SHA1_IV", "le")
    data = b"\x11" * 64 + sha1_iv.data + b"\x22" * 64
    hits = scan_bytes(data, catalog, pqc=False).hits
    assert [catalog.patterns[h.pid].name for h in hits] == ["SHA1_RIPEMD160_IV"]
    slicing = synth.pattern(catalog, "CRC32_SLICE8_TABLES", "le")
    hits = scan_bytes(b"\x33" * 32 + slicing.data, catalog, pqc=False).hits
    assert [catalog.patterns[h.pid].name for h in hits] == ["CRC32_SLICE8_TABLES"]


def test_suppress_nested_keeps_equal_ranges_and_drops_inner_ones():
    outer = TableHit(0, None, "raw", 1, 100, True)
    same = TableHit(0, None, "raw", 2, 100, True)
    inner = TableHit(10, None, "raw", 3, 20, True)
    after = TableHit(90, None, "raw", 4, 30, True)
    assert suppress_nested([inner, after, same, outer]) == [outer, same, after]


def test_a_truncated_hit_records_the_complete_table_dropped_inside_it():
    outer = TableHit(0, None, "raw", 1, 100, False)
    same = TableHit(0, None, "raw", 2, 100, False)
    whole = TableHit(0, None, "raw", 3, 40, True)
    later = TableHit(50, None, "raw", 4, 20, True)
    part = TableHit(60, None, "raw", 5, 10, False)
    after = TableHit(90, None, "raw", 6, 30, False)
    kept = suppress_nested([part, later, whole, same, outer, after])
    assert kept == [replace(outer, complete_inside=40), replace(same, complete_inside=40), after]
    complete = TableHit(0, None, "raw", 1, 100, True)
    assert suppress_nested([complete, whole]) == [complete]  # a complete hit needs no note
    assert suppress_nested([outer, part]) == [outer]  # a truncated inner table adds nothing


def test_a_truncated_set_that_holds_a_whole_table_is_not_weaker_than_that_table(catalog):
    """zlib 1.2 stores four CRC-32 slicing tables (then four byte-swapped ones): the first holds the CRC-32 table."""
    rng = random.Random(4)
    for name, layout, length, family in (("CRC32_SLICE8_TABLES", "le", 4096, "CRC-32"),
                                         ("CRC32_SLICE8_TABLES", "be", 4096, "CRC-32"),
                                         ("DES_SBOXES", "u8", 192, "DES/3DES")):
        outer = synth.pattern(catalog, name, layout)
        data = rng.randbytes(64) + outer.data[:length] + rng.randbytes(64)
        result = scan_bytes(data, catalog, pqc=False)
        (hit,) = result.hits
        assert (catalog.patterns[hit.pid].name, hit.matched_bytes, hit.complete) == (name, length, False)
        assert hit.complete_inside == (1024 if name.startswith("CRC") else 64)
        (record,) = build_inventory(catalog, result.hits).tables
        assert record.level == Level.HIGH, name
        assert record.detail == f"first {length} of {outer.length} bytes; holds a complete table"
        assert [(a.name, a.level) for a in build_inventory(catalog, result.hits).algorithms] == [(family, Level.HIGH)]
        alone = scan_bytes(rng.randbytes(64) + outer.data[:outer.min_bytes - 1] + rng.randbytes(64), catalog, pqc=False)
        assert all(not h.complete_inside for h in alone.hits)  # the shorter table alone is its own hit


def test_a_table_a_truncated_hit_can_hold_is_evidence_for_the_same_algorithm(catalog):
    """The promotion above counts a dropped complete table for the enclosing pattern's algorithms, which is sound only
    while every table that can lie inside a truncatable pattern names a subset of them.  The BLAKE-256 constants
    start the Blowfish P-array (both are digits of pi), and the BLAKE2s/BLAKE2b sigma rows start BLAKE2b's 12-row
    table, but both enclosing patterns are only accepted complete."""
    data = [bytes(p.data) for p in catalog.patterns]
    truncatable = [i for i, p in enumerate(catalog.patterns) if p.min_bytes < p.length]
    assert truncatable  # CRC-32 slicing tables, DES S-boxes, AES T-tables, ...
    nested = 0
    for outer in truncatable:
        families = set(catalog.patterns[outer].families)
        for inner, pattern in enumerate(catalog.patterns):
            if inner != outer and pattern.length < len(data[outer]) and data[inner] in data[outer]:
                nested += 1
                assert set(pattern.families) <= families, (catalog.patterns[outer].name, pattern.name)
    assert nested  # the CRC-32 table in the slicing tables, the DES S-boxes in the set, ...


def test_a_complete_copy_of_the_same_pattern_replaces_a_truncated_one_under_the_run_cap(catalog):
    """Two complete AES_TE0 copies after three truncated hits: under the run cap both replace truncated hits, and
    the count of AES_TE0 is not raised twice for one replacement."""
    te0 = synth.pattern(catalog, "AES_TE0", "le")
    td0 = synth.pattern(catalog, "AES_TD0", "le")
    sha = synth.pattern(catalog, "SHA512_K", "be")
    data = bytearray()
    for index, blob in enumerate((te0.data[:300], td0.data[:300], sha.data[:300], te0.data, te0.data)):
        block = synth.filler(random.Random(index), 0x10000)  # one item per 64 KiB block
        block[0x100:0x100 + len(blob)] = blob
        data += block
    result = scan_bytes(bytes(data), catalog, budget=ScanBudget(total_hits=3, hits_per_pattern=2), pqc=False)
    found = sorted((catalog.patterns[h.pid].name, h.address, h.complete) for h in result.hits)
    assert found == [("AES_TE0", 0x30100, True), ("AES_TE0", 0x40100, True), ("SHA512_K", 0x20100, False)]
    assert "pattern-hits-AES_TE0" not in [limit.name for limit in result.limits]


def test_tables_across_window_and_segment_boundaries(catalog):
    item = synth.pattern(catalog, "BLOWFISH_S2", "be")
    budget = ScanBudget(window=4096, sub_block=1024)
    for offset in (4096 - 7, 4096 - item.anchor_off - 2, 8191, 3 * 4096 - 1):
        buf = synth.filler(random.Random(offset), 0x8000)
        buf[offset:offset + item.length] = item.data
        hits = scan_bytes(bytes(buf), catalog, budget=budget, pqc=False).hits
        assert [(h.address, h.complete) for h in hits] == [(offset, True)], offset
    data = synth.filler(random.Random(9), 0x3000)
    data[0xF80:0xF80 + item.length] = item.data
    regions = merge_regions([Region(0x1000, 0x1000, "segment", 0), Region(0x2000, 0x2000, "segment", 0x1000)])
    assert len(regions) == 1
    hits = scan_region(regions[0], lambda a, n: bytes(data[a - 0x1000:a - 0x1000 + n]), catalog, budget).hits
    assert [h.address for h in hits] == [0x1F80]


def test_zero_and_random_buffers_give_nothing(catalog):
    assert not scan_bytes(bytes(0x40000), catalog).hits
    assert not scan_bytes(random.Random(11).randbytes(0x40000), catalog).hits
    assert not scan_bytes(b"", catalog).hits


def test_caps_become_limits(catalog):
    item = synth.pattern(catalog, "MD5_T", "le")
    data = (b"\x00" * 16 + item.data) * 5
    result = scan_bytes(data, catalog, budget=ScanBudget(hits_per_pattern=2), pqc=False)
    assert len(result.hits) == 2 and result.limits[0].name.startswith("pattern-hits")
    result = scan_bytes(data, catalog, budget=ScanBudget(total_hits=3), pqc=False)
    assert len(result.hits) == 3 and [l.name for l in result.limits] == ["table-hits"]
    result = scan_bytes(data, catalog, budget=ScanBudget(finds_per_sub_block=1), pqc=False)
    assert "anchor-finds" in [l.name for l in result.limits] and len(result.hits) < 5


def test_cancellation_between_sub_blocks(catalog):
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 3

    region = Region(0, 0x100000, "raw", 0)
    with pytest.raises(ScanCancelled):
        scan_region(region, lambda a, n: bytes(n), catalog, ScanBudget(window=0x40000, sub_block=0x10000), cancel)
    with pytest.raises(ScanCancelled):
        scan_region(region, lambda a, n: bytes(n), catalog, should_cancel=lambda: True)


def test_reader_contract_and_short_reads(catalog):
    region = Region(0, 0x10000, "raw", 0, "r")
    with pytest.raises(ParseError):
        scan_region(region, lambda a, n: None, catalog)
    item = synth.pattern(catalog, "AES_SBOX", "u8")
    data = bytes(0x100) + item.data
    result = scan_region(region, lambda a, n: data[a:a + n], catalog)
    assert len(result.hits) == 1 and [l.name for l in result.limits] == ["short-read-r"]
    assert result.bytes_scanned == len(data)
    progress = []
    scan_region(Region(0, len(data)), lambda a, n: data[a:a + n], catalog, progress=progress.append)
    assert progress == [len(data)]


def test_a_short_read_inside_the_overlap_scans_every_byte_read(catalog):
    """The region ends a little after a window boundary: the bytes read past it are still scanned."""
    region = Region(0, 0x200000, "raw", 0, "r")
    item = synth.pattern(catalog, "AES_SBOX", "u8")
    data = bytearray(0x100200)
    data[0x100010:0x100010 + len(item.data)] = item.data  # starts in the first window's overlap
    data = bytes(data)
    assert len(data) == 0x100200  # read past the first window's accepted part, inside its overlap
    progress = []
    result = scan_region(region, lambda a, n: data[a:a + n], catalog, progress=progress.append)
    assert [(h.address, catalog.patterns[h.pid].name) for h in result.hits] == [(0x100010, "AES_SBOX")]
    assert [l.name for l in result.limits] == ["short-read-r"]
    assert "only 0x100200 of the 0x200000 bytes" in result.limits[0].detail
    assert result.bytes_scanned == len(data) and progress[-1] == len(data)  # the limit and the count agree


def test_an_unreadable_region_is_reported(catalog):
    result = scan_region(Region(0x1000, 0x300000, "segment", 0, "text"), lambda a, n: b"", catalog)
    assert result.bytes_scanned == 0 and [l.name for l in result.limits] == ["short-read-text"]
    assert "only 0x0 of the 0x300000 bytes" in result.limits[0].detail


def test_one_tally_caps_the_whole_run(catalog):
    item = synth.pattern(catalog, "MD5_T", "le")
    data = (b"\x00" * 16 + item.data) * 3
    tally = ScanTally()
    budget = ScanBudget(total_hits=4)
    results = [scan_region(Region(base, len(data), "segment", None, f"s{base:x}"),
                           lambda a, n, base=base: data[a - base:a - base + n], catalog, budget, tally=tally)
               for base in (0x10000, 0x20000, 0x30000)]
    assert [len(r.hits) for r in results] == [3, 1, 0] and tally.table_hits == 4
    assert [[l.name for l in r.limits] for r in results] == [[], ["table-hits"], []]  # each limit once per run
    tally = ScanTally()
    budget = ScanBudget(hits_per_pattern=2)
    counts = [len(scan_region(Region(0, len(data), "raw", 0, "r"), lambda a, n: data[a:a + n], catalog, budget,
                              tally=tally).hits) for _ in range(2)]
    assert counts == [2, 0]


def test_decoy_anchors_do_not_hide_a_table_in_the_same_block(catalog):
    """Every catalog anchor, cycled through a block, cannot hide a real table placed after the decoys."""
    anchors = b"".join(p.anchor + b"\x00" * 8 for p in catalog.patterns)
    item = synth.pattern(catalog, "AES_TE0", "le")
    filler = (anchors * (0xC000 // len(anchors) + 1))[:0xC000]
    data = filler + item.data + bytes(64) + filler * 4  # 4 MiB-style cycling, one real table inside a 64 KiB block
    result = scan_bytes(data, catalog, pqc=False)
    assert [(catalog.patterns[h.pid].name, h.address, h.complete) for h in result.hits] == [("AES_TE0", 0xC000, True)]
    assert not result.limits


def test_one_pattern_over_its_find_cap_does_not_stop_the_others(catalog):
    te0 = synth.pattern(catalog, "AES_TE0", "le")
    sha = synth.pattern(catalog, "SHA256_K", "be")
    data = (te0.anchor + b"\x00" * 8) * 400 + sha.data + bytes(64)
    result = scan_bytes(data, catalog, budget=ScanBudget(finds_per_pattern=50), pqc=False)
    assert [(catalog.patterns[h.pid].name, h.complete) for h in result.hits] == [("SHA256_K", True)]
    assert [l.name for l in result.limits] == ["pattern-finds"]
    result = scan_bytes(data, catalog, budget=ScanBudget(finds_per_sub_block=60), pqc=False)
    assert [catalog.patterns[h.pid].name for h in result.hits] == ["SHA256_K"]  # visited round-robin, not after
    assert [l.name for l in result.limits] == ["anchor-finds"]


def test_decoy_prefixes_of_one_pattern_do_not_hide_its_complete_copy(catalog):
    item = synth.pattern(catalog, "AES_TE0", "le")
    decoy = item.data[:item.min_bytes] + b"\x5a" * 64  # passes min_bytes, then stops: a truncated hit
    data = (decoy * 10) + item.data + bytes(64)
    result = scan_bytes(data, catalog, budget=ScanBudget(hits_per_pattern=3), pqc=False)
    assert (len(decoy) * 10, True) in [(h.address, h.complete) for h in result.hits] and len(result.hits) == 3
    result = scan_bytes(data, catalog, budget=ScanBudget(total_hits=3), pqc=False)
    assert (len(decoy) * 10, True) in [(h.address, h.complete) for h in result.hits] and len(result.hits) == 3
    assert [l.name for l in result.limits] == ["table-hits"]
    single = decoy + item.data + item.data[:item.min_bytes] + bytes(64)  # one truncated copy, then a whole one
    result = scan_bytes(single, catalog, budget=ScanBudget(hits_per_pattern=1), pqc=False)
    assert [(h.address, h.complete) for h in result.hits] == [(len(decoy), True)]


def test_zero_fill_and_erased_flash_are_cheap_and_empty(catalog):
    for data in (bytes(4 << 20), b"\xff" * (4 << 20)):
        # CPU-time algorithmic-regression guard, not a benchmark: process_time ignores other processes' load.
        started = time.process_time()
        result = scan_bytes(data, catalog)
        assert not result.hits and not result.pqc and not result.limits
        if os.environ.get("CRYPTO_FINDER_PERF"):
            assert time.process_time() - started < 20  # an algorithmic bound; about 0.15 s on a desktop


def _prefix_pairs(catalog):
    by_data = {p.data: p for p in catalog.patterns}
    for longer in catalog.patterns:
        for shorter in catalog.patterns:
            if shorter.length < longer.length and longer.data.startswith(shorter.data):
                yield shorter, longer
    assert by_data


def test_a_whole_table_followed_by_the_start_of_a_longer_one_is_the_whole_table(catalog):
    """CRC-32 then zero padding is CRC-32 (not a truncated slicing-by-8 set), BLAKE2s sigma is not BLAKE2b's."""
    pairs = list(_prefix_pairs(catalog))
    names = {(s.name, l.name) for s, l in pairs}
    assert {("CRC32_TABLE", "CRC32_SLICE8_TABLES"), ("BLAKE2S_BLAKE2B_SIGMA", "BLAKE2B_SIGMA_12"),
            ("DES_S1", "DES_SBOXES"), ("WHIRLPOOL_RC", "WHIRLPOOL_SBOX"), ("BLAKE256_C", "BLOWFISH_P")} <= names
    rng = random.Random(8)
    for shorter, longer in pairs:
        for extra in (1, 4, 16, 63):
            if shorter.length + extra >= longer.length:
                continue  # then it is the whole longer table
            data = rng.randbytes(40) + longer.data[:shorter.length + extra] + rng.randbytes(40)
            found = [(catalog.patterns[h.pid].name, h.address, h.complete)
                     for h in scan_bytes(data, catalog, pqc=False).hits]
            assert (shorter.name, 40, True) in found, (shorter.name, longer.name, extra)
            assert not [f for f in found if f[0] == longer.name], (shorter.name, longer.name, extra)


def test_blake256_constants_are_not_blowfish(catalog):
    blake = synth.pattern(catalog, "BLAKE256_C", "le")
    data = random.Random(2).randbytes(64) + blake.data + bytes(64)
    assert [catalog.patterns[h.pid].name for h in scan_bytes(data, catalog, pqc=False).hits] == ["BLAKE256_C"]
    blowfish = synth.pattern(catalog, "BLOWFISH_P", "be")
    data = random.Random(3).randbytes(64) + blowfish.data + bytes(64)
    assert [catalog.patterns[h.pid].name for h in scan_bytes(data, catalog, pqc=False).hits] == ["BLOWFISH_P"]


def test_large_modp_primes_are_named_by_their_size(catalog):
    """The leading bytes of the 6144- and 8192-bit primes are those of the 4096-bit one (all are pi digits)."""
    for bits in (4096, 6144, 8192):
        item = synth.pattern(catalog, f"MODP{bits}_P", "bn_be")
        data = random.Random(bits).randbytes(64) + item.data + random.Random(1).randbytes(64)
        found = [(catalog.patterns[h.pid].name, h.complete) for h in scan_bytes(data, catalog, pqc=False).hits]
        assert found == [(f"MODP{bits}_P", True)], (bits, found)


def test_scan_bytes_checks_its_input(catalog):
    with pytest.raises(TypeError):
        scan_bytes("text", catalog)  # type: ignore[arg-type]
    assert scan_bytes(bytearray(16), catalog).hits == ()
    item = synth.pattern(catalog, "AES_SBOX", "u8")
    assert len(scan_bytes(memoryview(item.data)).hits) == 1  # builds its own catalog when none is given
