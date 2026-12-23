from __future__ import annotations

import os
import random
import time

import pytest

import synth
from crypto_finder.core.catalog import sha_constants
from crypto_finder.core.cbom import cbom
from crypto_finder.core.code import FunctionFacts, score_function
from crypto_finder.core.errors import Limit, ScanCancelled
from crypto_finder.core.families import Level
from crypto_finder.core.inventory import (Comment, NameTable, RenderMap, TagData, TagFunction, TypeTable,
                                          annotation_plan, build_inventory, describe_layout)
from crypto_finder.core.pqc import PqcHit
from crypto_finder.core.scan import TableHit

C = sha_constants()


def hit(catalog, name, layout, address, matched=None, kind="segment"):
    item = synth.pattern(catalog, name, layout)
    size = item.length if matched is None else matched
    return TableHit(address, address - 0x400000 if kind == "segment" else address, kind, item.pid, size,
                    size == item.length)


def finding(catalog, constants, ops=(), start=0x401000, name="f", width=4):
    facts = FunctionFacts.create(start, name, [(v, width, start) for v in constants], ops)
    return score_function(facts, catalog)


def test_table_levels(catalog):
    inventory = build_inventory(catalog, [hit(catalog, "AES_TE0", "le", 0x400100),
                                          hit(catalog, "SHA256_K", "be", 0x400800, matched=100),
                                          hit(catalog, "AES_RCON", "u8", 0x400F00)])
    levels = {t.name: (t.level, t.complete, t.count, t.coverage) for t in inventory.tables}
    assert levels["AES_TE0"] == (Level.HIGH, True, 256, 1.0)
    assert levels["SHA256_K"][:2] == (Level.MEDIUM, False) and levels["SHA256_K"][2] == 25
    assert levels["AES_RCON"][0] == Level.MEDIUM  # complete but short
    algorithms = {a.name: a for a in inventory.algorithms}
    assert algorithms["AES"].level == Level.HIGH and algorithms["AES"].tables == 2
    assert algorithms["SHA-256"].level == Level.MEDIUM and not inventory.empty


def test_a_single_digest_info_prefix_stays_low(catalog):
    """One DER DigestInfo is in every certificate and signed file; an RSA implementation holds several."""
    one = build_inventory(catalog, [hit(catalog, "DIGESTINFO_SHA256", "u8", 0x100, kind="unmapped")])
    assert one.tables[0].level == Level.LOW and "fewer than 3" in one.tables[0].detail
    assert one.algorithms[0].level == Level.LOW
    several = build_inventory(catalog, [hit(catalog, f"DIGESTINFO_{n}", "u8", 0x400100 + 0x40 * i)
                                        for i, n in enumerate(("MD5", "SHA1", "SHA256"))])
    assert {t.level for t in several.tables} == {Level.MEDIUM} and several.algorithms[0].level == Level.MEDIUM
    short = build_inventory(catalog, [hit(catalog, "AES_RCON", "u8", 0x400100)])
    assert short.tables[0].level == Level.MEDIUM  # other families need one


def test_digest_info_prefixes_in_unmapped_bytes_do_not_count(catalog):
    """A signed PE carries SHA-1, SHA-256 and SHA-384 DigestInfo prefixes in its certificate overlay."""
    overlay = build_inventory(catalog, [hit(catalog, f"DIGESTINFO_{n}", "u8", 0x9000 + 0x40 * i, kind="unmapped")
                                        for i, n in enumerate(("SHA1", "SHA256", "SHA384"))])
    assert {t.level for t in overlay.tables} == {Level.LOW} and overlay.algorithms[0].level == Level.LOW


def test_a_family_that_needs_one_short_table_is_not_demoted_outside_the_segments(catalog):
    """AES needs one round-constant table: a complete one in an overlay or an unloaded section stays medium."""
    for kind, address in (("unmapped", 0x100), ("segment", 0x400100)):
        inventory = build_inventory(catalog, [hit(catalog, "AES_RCON", "u8", address, kind=kind)])
        (record,) = inventory.tables
        assert (record.level, record.detail) == (Level.MEDIUM, "complete"), kind
        assert [(a.name, a.level) for a in inventory.algorithms] == [("AES", Level.MEDIUM)], kind
        assert [c["name"] for c in cbom(inventory, {"name": "f"}, "1.0.0", "t")["components"]] == ["AES"], kind


def _reference_merge(catalog, table_hits, pqc_hits):
    """The original quadratic merge, kept as the specification of the fast one."""
    from crypto_finder.core import inventory as inv

    tables = [inv._table_from_hit(h, catalog) for h in table_hits]
    for p in pqc_hits:
        same = [r for r in tables if p.scheme in r.families and r.region_kind == p.region_kind
                and inv._overlaps(r.address, r.matched_bytes, p.address, p.length)]
        if any(r.complete and r.address == p.address for r in same):
            continue
        tables = [r for r in tables if r not in same]
        tables.append(inv._table_from_pqc(p))
    return sorted((r.region_kind, r.address, r.name, r.source) for r in tables)


def test_the_indexed_pqc_merge_equals_the_quadratic_one(catalog):
    rng = random.Random(4)
    kem = [p for p in catalog.patterns if set(p.families) == {"mlkem"}][:6] + [synth.pattern(catalog, "AES_TE0", "le")]
    for _ in range(300):
        table_hits = []
        for _t in range(rng.randrange(0, 12)):
            pattern = rng.choice(kem)
            matched = rng.choice((pattern.length, max(1, pattern.length // 2)))
            table_hits.append(TableHit(0x1000 + 2 * rng.randrange(400), None, rng.choice(("segment", "unmapped")),
                                       pattern.pid, matched, matched == pattern.length))
        pqc_hits = [PqcHit(0x1000 + 2 * rng.randrange(400), None, rng.choice(("segment", "unmapped")), "mlkem",
                           "zetas", "plain", 2, "le", 128, 120, 0.94, rng.random() < 0.5, "MLKEM_ZETAS")
                    for _p in range(rng.randrange(0, 8))]
        fast = sorted((r.region_kind, r.address, r.name, r.source)
                      for r in build_inventory(catalog, table_hits, pqc_hits).tables)
        assert fast == _reference_merge(catalog, table_hits, pqc_hits)


def test_many_hits_build_quickly_and_can_be_cancelled(catalog):
    te = synth.pattern(catalog, "AES_TE0", "le")
    kem = synth.pattern(catalog, "MLKEM_ZETAS", "le")
    table_hits = [TableHit(0x400000 + 0x40 * i, None, "segment", te.pid, te.length, True) for i in range(60_000)]
    table_hits += [TableHit(0x2000000 + 0x100 * i, None, "segment", kem.pid, 64, False) for i in range(20_000)]
    pqc_hits = [PqcHit(0x2000000 + 0x100 * i, None, "segment", "mlkem", "zetas", "plain", 2, "le", 128, 120, 0.94,
                       False, "MLKEM_ZETAS") for i in range(20_000)]
    # CPU-time algorithmic-regression guard, not a benchmark: process_time ignores other processes' load.
    started = time.process_time()
    inventory = build_inventory(catalog, table_hits, pqc_hits)
    if os.environ.get("CRYPTO_FINDER_PERF"):
        assert time.process_time() - started < 30
    assert sum(t.source == "pqc" for t in inventory.tables) == 20_000 and len(inventory.tables) == 80_000
    with pytest.raises(ScanCancelled):
        build_inventory(catalog, table_hits, pqc_hits, should_cancel=lambda: True)


def test_ambiguity_groups_are_resolved_by_evidence_elsewhere(catalog):
    iv = hit(catalog, "SHA256_IV", "le", 0x400100)
    alone = build_inventory(catalog, [iv])
    assert alone.tables[0].name == "SHA256_BLAKE2S_IV" and alone.algorithms[0].name == "SHA-256/BLAKE2s"
    with_k = build_inventory(catalog, [iv, hit(catalog, "SHA256_K", "le", 0x400200)])
    assert {t.name for t in with_k.tables} == {"SHA256_IV", "SHA256_K"}
    assert [a.name for a in with_k.algorithms] == ["SHA-256"] and with_k.algorithms[0].parameter == "256"
    both = build_inventory(catalog, [iv, hit(catalog, "SHA256_K", "le", 0x400200)],
                           findings=[finding(catalog, C["SHA256_IV"] + (C["SHA256_IV"][0] ^ 0x01010020,))])
    assert next(t for t in both.tables if t.address == 0x400100).name == "SHA256_BLAKE2S_IV"
    group = finding(catalog, C["SHA256_IV"], start=0x402000)
    resolved = build_inventory(catalog, [hit(catalog, "SHA256_K", "le", 0x400200)], findings=[group])
    claim = resolved.functions[0].claims[0]
    assert claim.families == ("sha256",) and claim.constants[0].startswith("SHA256_IV")
    assert {m.label for m in claim.matches} == {f"SHA256_IV{i}" for i in range(8)}


def test_table_references_add_function_evidence(catalog):
    te = hit(catalog, "AES_TE0", "le", 0x400100)
    inventory = build_inventory(catalog, [te], table_refs={0x400100: [(0x401000, "aes_encrypt"), (0x402000, "g")]})
    names = {f.name: f for f in inventory.functions}
    assert names["aes_encrypt"].claims[0].tables == ("AES_TE0",) and names["aes_encrypt"].level == Level.HIGH
    assert inventory.algorithms[0].functions == 2
    merged = build_inventory(catalog, [te, hit(catalog, "AES_TE1", "le", 0x400600)],
                             table_refs={0x400100: [(0x401000, "f")], 0x400600: [(0x401000, "f")]})
    assert merged.functions[0].claims[0].tables == ("AES_TE0", "AES_TE1")
    unmapped = build_inventory(catalog, [hit(catalog, "AES_TE0", "le", 0x100, kind="unmapped")],
                               table_refs={0x100: [(0x401000, "f")]})
    assert not unmapped.functions and not unmapped.tables[0].mapped


def test_pqc_hits_and_exact_tables(catalog):
    exact = hit(catalog, "MLKEM_ZETAS", "le", 0x400100)
    same = PqcHit(0x400100, 0x100, "segment", "mlkem", "zetas", "plain", 2, "le", 128, 128, 1.0, True, "MLKEM_ZETAS")
    other = PqcHit(0x400800, 0x800, "segment", "mldsa", "zetas", "mont_signed", 4, "le", 256, 250, 0.98, False,
                   "MLDSA_ZETAS_MONT_SIGNED")
    inventory = build_inventory(catalog, [exact], [same, other])
    assert [(t.name, t.source, t.level) for t in inventory.tables] == [
        ("MLKEM_ZETAS", "pattern", Level.HIGH), ("MLDSA_ZETAS_MONT_SIGNED", "pqc", Level.MEDIUM)]
    assert "reordered" in inventory.tables[1].detail and inventory.tables[1].signed
    partial = TableHit(0x400100, 0x100, "segment", exact.pid, 64, False)
    replaced = build_inventory(catalog, [partial], [same])
    assert [(t.source, t.complete) for t in replaced.tables] == [("pqc", True)]


def test_function_claims_merge_and_groups_drop_when_members_are_claimed(catalog):
    sha = finding(catalog, C["SHA256_IV"] + C["SHA256_K"][:8])
    duplicate = finding(catalog, C["SHA256_K"][8:12])
    inventory = build_inventory(catalog, [], findings=[sha, duplicate])
    (function,) = inventory.functions
    assert len(function.claims) == 1 and len(function.claims[0].constants) == 20
    assert inventory.algorithms[0].functions == 1  # both findings are the same function


def test_skipped_limits_and_stats_are_kept(catalog):
    inventory = build_inventory(catalog, [], skipped={"functions without MLIL": 3}, limits=[Limit("x", "y")],
                                stats={"bytes scanned": 10})
    assert inventory.empty and inventory.skipped["functions without MLIL"] == 3
    assert inventory.limits == (Limit("x", "y"),) and inventory.stats["bytes scanned"] == 10
    with pytest.raises(TypeError):
        inventory.stats["new"] = 1  # type: ignore[index]


def test_annotation_plan_native_and_foreign_order(catalog):
    inventory = build_inventory(catalog, [hit(catalog, "AES_TE0", "le", 0x400100), hit(catalog, "SHA256_K", "be", 0x400800),
                                          hit(catalog, "AES_SBOX", "u8", 0x401000),
                                          hit(catalog, "AES_TE0", "le", 0x100, kind="unmapped")],
                                findings=[finding(catalog, C["SHA1_K"], [("rol", 5, 4), ("rol", 30, 4)], 0x402000, "sha1"),
                                          finding(catalog, [0x9E3779B9], start=0x403000)])
    plan = annotation_plan(inventory, Level.MEDIUM, "le")
    types = {e.address: e for e in plan if isinstance(e, TypeTable)}
    assert types[0x400100] == TypeTable(0x400100, 4, 256, False, True)
    assert types[0x400800] == TypeTable(0x400800, 1, 256, False, False)
    assert types[0x401000] == TypeTable(0x401000, 1, 256, False, True)
    assert 0x100 not in types  # unmapped bytes are only reported
    assert NameTable(0x400100, "AES_TE0") in plan
    comments = [e for e in plan if isinstance(e, Comment) and e.address == 0x400800]
    assert "typed as bytes" in comments[0].text
    assert [e.start for e in plan if isinstance(e, TagFunction)] == [0x402000]  # the TEA delta alone stays low
    (render,) = [e for e in plan if isinstance(e, RenderMap)]
    assert render.start == 0x402000 and (0x5A827999, 4, "SHA1_K0") in render.entries
    assert any(isinstance(e, TagData) for e in plan)
    low = annotation_plan(inventory, Level.LOW, "be")
    assert any(isinstance(e, TagFunction) and e.start == 0x403000 for e in low)
    assert next(e for e in low if isinstance(e, TypeTable) and e.address == 0x400800).native
    raw = annotation_plan(inventory, Level.MEDIUM, "le", kinds=("unmapped",))
    assert {e.address for e in raw if isinstance(e, NameTable)} == {0x100}


def test_describe_layout():
    assert describe_layout("u8", 1, None) == "bytes"
    assert describe_layout("bn_be", 1, None) == "a big-endian byte string"
    assert describe_layout("le", 4, "le") == "32-bit little-endian words"
    assert "high word first" in describe_layout("hl_le", 4, "le")
    assert "low word first" in describe_layout("lh_be", 4, "be")
    assert "twice" in describe_layout("dbl_be", 4, "be")
    assert describe_layout("dup16_le", 8, "le") == "64-bit little-endian words, each 16-byte row stored twice"
    assert "odd bits first" in describe_layout("ilv_oe_le", 4, "le")
    assert describe_layout("w8_ms_le", 8, "le") == "64-bit little-endian limbs, most significant first"
    assert describe_layout("mystery", 4, None) == "mystery"


# --------------------------------------------------------------------------- location cap


def test_location_cap_keeps_tables_first_and_counts_the_rest(catalog):
    from crypto_finder.core.inventory import MAX_LOCATIONS
    tables = [hit(catalog, "AES_TE0", "le", 0x500000 + 0x1000 * i) for i in range(3)]
    tables.append(hit(catalog, "AES_TE1", "le", 0x100, kind="unmapped"))
    refs = {0x500000: [(0x401000 + 0x10 * i, f"f{i}") for i in range(MAX_LOCATIONS + 5)]}
    inventory = build_inventory(catalog, tables, table_refs=refs)
    aes = next(a for a in inventory.algorithms if a.name == "AES")
    kinds = [kind for kind, _location, _context in aes.locations]
    assert aes.locations_total == 4 + MAX_LOCATIONS + 5 and aes.locations_dropped == 9
    assert len(aes.locations) == MAX_LOCATIONS and kinds.count("table") == 3 and kinds.count("file-offset") == 1
    assert aes.locations == tuple(sorted(aes.locations, key=lambda loc: (loc[0], loc[1])))


def test_location_cap_keeps_tables_found_at_file_offsets(catalog):
    """A table outside the segments is table evidence: the cut drops functions before it."""
    from crypto_finder.core.inventory import MAX_LOCATIONS
    tables = [hit(catalog, "AES_TE0", "le", 0x500000), hit(catalog, "AES_TE1", "le", 0x9100, kind="unmapped")]
    refs = {0x500000: [(0x401000 + 0x10 * i, f"f{i}") for i in range(70)]}
    aes = next(a for a in build_inventory(catalog, tables, table_refs=refs).algorithms if a.name == "AES")
    kinds = [kind for kind, _location, _context in aes.locations]
    assert len(aes.locations) == MAX_LOCATIONS and aes.locations_dropped == 72 - MAX_LOCATIONS
    assert kinds.count("table") == 1 and kinds.count("file-offset") == 1
    assert ("file-offset", 0x9100) in [(kind, location) for kind, location, _context in aes.locations]


def test_location_lists_under_the_cap_are_whole(catalog):
    inventory = build_inventory(catalog, [hit(catalog, "AES_TE0", "le", 0x400100)])
    aes = inventory.algorithms[0]
    assert aes.locations_total == 1 and aes.locations_dropped == 0
