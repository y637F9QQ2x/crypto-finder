"""One regression per capability the plugin adds: speed, per-function reporting, compiler variants, confidence,
coverage and output."""

from __future__ import annotations

import json
import os
import random
import time

import binaryninja as bn
import pytest

import synth
from crypto_finder import bn_adapter as adapter
from crypto_finder import plugin
from crypto_finder.core.catalog import sha_constants
from crypto_finder.core.code import FunctionFacts, analyze_functions, score_function
from crypto_finder.core.families import Level
from crypto_finder.core.pqc import pqc_tables
from crypto_finder.core.scan import scan_bytes

C = sha_constants()
TEA_OPS = [("shl", 4, 4), ("shr", 5, 4)]


@pytest.fixture(autouse=True)
def _plugin_state():
    plugin._register_settings()
    plugin._RUNNING.clear()
    adapter.RENDER.clear()
    yield
    adapter.RENDER.clear()


def labels(catalog, constants, ops=(), width=4):
    finding = score_function(FunctionFacts.create(0x1000, "f", [(v, width, 0) for v in constants], ops), catalog)
    return [] if finding is None else [c.label for c in finding.claims]


def test_gap1_speed_and_zero_fill_is_never_read(catalog):
    """A 32 MiB image (half random, half zero) plus a .bss segment: scanned fast, .bss never read."""
    rng = random.Random(1)
    half = 16 << 20
    data = rng.randbytes(half) + bytes(half)
    base = 0x10000000
    segments = [bn.Segment(base, len(data), bn.SegmentFlag.SegmentReadable, len(data), 0),
                bn.Segment(base + len(data), 64 << 20, bn.SegmentFlag.SegmentReadable, 0, len(data))]
    view = bn.BinaryView(data, start=base, segments=segments, raw=data)
    # CPU-time algorithmic-regression guard, not a benchmark: process_time ignores other processes' load.
    started = time.process_time()
    task = plugin.ScanTask(view, apply=False, options=plugin.Options.from_settings(view))
    task.start()
    elapsed = time.process_time() - started
    assert task.completed
    if os.environ.get("CRYPTO_FINDER_PERF"):
        assert elapsed < 30, elapsed
    bss = range(base + len(data), base + len(data) + (64 << 20))
    assert view.reads and not [r for r in view.reads if r[0] in bss]
    assert task.analysis.inventory.stats["bytes scanned"] == len(data)


def test_gap2_every_function_is_reported_and_none_hides_another(catalog):
    delta = 0x9E3779B9
    facts = [FunctionFacts.create(0x1000, "tea_enc", [(delta, 4, 0)], TEA_OPS),
             FunctionFacts.create(0x2000, "tea_dec", [(0xC6EF3720, 4, 0), (delta, 4, 0)], TEA_OPS),
             FunctionFacts.create(0x3000, "unrelated", [(C["SHA256_IV"][0], 4, 0)], []),
             FunctionFacts.create(0x4000, "sha_init", [(v, 4, 0) for v in C["SHA256_IV"]], [])]
    findings = {f.name: f for f in analyze_functions(facts, catalog)}
    assert findings["tea_enc"].claims[0].label == "TEA" and findings["tea_dec"].claims[0].label == "TEA"
    assert findings["sha_init"].claims[0].label == "SHA-256/BLAKE2s"
    assert findings["sha_init"].level == Level.MEDIUM and findings["unrelated"].level == Level.LOW


def test_gap3_compiler_variants(catalog):
    assert labels(catalog, [0x61C88647], TEA_OPS) == ["TEA"]  # sum -= 0x61c88647
    swapped = [int.from_bytes(v.to_bytes(4, "big"), "little") for v in C["MD5_T"][:8]]
    assert labels(catalog, swapped) == ["MD5"]
    halves = [x for v in C["SHA512_K"][:6] for x in (v & 0xFFFFFFFF, v >> 32)]
    assert labels(catalog, halves) == ["SHA-512"]
    assert labels(catalog, [0xFFFFFFFF9E3779B9], width=8) == ["TEA/XTEA/XXTEA/RC5/RC6"]  # sign-extended
    data, _placed = synth.image(catalog, [("AES_TE0", "be"), ("AES_TE2", "le"), ("AES_TE0_DOUBLED", "dbl_le"),
                                          ("AES_TE", "le"), ("KECCAK_RC", "ilv_eo_le"), ("P256_N", "w8_ls_be"),
                                          ("SHA512_K", "dup16_le")])
    names = {catalog.patterns[h.pid].name for h in scan_bytes(data, catalog, pqc=False).hits}
    assert names == {"AES_TE0", "AES_TE2", "AES_TE0_DOUBLED", "AES_TE", "KECCAK_RC", "P256_N", "SHA512_K"}


def test_gap4_disambiguation_and_confidence(catalog):
    assert labels(catalog, C["MD_IV"] + C["MD5_T"][:8]) == ["MD5"]  # not also SHA-1
    assert labels(catalog, C["SHA256_IV"]) == ["SHA-256/BLAKE2s"]
    assert labels(catalog, C["SHA256_IV"] + C["SHA256_K"][:8]) == ["SHA-256"]
    assert labels(catalog, C["SHA256_K"][:16]) == ["SHA-256"]  # not SHA-512
    halves = [x for v in C["SHA512_K"][:8] for x in (v >> 32, v & 0xFFFFFFFF)]
    assert labels(catalog, halves) == ["SHA-512"]
    assert labels(catalog, [0x9E3779B9]) == ["TEA/XTEA/XXTEA/RC5/RC6"]  # golden-ratio hashing stays low


def test_gap5_newly_covered_families(catalog):
    items = [("SHA256_K", "le"), ("SHA1_K", "be"), ("KECCAK_RC", "le"), ("BLAKE2B_SIGMA_12", "u8"),
             ("CAMELLIA_SIGMA", "be"), ("TWOFISH_Q0", "u8"), ("WHIRLPOOL_C3", "be"), ("CRC64_XZ_TABLE", "le")]
    data, placed = synth.image(catalog, items, size=0x40000)
    rng = random.Random(4)
    kem = next(t for t in pqc_tables() if t.name == "MLKEM_ZETAS_MONT_SIGNED")
    dsa = next(t for t in pqc_tables() if t.name == "MLDSA_ZETAS_MONT_SIGNED")
    blob = bytearray(data)
    kem_bytes = b"".join((v & 0xFFFF).to_bytes(2, "little") for v in kem.values)
    dsa_bytes = b"".join((v & 0xFFFFFFFF).to_bytes(4, "little") for v in dsa.values)
    blob[0x30000:0x30000 + 256] = synth.shuffled_blocks(kem_bytes, 2, rng)
    blob[0x32000:0x32000 + 1024] = synth.shuffled_blocks(dsa_bytes, 4, rng)
    result = scan_bytes(bytes(blob), catalog)
    families = {f for h in result.hits for f in catalog.patterns[h.pid].families} | {h.scheme for h in result.pqc}
    assert {"sha256", "sha1", "sha3", "blake2b", "camellia", "twofish", "whirlpool", "crc64", "mlkem",
            "mldsa"} <= families
    chacha = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    assert labels(catalog, chacha, [("rol", 16, 4), ("rol", 12, 4), ("rol", 8, 4), ("rol", 7, 4)]) == ["ChaCha20"]
    assert labels(catalog, [], [("rol", 16, 4), ("rol", 12, 4), ("rol", 8, 4), ("rol", 7, 4)]) == ["ChaCha20"]


def test_gap6_output_types_labels_reports_cbom_and_overlays(catalog, tmp_path):
    rng = random.Random(6)
    te = synth.pattern(catalog, "AES_TE0", "le")
    crc = synth.pattern(catalog, "CRC32_TABLE", "le")
    image = bytearray(rng.randbytes(0x8000))
    image[0x1000:0x1000 + te.length] = te.data
    overlay = rng.randbytes(0x200) + crc.data
    raw = bytes(0x400) + bytes(image) + overlay
    view = synth.view(bytes(image), segments=[bn.Segment(0x400000, len(image), bn.SegmentFlag.SegmentReadable,
                                                         len(image), 0x400)], raw=raw)
    synth.add_function(view, 0x402000, "sha1_block", [(v, 4) for v in C["SHA1_K"]], [("rol", 5, 4), ("rol", 30, 4)])
    task = plugin.scan_command(view)
    assert task.completed and str(view.get_data_var_at(0x401000).type) == "uint32_t[0x100]"
    maps = adapter.RENDER.get(adapter.view_key(view))
    assert maps[0x402000][(4, 0x5A827999)] == "SHA1_K0"
    tokens = bn.HighLevelILTokenEmitter()
    instr = bn.HighLevelILInstruction(bn.HighLevelILFunction(view.get_function_at(0x402000)))
    assert adapter.render_constant(instr, bn.Type.int(4, False), 0x5A827999, tokens)
    assert tokens.text == "0x5a827999 /* SHA1_K0 */"
    report = view.query_metadata(adapter.METADATA_KEY)["report"]
    overlay_entry = next(t for t in report["tables"] if t["name"] == "CRC32_TABLE")
    assert overlay_entry["region"] == "unmapped" and overlay_entry["file_offset"] == hex(0x400 + len(image) + 0x200)
    for kind, command in (("json", plugin.export_json_command), ("cbom", plugin.export_cbom_command)):
        target = tmp_path / f"out.{kind}.json"
        bn.queue_response("get_save_filename_input", str(target))
        assert command(view).completed
        document = json.loads(target.read_text(encoding="utf-8"))
        assert document.get("format") == "crypto-finder-report" or document.get("bomFormat") == "CycloneDX"
