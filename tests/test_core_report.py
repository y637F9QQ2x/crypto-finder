from __future__ import annotations

import json

import synth
from crypto_finder.core.catalog import sha_constants
from crypto_finder.core.code import FunctionFacts, score_function
from crypto_finder.core.errors import Limit
from crypto_finder.core.families import Level
from crypto_finder.core.inventory import build_inventory
from crypto_finder.core.pqc import PqcHit
from crypto_finder.core.report import (COMMENT_PREFIX, REPORT_FORMAT, hexs, markdown_report, md_escape, merge_comment,
                                       plain, plaintext_report, report_json, strip_comment)
from crypto_finder.core.scan import TableHit

C = sha_constants()
HOSTILE = "evil|name`with\nnewline\x00and <b>html</b> # * _ [x] &" + "A" * 400


def inventory(catalog, name="sha_init"):
    te = synth.pattern(catalog, "AES_TE0", "le")
    crc = synth.pattern(catalog, "CRC32_TABLE", "le")
    sha = FunctionFacts.create(0x402000, name, [(v, 4, 0) for v in C["SHA1_K"]], [("rol", 5, 4), ("rol", 30, 4)])
    tea = FunctionFacts.create(0x403000, "hash_combine", [(0x9E3779B9, 4, 0)], [])
    pqc = PqcHit(0x404000, 0x4000, "segment", "mlkem", "zetas", "mont_signed", 2, "le", 128, 128, 1.0, False,
                 "MLKEM_ZETAS_MONT_SIGNED")
    return build_inventory(catalog, [TableHit(0x400100, 0x100, "segment", te.pid, te.length, True),
                                     TableHit(0x9000, 0x9000, "unmapped", crc.pid, crc.length, True)], [pqc],
                           [score_function(sha, catalog), score_function(tea, catalog)],
                           skipped={"functions without MLIL": 2, "zero": 0}, limits=[Limit("table-hits", "too many")])


def test_sanitizers():
    cleaned = plain(HOSTILE)
    assert "\n" not in cleaned and "\x00" not in cleaned and len(cleaned) == 200 and cleaned.endswith("...")
    escaped = md_escape(HOSTILE)
    for raw in ("|", "`", "<b>", "\n"):
        assert raw not in escaped.replace("\\|", "")
    assert "\\|" in escaped and "&lt;b&gt;" in escaped and plain("x" * 5000, 10) == "xxxxxxx..."
    assert hexs(None) is None and hexs(255) == "0xff"


def test_comment_merge_and_strip():
    existing = "user note\n[crypto-finder] old line"
    merged = merge_comment(existing, ["AES_TE0: AES", "two\nlines"])
    assert merged == f"user note\n{COMMENT_PREFIX} AES_TE0: AES\n{COMMENT_PREFIX} two lines"
    assert strip_comment(merged) == "user note" and strip_comment(None) == "" and strip_comment("") == ""
    assert merge_comment(None, ["x"]) == f"{COMMENT_PREFIX} x" and merge_comment(merged, []) == "user note"


def test_markdown_report_sections(catalog):
    text = markdown_report(inventory(catalog, HOSTILE), "Crypto Finder: a|b", "file`name", Level.MEDIUM,
                           [("Tables named", "1")])
    for heading in ("## Algorithms", "## Tables", "## ML-KEM and ML-DSA tables", "## Tables outside the mapped segments",
                    "## Functions", "## Low confidence (not annotated)", "## Changes", "## Skipped and limits"):
        assert heading in text, heading
    assert "file+0x9000" in text and r"AES\_TE0" in text and "TEA/XTEA/XXTEA/RC5/RC6" in text and "too many" in text
    for line in text.split("\n"):
        if line.startswith("|"):
            assert line.replace("\\|", "").count("|") in (4, 7, 8, 3), line
        assert "`" not in line and "\x00" not in line
    assert "functions without MLIL: 2" in text and "zero" not in text


def test_markdown_report_when_empty_and_with_low_threshold(catalog):
    empty = build_inventory(catalog, [])
    text = markdown_report(empty, "T", "f")
    assert "No cryptographic constants or tables were found." in text and "## Algorithms" not in text
    low = markdown_report(inventory(catalog), "T", "f", Level.LOW)
    assert "## Low confidence" not in low and r"hash\_combine" in low


def test_plaintext_report(catalog):
    text = plaintext_report(inventory(catalog, HOSTILE), "Title", "file", Level.MEDIUM, [("Tables named", "2")])
    assert text.endswith("\n") and "Algorithms:" in text and "Tables outside the mapped segments:" in text
    assert "ML-KEM and ML-DSA tables:" in text and "Functions:" in text and "Low confidence" in text
    assert "Skipped: functions without MLIL: 2" in text and "Limit: too many" in text and "Tables named: 2" in text
    assert all(ord(c) >= 32 for line in text.split("\n") for c in line)
    assert "No cryptographic constants" in plaintext_report(build_inventory(catalog, []), "T", "f")


def test_report_json_is_deterministic_and_complete(catalog):
    info = {"name": "app", "sha256": "ab" * 32, "image_base": 0x400000, "arch": "x86_64"}
    settings = {"scanData": True, "minConfidence": "medium"}
    doc = report_json(inventory(catalog), info, settings)
    assert doc["format"] == REPORT_FORMAT and doc["version"] == 1 and doc["file"]["image_base"] == "0x400000"
    assert list(doc["file"]) == sorted(info) and list(doc["settings"]) == sorted(settings)
    unmapped = next(t for t in doc["tables"] if t["region"] == "unmapped")
    assert unmapped["address"] is None and unmapped["file_offset"] == "0x9000"
    mapped = next(t for t in doc["tables"] if t["name"] == "AES_TE0")
    assert mapped["address"] == "0x400100" and mapped["element_size"] == 4 and mapped["byte_order"] == "le"
    function = next(f for f in doc["functions"] if f["start"] == "0x402000")
    assert function["claims"][0]["labels"][0][0].startswith("0x") and function["claims"][0]["fingerprints"]
    algorithm = next(a for a in doc["algorithms"] if a["name"] == "SHA-1")
    assert algorithm["primitive"] == "hash" and algorithm["locations"][0]["location"] == "0x402000"
    assert next(a for a in doc["algorithms"] if a["id"] == "tea+xtea+xxtea+rc5+rc6")["primitive"] == "block-cipher"
    assert doc["skipped"]["functions without MLIL"] == 2 and doc["limits"] == [{"name": "table-hits", "detail": "too many"}]
    assert json.dumps(doc, sort_keys=False) == json.dumps(report_json(inventory(catalog), info, settings))


# ---------------------------------------------------------------------------
# Location counts and long lists


def test_json_algorithms_count_their_locations(catalog):
    document = report_json(inventory(catalog), {"name": "x"}, {})
    for algorithm in document["algorithms"]:
        assert algorithm["locations_total"] == len(algorithm["locations"])
        assert algorithm["locations_truncated"] is False
    from dataclasses import replace
    base = inventory(catalog)
    cut = replace(base, algorithms=tuple(replace(a, locations_total=len(a.locations) + 7) for a in base.algorithms))
    algorithm = report_json(cut, {"name": "x"}, {})["algorithms"][0]
    assert algorithm["locations_truncated"] is True and algorithm["locations_total"] == len(algorithm["locations"]) + 7


def test_long_fingerprint_and_table_lists_say_how_many_there_are(catalog):
    from crypto_finder.core.code import Claim
    from crypto_finder.core.inventory import FunctionRecord
    from crypto_finder.core.report import _claim_text
    fingerprints = tuple(("rol", n, 8) for n in range(1, 10))
    claim = Claim(("sha3",), Level.HIGH, (), fingerprints, tuple(f"T{n}" for n in range(6)), ())
    (text,) = _claim_text(FunctionRecord(0x401000, "f", (claim,)), Level.LOW)
    assert "rol 6, ... (9 in all)" in text and "T3, ... (6 in all)" in text
    short = Claim(("sha3",), Level.HIGH, (), fingerprints[:2], ("T0",), ())
    (text,) = _claim_text(FunctionRecord(0x401000, "f", (short,)), Level.LOW)
    assert "in all" not in text and text.endswith("uses T0")
