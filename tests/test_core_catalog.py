from __future__ import annotations

import os
import time
from array import array

import pytest

from crypto_finder.core import catalog as cat
from crypto_finder.core.catalog import (ANCHOR, GOOD_DISTINCT, MIN_DISTINCT, CodeRef, TableSpec, build_catalog,
                                        group_name, is_generic, layout_info, serialize)
from crypto_finder.core.families import by_id


def test_build_is_fast_and_deterministic():
    # CPU-time algorithmic-regression guard, not a benchmark: process_time ignores other processes' load.
    started = time.process_time()
    first = build_catalog()
    if os.environ.get("CRYPTO_FINDER_PERF"):
        assert time.process_time() - started < 5
    second = build_catalog()
    assert [p.data for p in first.patterns] == [p.data for p in second.patterns]
    assert len(build_catalog(include_pqc=False).patterns) < len(first.patterns)
    assert not build_catalog(include_pqc=False).pqc_sets


def test_pattern_ids_and_merged_ambiguity_groups(catalog):
    assert [p.pid for p in catalog.patterns] == list(range(len(catalog.patterns)))
    datas = [p.data for p in catalog.patterns]
    assert len(datas) == len(set(datas))
    merged = {p.name: p for p in catalog.patterns if len(p.labels) > 1}
    assert {"MD4_MD5_IV", "SHA1_RIPEMD160_IV", "SHA256_BLAKE2S_IV", "SHA512_BLAKE2B_IV", "CHACHA20_SALSA20_SIGMA",
            "CHACHA20_SALSA20_TAU", "BLAKE2S_BLAKE2B_SIGMA"} <= set(merged)
    assert merged["SHA256_BLAKE2S_IV"].families == ("sha256", "blake2s")


def test_anchors_lie_inside_min_bytes_and_match_the_native_key(catalog):
    code = catalog.typecode
    low_entropy = set()
    for p in catalog.patterns:
        assert 0 <= p.anchor_off and p.anchor_off + ANCHOR <= p.min_bytes <= p.length
        assert p.anchor == p.data[p.anchor_off:p.anchor_off + ANCHOR]
        assert p.key == array(code, p.anchor[:4])[0] and p.key in catalog.keys and p.pid in catalog.by_key[p.key]
        assert len(set(p.anchor)) >= MIN_DISTINCT and len(set(p.anchor[:4])) >= 2
        if len(set(p.anchor)) < GOOD_DISTINCT:
            low_entropy.add(p.name)
    assert low_entropy <= {"KECCAK_RC", "ED25519_BY_R51", "ED25519_BY_R25"}


def test_min_bytes_exceed_shared_prefixes(catalog):
    by_name = {}
    for p in catalog.patterns:
        by_name.setdefault((p.name, p.layout), p)
    assert by_name[("MD4_MD5_IV", "le")].min_bytes == 16
    assert by_name[("SHA1_RIPEMD160_IV", "le")].min_bytes == 20
    assert by_name[("CRC32_SLICE8_TABLES", "le")].min_bytes > 1024
    assert by_name[("DES_SBOXES", "u8")].min_bytes > 64
    assert by_name[("AES_TE0", "le")].min_bytes == cat.MIN_PREFIX
    for left in catalog.patterns:
        assert left.min_bytes == left.length or left.min_bytes >= cat.MIN_PREFIX


def test_layouts_serialize_as_described():
    table = TableSpec("T", "sha512", (0x0102030405060708,), 8)
    assert serialize(table, "le") == bytes.fromhex("0807060504030201")
    assert serialize(table, "be") == bytes.fromhex("0102030405060708")
    assert serialize(table, "hl_le") == bytes.fromhex("0403020108070605")
    assert serialize(table, "lh_be") == bytes.fromhex("0506070801020304")
    assert len(serialize(table, "ilv_eo_le")) == 8 and serialize(table, "ilv_eo_be") != serialize(table, "ilv_oe_be")
    rows = TableSpec("R", "sha256", tuple(range(1, 9)), 4)
    duplicated = serialize(rows, "dup16_le")
    assert duplicated[:32] == serialize(TableSpec("R", "sha256", (1, 2, 3, 4), 4), "le") * 2 and len(duplicated) == 64
    assert serialize(TableSpec("Q", "sha512", (1, 2), 8), "dup16_be") == serialize(TableSpec("Q", "sha512", (1, 2), 8),
                                                                                  "be") * 2
    word = TableSpec("W", "aes", (0x11223344,), 4)
    assert serialize(word, "dbl_le") == bytes.fromhex("4433221144332211")
    assert serialize(word, "dbl_be") == bytes.fromhex("1122334411223344")
    big = TableSpec("B", "p256", (0x0102030405060708,), 8)
    assert serialize(big, "bn_be") == bytes.fromhex("0102030405060708")
    assert serialize(big, "bn_le") == bytes.fromhex("0807060504030201")
    assert serialize(big, "w4_ms_le") == bytes.fromhex("0403020108070605")
    assert serialize(big, "w4_ls_be") == bytes.fromhex("0506070801020304")
    signed = TableSpec("S", "mlkem", (-1,), 2, True)
    assert serialize(signed, "le") == b"\xff\xff" and serialize(TableSpec("U", "aes", (0x1FF,), 1), "u8") == b"\xff"
    with pytest.raises(ValueError):
        serialize(word, "zz")


def test_layout_info():
    assert layout_info("u8", 1) == (1, None) and layout_info("bn_le", 32) == (1, None)
    assert layout_info("le", 4) == (4, "le") and layout_info("w8_ls_be", 32) == (8, "be")
    assert layout_info("hl_le", 8) == (4, "le") and layout_info("ilv_oe_be", 8) == (4, "be")
    assert layout_info("dbl_be", 4) == (4, "be") and layout_info("dup16_le", 8) == (8, "le")
    with pytest.raises(ValueError):
        layout_info("other", 4)


def test_group_names():
    assert group_name(["SHA256_IV", "BLAKE2S_IV"]) == "SHA256_BLAKE2S_IV"
    assert group_name(["MD4_IV0", "MD5_IV0"]) == "MD4_MD5_IV0"
    assert group_name(["TEA_DELTA", "RC5_Q32"]) == "TEA_DELTA_RC5_Q32"
    assert group_name(["A", "A"]) == "A" and group_name(["X_K_TABLE", "Y_K_TABLE"]) == "X_Y_K_TABLE"


def test_generic_values_are_not_indexed(catalog):
    for value in (0, 1, 0xFF, 0xFFFF, 0x80000000, 0x55555555, 0x0F0F0F0F, 0x01010101, 0xFFFFFFFF, 0xFFFFFFFE,
                  0x5555555555555555, 0x00FF00FF00FF00FF):
        assert is_generic(value, 64 if value > 0xFFFFFFFF else 32)
        assert value not in catalog.code_index
    assert not is_generic(0x5A827999, 32) and not is_generic(0x428A2F98D728AE22, 64)
    assert is_generic(0xFFFFFFFFFFFFFF00, 64)  # a small negative number


def test_code_index_variants(catalog):
    index = catalog.code_index

    def refs(value):
        return {(r.family, r.name, r.variant) for r in index.get(value, ())}

    assert ("sha1", "SHA1_K0", "plain") in refs(0x5A827999)
    assert ("tea", "TEA_DELTA", "negated") in refs(0x61C88647)
    assert ("sha1", "SHA1_K0", "byteswapped") in refs(0x9979825A)
    hi = [r for r in index[0x428A2F98] if r.family == "sha512"]
    assert hi and hi[0].variant == "hi" and hi[0].partner == 0xD728AE22
    lo = [r for r in index[0xD728AE22] if r.family == "sha512"]
    assert lo[0].variant == "lo" and lo[0].partner == 0x428A2F98
    assert any(r.variant in ("even", "odd") for refs_ in index.values() for r in refs_ if r.family == "sha3")
    assert CodeRef("sha1", "SHA1_K0", 4, "negated").label == "-SHA1_K0"
    assert CodeRef("sha1", "SHA1_K0", 4, "byteswapped").label == "bswap(SHA1_K0)"
    assert CodeRef("sha512", "SHA512_K0", 4, "hi", 1).label == "SHA512_K0_HI"


def test_every_family_has_evidence(catalog):
    families = set(by_id())
    with_tables = {f for p in catalog.patterns for f in p.families}
    with_code = {r.family for refs in catalog.code_index.values() for r in refs}
    assert families == with_tables | with_code
    assert {"aes", "des", "twofish", "p256", "mlkem", "mldsa", "rsa_pkcs1", "dh_modp", "crc16"} <= with_tables
    assert {"tea", "xtea", "xxtea", "rc5", "rc6", "mt19937", "mt19937_64"} <= with_code


def test_pqc_sets(catalog):
    sizes = {(s.table.family, s.table.table): s.length for s in catalog.pqc_sets}
    assert sizes[("mlkem", "zetas")] == 128 and sizes[("mlkem", "gammas")] == 128 and sizes[("mldsa", "zetas")] == 256
    assert all(len(s.members) >= s.length - 1 for s in catalog.pqc_sets)


def test_pattern_helpers(catalog):
    first = catalog.pattern(0)
    assert first is catalog.patterns[0] and first.length == len(first.data)
    assert catalog.max_pattern_len == max(p.length for p in catalog.patterns) == 8192


def test_unknown_families_are_rejected(monkeypatch):
    monkeypatch.setattr(cat, "table_specs", lambda include_pqc=True: (TableSpec("X", "nope", (1, 2), 4),))
    with pytest.raises(ValueError):
        build_catalog()
    monkeypatch.setattr(cat, "table_specs", lambda include_pqc=True: (TableSpec("X", "aes", tuple(range(1, 9)), 1, layouts=("u8",)),))
    monkeypatch.setattr(cat, "code_specs", lambda: (cat.CodeSpec("Y", "nope", 0x12345678, 4),))
    with pytest.raises(ValueError):
        build_catalog()


def test_the_dropped_tables_are_exactly_the_known_low_entropy_ones(catalog):
    """ED25519_BY (4/5 mod p, 0x6666...6658) has no 8 bytes with three distinct values in any byte-string layout;
    its radix-limb forms stay.  Any other table losing its anchor would fail here instead of silently."""
    layouts = ("bn_be", "bn_le", "w4_ms_le", "w4_ls_be", "w8_ms_le", "w8_ls_be")
    assert set(catalog.dropped) == {("ED25519_BY", layout) for layout in layouts}
    names = {p.name for p in catalog.patterns}
    assert {"ED25519_BY_R51", "ED25519_BY_R25"} <= names


def test_numbers_blowfish_p_and_ntt_tables_count_only_whole(catalog):
    for pattern in catalog.patterns:
        if pattern.layout in ("bn_be", "bn_le") or pattern.layout.startswith(("w4_", "w8_")) or \
                set(pattern.families) <= {"mlkem", "mldsa", "blowfish"} and pattern.name.startswith(("MLKEM", "MLDSA",
                                                                                                    "BLOWFISH_P")):
            assert pattern.min_bytes == pattern.length, (pattern.name, pattern.layout)
    sizes = {p.name: p.length for p in catalog.patterns if p.layout == "bn_be" and p.name.startswith("MODP")}
    assert sizes == {f"MODP{bits}_P": bits // 8 for bits in (768, 1024, 1536, 2048, 3072, 4096, 6144, 8192)}


def test_zero_wildcard_variants_of_the_ntt_tables(catalog):
    zetas = [p for p in catalog.patterns if p.name == "MLDSA_ZETAS_MONT_SIGNED" and p.layout == "le"]
    assert len(zetas) == 2 and {p.data[:4] for p in zetas} == {bytes(4), (-4186625 & 0xFFFFFFFF).to_bytes(4, "little")}
    assert len({p.data[4:] for p in zetas}) == 1
    gammas = [p for p in catalog.patterns if p.name == "MLKEM_GAMMAS" and p.layout == "le"]
    assert len(gammas) == 1  # every base-case root is read


def test_patterns_without_an_anchor_are_dropped(monkeypatch):
    monkeypatch.setattr(cat, "table_specs", lambda include_pqc=True: (TableSpec("Z", "aes", (0,) * 64, 1, layouts=("u8",)),
                                                                      TableSpec("A", "aes", tuple(range(1, 9)), 1,
                                                                                layouts=("u8",))))
    built = build_catalog()
    assert [p.name for p in built.patterns] == ["A"] and built.dropped == (("Z", "u8"),)


def test_des_sp_sets_and_sha512_t_ivs_are_searched(catalog):
    names = {(p.name, p.layout): p for p in catalog.patterns}
    for name in ("DES_SP", "DES_SP_ROL1"):
        for layout in ("le", "be"):
            pattern = names[(name, layout)]
            assert pattern.length == pattern.min_bytes == 2048 and pattern.families == ("des",)
    for name in ("SHA512_224_IV", "SHA512_256_IV"):
        assert {layout for n, layout in names if n == name} == {"le", "be", "hl_le", "lh_be"}
    assert not [n for n, _layout in catalog.dropped if n.startswith(("DES_SP", "SHA512_2"))]


def test_des_sp_set_and_sha512_256_iv_are_found_in_bytes(catalog):
    from crypto_finder.core.scan import scan_bytes
    sp = next(p for p in catalog.patterns if p.name == "DES_SP_ROL1" and p.layout == "le")
    iv = next(p for p in catalog.patterns if p.name == "SHA512_256_IV" and p.layout == "be")
    data = bytes(100) + sp.data + bytes(28) + iv.data + bytes(50)
    found = {(catalog.patterns[h.pid].name, h.address, h.complete) for h in scan_bytes(data, catalog).hits}
    assert ("DES_SP_ROL1", 100, True) in found and ("SHA512_256_IV", 100 + 2048 + 28, True) in found
    cut = bytes(100) + sp.data[:-4] + bytes(64)
    assert "DES_SP_ROL1" not in {catalog.patterns[h.pid].name for h in scan_bytes(cut, catalog).hits}
