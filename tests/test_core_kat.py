"""Known-answer tests: every generated table drives a reference implementation to a published result."""

from __future__ import annotations

import binascii
import hashlib
import zlib

import pytest

import refimpl
from crypto_finder.core import mathgen as mg
from crypto_finder.core import pqc, spec
from crypto_finder.core.catalog import (TableSpec, camellia_sigma, crc_slicing, sha_constants, table_specs,
                                        twofish_q, whirlpool_tables, _blowfish_words)

MESSAGES = (b"", b"a" * 55, b"b" * 56, bytes(range(64)), bytes(i * 7 & 0xFF for i in range(1000)))


@pytest.fixture(scope="module")
def tables():
    return {t.name: t for t in table_specs()}


def test_md5_with_generated_iv_and_t(tables):
    c = sha_constants()
    for message in MESSAGES:
        assert refimpl.md5(message, c["MD_IV"], c["MD5_T"]) == hashlib.md5(message).digest()
    assert tables["MD5_T"].elements == c["MD5_T"]


def test_md4_with_generated_constants():
    c = sha_constants()
    k2, k3 = c["SHA1_K"][0], c["SHA1_K"][1]
    assert refimpl.md4(b"", c["MD_IV"], k2, k3).hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"  # RFC 1320 A.5
    assert refimpl.md4(b"abc", c["MD_IV"], k2, k3).hex() == "a448017aaf21d8525fc10ae87aa6729d"
    assert refimpl.md4(b"message digest", c["MD_IV"], k2, k3).hex() == "d9130a8164549fe818874806e1c7014b"


def test_sha1_with_generated_iv_and_k():
    c = sha_constants()
    for message in MESSAGES:
        assert refimpl.sha1(message, c["SHA1_IV"], c["SHA1_K"]) == hashlib.sha1(message).digest()


def test_sha224_and_sha256_with_generated_constants():
    c = sha_constants()
    assert len(c["SHA256_K"]) == 64
    for message in MESSAGES:
        assert refimpl.sha256(message, c["SHA256_IV"], c["SHA256_K"]) == hashlib.sha256(message).digest()
        assert refimpl.sha256(message, c["SHA224_IV"], c["SHA256_K"], 7) == hashlib.sha224(message).digest()


def test_sha384_and_sha512_with_generated_constants():
    c = sha_constants()
    assert len(c["SHA512_K"]) == 80
    for message in MESSAGES:
        assert refimpl.sha512(message, c["SHA512_IV"], c["SHA512_K"]) == hashlib.sha512(message).digest()
        assert refimpl.sha512(message, c["SHA384_IV"], c["SHA512_K"], 6) == hashlib.sha384(message).digest()


def test_keccak_with_generated_round_constants():
    rc = mg.keccak_rc()
    for message in (b"", b"abc", bytes(range(200))):
        assert refimpl.keccak_sponge(message, 136, 0x06, 32, rc) == hashlib.sha3_256(message).digest()
        assert refimpl.keccak_sponge(message, 168, 0x1F, 40, rc) == hashlib.shake_128(message).digest(40)


def test_blake2_with_generated_sigma_and_iv():
    c = sha_constants()
    for message in (b"", b"abc", bytes(range(200))):
        assert refimpl.blake2(message, c["SHA256_IV"], spec.BLAKE2_SIGMA, False, 32) == \
            hashlib.blake2s(message).digest()
        assert refimpl.blake2(message, c["SHA512_IV"], spec.BLAKE2_SIGMA, True, 64) == \
            hashlib.blake2b(message).digest()


def test_crc_tables_against_zlib_binascii_and_check_values(tables):
    check = b"123456789"
    crc32 = tables["CRC32_TABLE"].elements
    for message in MESSAGES + (check,):
        assert refimpl.crc(message, crc32, 32, True, 0xFFFFFFFF, 0xFFFFFFFF) == zlib.crc32(message)
        assert refimpl.crc(message, tables["CRC16_CCITT_TABLE"].elements, 16, False, 0, 0) == \
            binascii.crc_hqx(message, 0)
    assert refimpl.crc(check, tables["CRC16_ARC_TABLE"].elements, 16, True, 0, 0) == 0xBB3D
    assert refimpl.crc(check, tables["CRC16_CCITT_TABLE"].elements, 16, False, 0xFFFF, 0) == 0x29B1
    assert refimpl.crc(check, tables["CRC16_KERMIT_TABLE"].elements, 16, True, 0, 0) == 0x2189
    assert refimpl.crc(check, tables["CRC32_BZIP2_TABLE"].elements, 32, False, 0xFFFFFFFF, 0xFFFFFFFF) == 0xFC891918
    assert refimpl.crc(check, tables["CRC32C_TABLE"].elements, 32, True, 0xFFFFFFFF, 0xFFFFFFFF) == 0xE3069283
    assert refimpl.crc(check, tables["CRC64_XZ_TABLE"].elements, 64, True, (1 << 64) - 1, (1 << 64) - 1) == \
        0x995DC9BBDF1939FA
    assert refimpl.crc(check, tables["CRC64_ECMA_TABLE"].elements, 64, False, 0, 0) == 0x6C40DF5F0B497347


def test_crc32_slicing_tables_compute_the_same_crc():
    table = mg.crc_table(32, 0x04C11DB7, True)
    sliced = crc_slicing(table, 8)
    t = [sliced[256 * k:256 * (k + 1)] for k in range(8)]
    data = bytes(range(256)) * 3
    value = 0xFFFFFFFF
    for offset in range(0, len(data), 8):
        chunk = data[offset:offset + 8]
        low = value ^ int.from_bytes(chunk[:4], "little")
        high = int.from_bytes(chunk[4:], "little")
        value = (t[7][low & 0xFF] ^ t[6][(low >> 8) & 0xFF] ^ t[5][(low >> 16) & 0xFF] ^ t[4][low >> 24]
                 ^ t[3][high & 0xFF] ^ t[2][(high >> 8) & 0xFF] ^ t[1][(high >> 16) & 0xFF] ^ t[0][high >> 24])
    assert value ^ 0xFFFFFFFF == zlib.crc32(data)


def _aes(tables):
    sbox = tables["AES_SBOX"].elements
    inv = tables["AES_INV_SBOX"].elements
    rcon = tables["AES_RCON"].elements
    te = [tables[f"AES_TE{k}"].elements for k in range(4)]
    td = [tables[f"AES_TD{k}"].elements for k in range(4)]
    return sbox, inv, rcon, te, td


def test_aes_fips197_vector_through_sbox_and_t_tables(tables):
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    cipher = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")  # FIPS 197 C.1
    sbox, inv, rcon, te, td = _aes(tables)
    assert refimpl.aes_encrypt_sbox(plain, key, sbox, rcon) == cipher
    assert refimpl.aes_encrypt_ttable(plain, key, sbox, rcon, te) == cipher
    assert refimpl.aes_decrypt_ttable(cipher, key, sbox, inv, rcon, td) == plain
    assert sorted(sbox) == list(range(256)) and all(inv[sbox[x]] == x for x in range(256))
    assert sbox[:4] == (0x63, 0x7C, 0x77, 0x7B) and rcon == (1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def test_aes_doubled_and_interleaved_tables(tables):
    _sbox, _inv, _rcon, te, td = _aes(tables)
    assert tables["AES_TE0_DOUBLED"].elements == te[0] and tables["AES_TD0_DOUBLED"].elements == td[0]
    interleaved = tables["AES_TE"].elements
    assert all(interleaved[4 * x + k] == te[k][x] for x in range(256) for k in range(4))
    assert all(tables["AES_TD"].elements[4 * x + k] == td[k][x] for x in range(256) for k in range(4))
    assert te[0][0] == 0xC66363A5 and td[0][0] == 0x51F4A750


def _des_tables(tables):
    return dict(ip=tables["DES_IP"].elements, fp=tables["DES_FP"].elements, e=tables["DES_E"].elements,
                p=tables["DES_P"].elements, pc1=tables["DES_PC1"].elements, pc2=tables["DES_PC2"].elements,
                shifts=spec.DES_SHIFTS, sboxes=[tables[f"DES_S{i}"].elements for i in range(1, 9)])


def test_des_worked_example(tables):
    t = _des_tables(tables)
    assert refimpl.des_encrypt(0x0123456789ABCDEF, 0x133457799BBCDFF1, **t) == 0x85E813540F0AB405
    assert refimpl.des_encrypt(0x4E6F772069732074, 0x0123456789ABCDEF, **t) == 0x3FA40E8A984D4815


def test_des_indexed_sboxes_match_the_spec_order(tables):
    for number in range(1, 9):
        box = tables[f"DES_S{number}"].elements
        indexed = tables[f"DES_S{number}_INDEXED"].elements
        for six in range(64):
            assert indexed[six] == box[16 * (((six >> 4) & 2) | (six & 1)) + ((six >> 1) & 15)]
    assert tables["DES_SBOXES"].elements[64:128] == tables["DES_S2"].elements


def test_blowfish_zero_key_vector():
    words = _blowfish_words()
    p, s = words[:18], [words[18 + 256 * i:18 + 256 * (i + 1)] for i in range(4)]
    assert p[0] == 0x243F6A88 and s[0][0] == 0xD1310BA6 and s[3][255] == 0x3AC372E6
    assert refimpl.blowfish_encrypt(0, bytes(8), p, s) == 0x4EF997456198DD78
    assert refimpl.blowfish_encrypt(0xFFFFFFFFFFFFFFFF, b"\xff" * 8, p, s) == 0x51866FD5B85ECB8A


def test_whirlpool_digest_of_the_empty_string():
    sbox, tables, rc = whirlpool_tables()
    expected = ("19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a73e83be698b288febcf88e3e03c4f0757"
                "ea8964e59b63d93708b138cc42a66eb3")
    assert refimpl.whirlpool(b"", tables, rc).hex() == expected
    assert sbox[:8] == (0x18, 0x23, 0xC6, 0xE8, 0x87, 0xB8, 0x01, 0x4F) and tables[0][0] == 0x18186018C07830D8


def test_mersenne_twister_10000th_outputs():
    assert refimpl.mt19937(5489, 10000, spec.MT19937) == 4123659995
    assert refimpl.mt19937_64(5489, 10000, spec.MT19937_64) == 9981545732273789042


def test_ripemd160_and_camellia_constants_equal_the_listed_values():
    c = sha_constants()
    assert c["RIPEMD160_KL"] == (0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
    assert c["RIPEMD160_KR"] == (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0)
    assert camellia_sigma() == (0xA09E667F3BCC908B, 0xB67AE8584CAA73B2, 0xC6EF372FE94F82BE, 0x54FF53A5F1D36F1C,
                                0x10E527FADE682D1D, 0xB05688C2B3E6C1FD)


def test_tea_rc5_and_chacha_constants():
    assert mg.golden_bits(32) == 0x9E3779B9 and (mg.golden_bits(32) * 32) & 0xFFFFFFFF == 0xC6EF3720
    assert mg.odd_nearest_floor(mg.e_fixed(32) - (2 << 32)) == 0xB7E15163
    assert mg.odd_nearest_floor(mg.e_fixed(64) - (2 << 64)) == 0xB7E151628AED2A6B
    assert mg.odd_nearest_floor(mg.golden_bits(64)) == 0x9E3779B97F4A7C15
    assert spec.CHACHA_SIGMA.encode() == bytes.fromhex("657870616e642033322d62797465206b")


def test_twofish_permutations_start_with_the_spec_bytes():
    q0, q1 = twofish_q(spec.TWOFISH_Q0_T), twofish_q(spec.TWOFISH_Q1_T)
    assert q0[:4] == (0xA9, 0x67, 0xB3, 0xE8) and q1[:4] == (0x75, 0xF3, 0xC6, 0xF4)
    assert sorted(q0) == sorted(q1) == list(range(256))


def test_twofish_known_answers_through_the_whole_q_tables():
    """Every entry of q0 and q1 feeds the key schedule and the rounds, so a single wrong entry breaks these vectors
    (the first two rows of the Twofish paper's ECB table: 128-bit zero key, chained plaintexts)."""
    q0, q1 = twofish_q(spec.TWOFISH_Q0_T), twofish_q(spec.TWOFISH_Q1_T)
    first = refimpl.twofish128_encrypt(bytes(16), bytes(16), q0, q1)
    assert first.hex() == "9f589f5cf6122c32b6bfec2f2ae8c35a"
    assert refimpl.twofish128_encrypt(first, bytes(16), q0, q1).hex() == "d491db16e7b1c39e86cb086b789f5419"


def test_modp_primes_end_with_the_published_digits():
    """RFC 3526 sections 4 to 7: the low words of the 3072- to 8192-bit primes (the k offsets live there)."""
    tails = {3072: "4b82d120a93ad2caffffffffffffffff", 4096: "4df435c934063199ffffffffffffffff",
             6144: "e694f91e6dcc4024ffffffffffffffff", 8192: "60c980dd98edd3dfffffffffffffffff"}
    groups = dict(spec.MODP_GROUPS)
    for bits, tail in tails.items():
        prime = mg.modp_prime(bits, groups[bits])
        assert prime.bit_length() == bits and prime.to_bytes(bits // 8, "big")[-16:].hex() == tail, bits
        assert hex(prime).startswith("0xffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd1")


def test_ml_kem_and_ml_dsa_roots():
    zetas = pqc.mlkem_zetas()
    assert zetas[:4] == (1, 1729, 2580, 3289) and pow(17, 128, 3329) == 3328
    assert pqc.mlkem_gammas()[:4] == (17, 3312, 2761, 568)
    dsa = pqc.mldsa_zetas()
    assert dsa[1] == 4808194 and pow(1753, 256, pqc.MLDSA_Q) == pqc.MLDSA_Q - 1
    assert pqc.represent(dsa, pqc.MLDSA_Q, "mont_signed", 32)[1] == 25847
    assert pqc.represent(zetas, 3329, "mont_signed", 16)[:2] == (-1044, -758)


def test_ed25519_base_point_on_the_curve():
    d, d2, sqrt_m1, bx, by = mg.ed25519_constants()
    p = mg.ED25519_P
    assert (-bx * bx + by * by - 1 - d * bx * bx * by * by) % p == 0
    assert bx == 15112221349535400772501151409588531511454012693041857206046113283949847762202
    assert sqrt_m1 * sqrt_m1 % p == p - 1 and d2 == 2 * d % p


def test_digest_info_prefixes_equal_rfc8017_note1():
    expected = {
        "MD5": "3020300c06082a864886f70d020505000410",
        "SHA1": "3021300906052b0e03021a05000414",
        "SHA224": "302d300d06096086480165030402040500041c",
        "SHA256": "3031300d060960864801650304020105000420",
        "SHA384": "3041300d060960864801650304020205000430",
        "SHA512": "3051300d060960864801650304020305000440",
        "SHA512_224": "302d300d06096086480165030402050500041c",
        "SHA512_256": "3031300d060960864801650304020605000420",
    }
    for name, oid, size in spec.DIGEST_OIDS:
        assert mg.digest_info(oid, size).hex() == expected[name], name


def test_every_table_spec_is_well_formed():
    for table in table_specs():
        assert isinstance(table, TableSpec) and table.elements and table.layouts
        bits = 8 * table.elem_size
        for value in table.elements:
            assert (-(1 << (bits - 1)) <= value < (1 << (bits - 1))) if table.signed else 0 <= value < (1 << bits)


# ---------------------------------------------------------------------------
# DES SP tables and SHA-512/t IVs


@pytest.mark.parametrize("suffix,rotation", [("", 0), ("_ROL1", 1)])
def test_des_sp_tables_encrypt_the_worked_examples(tables, suffix, rotation):
    t = _des_tables(tables)
    del t["p"], t["sboxes"]
    whole = tables[f"DES_SP{suffix}"].elements
    assert len(whole) == 8 * 64 and tables[f"DES_SP{suffix}"].whole
    sp = [whole[64 * n:64 * (n + 1)] for n in range(8)]
    for block, key, expected in ((0x0123456789ABCDEF, 0x133457799BBCDFF1, 0x85E813540F0AB405),
                                 (0x4E6F772069732074, 0x0123456789ABCDEF, 0x3FA40E8A984D4815)):
        assert refimpl.des_encrypt_sp(block, key, sp=sp, rotation=rotation, **t) == expected


def test_des_sp_rol1_tables_are_the_d3des_layout(tables):
    """The first words of SP1 and SP2 as Outerbridge's d3des (and mbedTLS SB1, SB2) list them."""
    words = tables["DES_SP_ROL1"].elements
    assert words[:4] == (0x01010400, 0x00000000, 0x00010000, 0x01010404)
    assert words[64:68] == (0x80108020, 0x80008000, 0x00008000, 0x00108020)


@pytest.mark.parametrize("bits", [224, 256])
def test_sha512_t_ivs_are_the_iv_generation_function_output(bits):
    """FIPS 180-4 5.3.6: SHA-512 with the IV xor a5a5... over the string "SHA-512/t"."""
    c = sha_constants()
    iv = [v ^ 0xA5A5A5A5A5A5A5A5 for v in c["SHA512_IV"]]
    generated = refimpl.sha512(f"SHA-512/{bits}".encode(), iv, c["SHA512_K"])
    expected = spec.SHA512_224_IV if bits == 224 else spec.SHA512_256_IV
    assert generated == b"".join(v.to_bytes(8, "big") for v in expected)
    for message in MESSAGES:
        digest = refimpl.sha512(message, expected, c["SHA512_K"])[:bits // 8]
        name = f"sha512_{bits}"
        if name in hashlib.algorithms_available:
            assert digest == hashlib.new(name, message).digest()
    assert refimpl.sha512(b"abc", expected, c["SHA512_K"])[:bits // 8].hex() == (
        "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa" if bits == 224 else
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
