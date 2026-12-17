"""Shapes and ranges of the transcribed specification tables (the known-answer tests prove their contents)."""

from __future__ import annotations

import refimpl
from crypto_finder.core import spec
from crypto_finder.core.catalog import twofish_q, whirlpool_sbox


def test_des_sboxes_rows_are_permutations():
    assert len(spec.DES_SBOXES) == 8
    for box in spec.DES_SBOXES:
        assert len(box) == 64
        for row in range(4):
            assert sorted(box[16 * row:16 * row + 16]) == list(range(16))


def test_des_permutation_tables():
    assert sorted(spec.DES_IP) == list(range(1, 65))
    assert sorted(spec.DES_P) == list(range(1, 33))
    assert len(spec.DES_E) == 48 and set(spec.DES_E) == set(range(1, 33))
    assert len(spec.DES_PC1) == 56 and len(set(spec.DES_PC1)) == 56 and not {8, 16, 24, 32, 40, 48, 56, 64} & set(spec.DES_PC1)
    assert len(spec.DES_PC2) == 48 and len(set(spec.DES_PC2)) == 48 and set(spec.DES_PC2) <= set(range(1, 57))
    assert sum(spec.DES_SHIFTS) == 28 and len(spec.DES_SHIFTS) == 16


def test_blake2_sigma_rows_are_permutations():
    assert len(spec.BLAKE2_SIGMA) == 10
    for row in spec.BLAKE2_SIGMA:
        assert sorted(row) == list(range(16))


def test_twofish_tables():
    for tables in (spec.TWOFISH_Q0_T, spec.TWOFISH_Q1_T):
        assert len(tables) == 4 and all(sorted(t) == list(range(16)) for t in tables)
    assert twofish_q(spec.TWOFISH_Q0_T)[:2] == (0xA9, 0x67)


def test_whirlpool_mini_boxes_and_sbox():
    assert sorted(spec.WHIRLPOOL_E) == list(range(16)) and sorted(spec.WHIRLPOOL_R) == list(range(16))
    assert sorted(whirlpool_sbox()) == list(range(256)) and spec.WHIRLPOOL_CIRCULANT == (1, 1, 4, 1, 8, 5, 2, 9)


def test_mersenne_twister_parameters():
    assert spec.MT19937[:3] == (624, 397, 0x9908B0DF) and spec.MT19937_64[:3] == (312, 156, 0xB5026F5AA96619E9)


def _curve(p, a, b, n, gx, gy):
    assert refimpl.on_weierstrass(gx, gy, a, b, p)
    assert refimpl.point_mul(n, (gx, gy), a, p) is None
    assert refimpl.miller_rabin(n)


def test_nist_curves_base_points_are_on_the_curve_and_of_order_n():
    p256 = (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1
    b, n, gx, gy = spec.P256
    _curve(p256, -3, b, n, gx, gy)
    p384 = (1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1
    b, n, gx, gy = spec.P384
    _curve(p384, -3, b, n, gx, gy)


def test_secp256k1():
    n, gx, gy = spec.SECP256K1
    _curve((1 << 256) - (1 << 32) - 977, 0, 7, n, gx, gy)


def test_modp_and_oid_tables():
    assert [bits for bits, _k in spec.MODP_GROUPS] == [768, 1024, 1536, 2048, 3072, 4096, 6144, 8192]
    assert {name for name, _o, _s in spec.DIGEST_OIDS} >= {"MD5", "SHA1", "SHA256", "SHA512"}
    assert dict(spec.HASH_OIDS)["md5"] == "1.2.840.113549.2.5"
    assert spec.CHACHA_SIGMA == "expand 32-byte k" and spec.CHACHA_TAU == "expand 16-byte k"
