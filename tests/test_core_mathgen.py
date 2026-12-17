from __future__ import annotations

import math
from decimal import Decimal, getcontext

import pytest

import refimpl
from crypto_finder.core import mathgen as mg


def _decimal_frac_bits(value: Decimal, bits: int) -> int:
    return int((value - int(value)) * (Decimal(2) ** bits))


def test_frac_roots_against_decimal():
    getcontext().prec = 100
    for n in mg.primes(80):
        assert mg.frac_root_bits(n, 2, 64) == _decimal_frac_bits(Decimal(n).sqrt(), 64)
        assert mg.frac_root_bits(n, 3, 64) == _decimal_frac_bits(Decimal(n) ** (Decimal(1) / 3), 64)


def test_integer_roots():
    for n in (0, 1, 2, 7, 8, 26, 27, 28, 10 ** 30, (1 << 200) + 12345):
        assert mg.iroot(n, 2) == math.isqrt(n)
        root = mg.icbrt(n)
        assert root ** 3 <= n < (root + 1) ** 3
        fifth = mg.iroot(n, 5)
        assert fifth ** 5 <= n < (fifth + 1) ** 5
    with pytest.raises(ValueError):
        mg.iroot(-1, 2)
    with pytest.raises(ValueError):
        mg.iroot(4, 0)


def test_pi_e_and_golden_ratio_bits_against_decimal():
    getcontext().prec = 120
    pi = Decimal("3.14159265358979323846264338327950288419716939937510582097494459230781640628620899862803482534211706798214808651")
    e = sum(Decimal(1) / math.factorial(k) for k in range(80))
    phi = (Decimal(5).sqrt() - 1) / 2
    for bits in (32, 64, 200, 300):
        assert mg.pi_fixed(bits) == int(pi * (Decimal(2) ** bits))
        assert mg.e_fixed(bits) == int(e * (Decimal(2) ** bits))
        assert mg.golden_bits(bits) == int(phi * (Decimal(2) ** bits))
    assert mg.odd_nearest_floor(6) == 7 and mg.odd_nearest_floor(7) == 7


def test_md5_sine_table():
    table = mg.md5_t()
    assert len(table) == 64 and table[0] == 0xD76AA478 and table[63] == 0xEB86D391


def test_gf_inverse_round_trip_for_every_element():
    for poly in (0x11B, 0x11D):
        assert mg.gf_inv(0, poly) == 0
        for x in range(1, 256):
            assert mg.gf_mul(x, mg.gf_inv(x, poly), poly) == 1
    assert mg.gf_mul(0x57, 0x83) == 0xC1  # FIPS 197 4.2


def test_bit_tricks():
    for value in (0, 1, 0x80, 0xA5, 0x1234):
        assert mg.bitrev(mg.bitrev(value, 16), 16) == value
    assert mg.bitrev(0x04C11DB7, 32) == 0xEDB88320
    assert mg.rotl(0x80000001, 1, 32) == 3 and mg.rotr(3, 1, 32) == 0x80000001 and mg.rotl(5, 32, 32) == 5
    assert mg.bswap(0x11223344, 4) == 0x44332211 and mg.bswap(0x0102, 8) == 0x0201000000000000


def test_crc_table_matches_bitwise_crc():
    for width, poly, reflected in ((16, 0x8005, True), (16, 0x1021, False), (32, 0x04C11DB7, True),
                                   (32, 0x1EDC6F41, False), (64, 0x42F0E1EBA9EA3693, True)):
        table = mg.crc_table(width, poly, reflected)
        mask = (1 << width) - 1
        for index in (0, 1, 0x80, 0xFF):
            crc = index if reflected else index << (width - 8)
            for _ in range(8):
                if reflected:
                    crc = (crc >> 1) ^ (mg.bitrev(poly, width) if crc & 1 else 0)
                else:
                    crc = ((crc << 1) ^ (poly if crc >> (width - 1) else 0)) & mask
            assert table[index] == crc


def test_keccak_round_constants_and_interleaving():
    rc = mg.keccak_rc()
    assert len(rc) == 24 and rc[0] == 1 and rc[1] == 0x8082 and rc[23] == 0x8000000080008008
    for value in rc + (0xFFFFFFFFFFFFFFFF, 0x5555555555555555):
        even, odd = mg.keccak_interleave(value)
        rebuilt = 0
        for i in range(32):
            rebuilt |= ((even >> i) & 1) << (2 * i) | ((odd >> i) & 1) << (2 * i + 1)
        assert rebuilt == value


def test_der_oid_and_digest_info():
    assert mg.der_oid("1.2.840.113549.2.5") == bytes.fromhex("06082a864886f70d0205")
    assert mg.der_oid("2.16.840.1.101.3.4.2.1") == bytes.fromhex("0609608648016503040201")
    for bad in ("1", "3.1", "1.-2"):
        with pytest.raises(ValueError):
            mg.der_oid(bad)
    with pytest.raises(ValueError):
        mg.der_oid("1.2." + ".".join(["16383"] * 70))
    with pytest.raises(ValueError):
        mg.digest_info("1.2.3", 200)


def test_limbs_round_trip():
    value = 0x0102030405060708090A0B0C0D0E0F10
    assert mg.limbs(value, 16, 1, "ms", "be") == value.to_bytes(16, "big")
    assert mg.limbs(value, 16, 4, "ls", "le") == value.to_bytes(16, "little")
    ms_le = mg.limbs(value, 16, 4, "ms", "le")
    assert ms_le[:4] == bytes.fromhex("04030201")
    ls_be = mg.limbs(value, 16, 8, "ls", "be")
    assert ls_be[:8] == bytes.fromhex("090a0b0c0d0e0f10")
    for args in ((value, 16, 3, "ms", "le"), (value, 16, 4, "up", "le"), (value, 16, 4, "ms", "xx"), (-1, 16, 4, "ms", "le"),
                 (1 << 128, 16, 4, "ms", "le")):
        with pytest.raises(ValueError):
            mg.limbs(*args)
    assert mg.radix_limbs((1 << 60) + 5, (51,) * 2) == (5, 1 << 9)


def test_modp_primes_are_safe_primes():
    from crypto_finder.core.spec import MODP_GROUPS

    for bits, k in MODP_GROUPS[:4]:
        prime = mg.modp_prime(bits, k)
        assert prime.bit_length() == bits and prime >> (bits - 64) == (1 << 64) - 1 and prime & 0xFFFFFFFFFFFFFFFF == (1 << 64) - 1
        assert refimpl.miller_rabin(prime) and refimpl.miller_rabin((prime - 1) // 2)
    assert hex(mg.modp_prime(1024, 129093)).startswith("0xffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd1")


def test_ed25519_constants():
    d, d2, sqrt_m1, bx, by = mg.ed25519_constants()
    p = mg.ED25519_P
    assert d == 37095705934669439343138083508754565189542113879843219016388785533085940283555
    assert by == 46316835694926478169428394003475163141307993866256225615783033603165251855960
    assert (d * 121666 + 121665) % p == 0 and sqrt_m1 ** 2 % p == p - 1 and bx % 2 == 0 and d2 == 2 * d % p


def test_primes():
    assert mg.primes(10) == (2, 3, 5, 7, 11, 13, 17, 19, 23, 29) and mg.primes(80)[-1] == 409
