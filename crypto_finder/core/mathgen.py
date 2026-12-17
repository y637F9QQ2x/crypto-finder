"""Pure integer generators for the constants that algorithm specifications define by a formula.

Every value is computed from its definition each time it is asked for (no
caching, no module-level state): fractional bits of square and cube roots, of
pi, e and the golden ratio, finite-field tables, CRC tables, the Keccak round
constants, DER encodings, number layouts and Curve25519 constants.  Only the
MD5 sine table uses floating point, exactly as RFC 1321 defines it.
"""

from __future__ import annotations

import math
from typing import List, Sequence, Tuple

__all__ = (
    "ED25519_P",
    "bitrev",
    "bswap",
    "crc_table",
    "der_oid",
    "digest_info",
    "e_fixed",
    "ed25519_constants",
    "frac_root_bits",
    "gf_inv",
    "gf_mul",
    "golden_bits",
    "icbrt",
    "iroot",
    "keccak_interleave",
    "keccak_rc",
    "limbs",
    "md5_t",
    "modp_prime",
    "odd_nearest_floor",
    "pi_fixed",
    "primes",
    "radix_limbs",
    "rotl",
    "rotr",
)

ED25519_P = (1 << 255) - 19


def primes(count: int) -> Tuple[int, ...]:
    """The first ``count`` primes (trial division; ``count`` is small)."""
    found: List[int] = []
    candidate = 2
    while len(found) < count:
        if all(candidate % p for p in found if p * p <= candidate):
            found.append(candidate)
        candidate += 1
    return tuple(found)


def iroot(n: int, k: int) -> int:
    """``floor(n ** (1/k))`` for ``n >= 0`` in exact integer arithmetic."""
    if n < 0 or k < 1:
        raise ValueError("iroot needs n >= 0 and k >= 1")
    if n < 2:
        return n
    if k == 2:
        return math.isqrt(n)
    x = 1 << ((n.bit_length() + k - 1) // k)  # an upper bound
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            break
        x = y
    while x ** k > n:  # pragma: no cover - Newton from above already lands on the floor
        x -= 1
    return x


def icbrt(n: int) -> int:
    return iroot(n, 3)


def frac_root_bits(n: int, root: int, bits: int) -> int:
    """The first ``bits`` bits of the fractional part of ``n ** (1/root)``.

    SHA-2 round constants and initial values, the SHA-1 and RIPEMD-160 round
    constants (``bits`` of 30 plus the integer part) and the Camellia key
    schedule constants are defined this way.
    """
    return iroot(n << (root * bits), root) & ((1 << bits) - 1)


def _arctan_inv(x: int, scale: int) -> int:
    """``floor(arctan(1/x) * 2**scale)`` up to a few units in the last place (Gregory series)."""
    power = (1 << scale) // x  # 2**scale / x**(2n + 1)
    total = power
    x2 = x * x
    divisor = 1
    sign = -1
    while power:
        power //= x2
        divisor += 2
        total += sign * (power // divisor)
        sign = -sign
    return total


def pi_fixed(bits: int) -> int:
    """``floor(pi * 2**bits)`` by Machin's formula (pi = 16 arctan 1/5 - 4 arctan 1/239)."""
    guard = 64
    scale = bits + guard
    value = 16 * _arctan_inv(5, scale) - 4 * _arctan_inv(239, scale)
    return value >> guard


def e_fixed(bits: int) -> int:
    """``floor(e * 2**bits)`` from the series of 1/k!."""
    guard = 64
    scale = bits + guard
    term = 1 << scale
    total = 0
    k = 0
    while term:
        total += term
        k += 1
        term //= k
    return total >> guard


def golden_bits(bits: int) -> int:
    """``floor((phi - 1) * 2**bits)`` with phi the golden ratio, (sqrt(5) - 1) / 2 in fixed point."""
    return (math.isqrt(5 << (2 * bits)) - (1 << bits)) >> 1


def odd_nearest_floor(value: int) -> int:
    """RC5's ``Odd(x)`` for ``x`` given as ``floor(x)``: the odd integer nearest to ``x``."""
    return value | 1


def md5_t() -> Tuple[int, ...]:
    """RFC 1321 3.4: ``T[i] = floor(2**32 * abs(sin(i)))`` for i = 1..64 (sin in radians, double precision)."""
    return tuple(int(abs(math.sin(i)) * 4294967296.0) & 0xFFFFFFFF for i in range(1, 65))


def gf_mul(a: int, b: int, poly: int = 0x11B) -> int:
    """Product in GF(2^8) modulo ``poly`` (0x11B for AES, 0x11D for Whirlpool)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= poly
    return result


def gf_inv(a: int, poly: int = 0x11B) -> int:
    """Multiplicative inverse in GF(2^8) (0 maps to 0), as a**254."""
    result = 1
    base = a
    exponent = 254
    while exponent:
        if exponent & 1:
            result = gf_mul(result, base, poly)
        base = gf_mul(base, base, poly)
        exponent >>= 1
    return result if a else 0


def bitrev(value: int, bits: int) -> int:
    """``value`` with its low ``bits`` bits in reverse order."""
    out = 0
    for _ in range(bits):
        out = (out << 1) | (value & 1)
        value >>= 1
    return out


def rotl(value: int, amount: int, bits: int) -> int:
    mask = (1 << bits) - 1
    amount %= bits
    value &= mask
    return ((value << amount) | (value >> (bits - amount))) & mask


def rotr(value: int, amount: int, bits: int) -> int:
    return rotl(value, bits - amount % bits, bits)


def bswap(value: int, width: int) -> int:
    """``value`` with the order of its ``width`` bytes reversed."""
    return int.from_bytes((value & ((1 << (8 * width)) - 1)).to_bytes(width, "little"), "big")


def crc_table(width: int, poly: int, reflected: bool) -> Tuple[int, ...]:
    """The 256-entry table of a byte-wise CRC with the given (normal form) polynomial."""
    mask = (1 << width) - 1
    table = []
    if reflected:
        rpoly = bitrev(poly, width)
        for index in range(256):
            crc = index
            for _ in range(8):
                crc = (crc >> 1) ^ rpoly if crc & 1 else crc >> 1
            table.append(crc)
    else:
        top = 1 << (width - 1)
        for index in range(256):
            crc = index << (width - 8)
            for _ in range(8):
                crc = ((crc << 1) ^ poly) & mask if crc & top else (crc << 1) & mask
            table.append(crc)
    return tuple(table)


def keccak_rc() -> Tuple[int, ...]:
    """The 24 round constants of Keccak-f[1600] from the LFSR x^8 + x^6 + x^5 + x^4 + 1 (FIPS 202 3.2.5)."""
    state = 1
    constants = []
    for _round in range(24):
        value = 0
        for j in range(7):
            if state & 1:
                value |= 1 << ((1 << j) - 1)
            state = ((state << 1) ^ 0x71) & 0xFF if state & 0x80 else (state << 1) & 0xFF
        constants.append(value)
    return tuple(constants)


def keccak_interleave(value: int) -> Tuple[int, int]:
    """A 64-bit lane in bit-interleaved form: (the even-numbered bits, the odd-numbered bits) as 32-bit words."""
    even = odd = 0
    for i in range(32):
        even |= ((value >> (2 * i)) & 1) << i
        odd |= ((value >> (2 * i + 1)) & 1) << i
    return even, odd


def der_oid(oid: str) -> bytes:
    """DER encoding (tag, length, contents) of a dotted object identifier."""
    parts = [int(p) for p in oid.split(".")]
    if len(parts) < 2 or parts[0] > 2 or any(p < 0 for p in parts):
        raise ValueError(f"invalid object identifier {oid!r}")
    body = bytearray()
    for number in [parts[0] * 40 + parts[1]] + parts[2:]:
        chunk = [number & 0x7F]
        number >>= 7
        while number:
            chunk.append(0x80 | (number & 0x7F))
            number >>= 7
        body += bytes(reversed(chunk))
    if len(body) > 127:
        raise ValueError("object identifier too long")
    return bytes([0x06, len(body)]) + bytes(body)


def digest_info(oid: str, size: int) -> bytes:
    """The DER prefix of an EMSA-PKCS1-v1_5 DigestInfo for a ``size``-byte digest (RFC 8017 9.2)."""
    algorithm = der_oid(oid) + b"\x05\x00"
    algorithm = bytes([0x30, len(algorithm)]) + algorithm
    total = len(algorithm) + 2 + size
    if total > 127:
        raise ValueError("DigestInfo too long for the short form")
    return bytes([0x30, total]) + algorithm + bytes([0x04, size])


def limbs(value: int, nbytes: int, word: int, word_order: str, byte_order: str) -> bytes:
    """``value`` as ``nbytes`` bytes in words of ``word`` bytes.

    ``word_order`` is ``"ms"`` (most significant word first) or ``"ls"``;
    ``byte_order`` (``"le"``/``"be"``) applies inside each word.
    """
    if word <= 0 or nbytes % word or word_order not in ("ms", "ls") or byte_order not in ("le", "be"):
        raise ValueError("invalid limb layout")
    if value < 0 or value >> (8 * nbytes):
        raise ValueError("value does not fit")
    count = nbytes // word
    words = [(value >> (8 * word * i)) & ((1 << (8 * word)) - 1) for i in range(count)]  # least significant first
    if word_order == "ms":
        words.reverse()
    order = "little" if byte_order == "le" else "big"
    return b"".join(w.to_bytes(word, order) for w in words)


def radix_limbs(value: int, widths: Sequence[int]) -> Tuple[int, ...]:
    """Unsigned limbs of ``value``, least significant first, of the given bit widths (2^51 or 2^25.5 radix)."""
    out = []
    shift = 0
    for width in widths:
        out.append((value >> shift) & ((1 << width) - 1))
        shift += width
    return tuple(out)


def modp_prime(bits: int, k: int) -> int:
    """The RFC 2409 / RFC 3526 MODP prime ``2^N - 2^(N-64) - 1 + 2^64 * (floor(2^(N-130) pi) + k)``."""
    return (1 << bits) - (1 << (bits - 64)) - 1 + (1 << 64) * (pi_fixed(bits - 130) + k)


def ed25519_constants() -> Tuple[int, int, int, int, int]:
    """``(d, 2d, sqrt(-1), Bx, By)`` of edwards25519 modulo 2^255 - 19 (RFC 8032 5.1; RFC 7748 4.1)."""
    p = ED25519_P
    d = (-121665 * pow(121666, p - 2, p)) % p
    sqrt_m1 = pow(2, (p - 1) // 4, p)
    y = (4 * pow(5, p - 2, p)) % p
    x2 = ((y * y - 1) * pow(d * y * y + 1, p - 2, p)) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = (x * sqrt_m1) % p
    if x % 2:
        x = p - x
    return d, (2 * d) % p, sqrt_m1, x, y
