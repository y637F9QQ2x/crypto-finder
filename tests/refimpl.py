"""Reference implementations, written from the specifications, that the known-answer tests run on the generated tables.

Every function takes the constants under test as arguments, so a known
answer (a hashlib digest, a published test vector) proves the generated
table, not a copy of it.  Test-only code; nothing here is used by the plugin.
"""

from __future__ import annotations

import struct
from typing import List, Sequence, Tuple

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF


def rotl32(x: int, n: int) -> int:
    x &= M32
    return ((x << n) | (x >> (32 - n))) & M32


def rotr32(x: int, n: int) -> int:
    return rotl32(x, 32 - n)


def rotr64(x: int, n: int) -> int:
    x &= M64
    return ((x >> n) | (x << (64 - n))) & M64


def rotl64(x: int, n: int) -> int:
    return rotr64(x, (64 - n) % 64) if n % 64 else x & M64


# --------------------------------------------------------------------------- MD4, MD5 (RFC 1320, RFC 1321)


def _md_pad(message: bytes, big: bool = False, length_bytes: int = 8) -> bytes:
    bits = (8 * len(message)) & ((1 << (8 * length_bytes)) - 1)
    block = 128 if length_bytes == 16 else 64
    padded = message + b"\x80" + b"\x00" * ((block - length_bytes - 1 - len(message)) % block)
    return padded + bits.to_bytes(length_bytes, "big" if big else "little")


def md5(message: bytes, iv: Sequence[int], t: Sequence[int]) -> bytes:
    shifts = (7, 12, 17, 22) * 4 + (5, 9, 14, 20) * 4 + (4, 11, 16, 23) * 4 + (6, 10, 15, 21) * 4
    a0, b0, c0, d0 = iv
    data = _md_pad(message)
    for offset in range(0, len(data), 64):
        x = struct.unpack("<16I", data[offset:offset + 64])
        a, b, c, d = a0, b0, c0, d0
        for i in range(64):
            if i < 16:
                f, g = (b & c) | (~b & d), i
            elif i < 32:
                f, g = (d & b) | (~d & c), (5 * i + 1) % 16
            elif i < 48:
                f, g = b ^ c ^ d, (3 * i + 5) % 16
            else:
                f, g = c ^ (b | (~d & M32)), (7 * i) % 16
            f = (f + a + t[i] + x[g]) & M32
            a, d, c = d, c, b
            b = (b + rotl32(f, shifts[i])) & M32
        a0, b0, c0, d0 = (a0 + a) & M32, (b0 + b) & M32, (c0 + c) & M32, (d0 + d) & M32
    return struct.pack("<4I", a0, b0, c0, d0)


def md4(message: bytes, iv: Sequence[int], k2: int, k3: int) -> bytes:
    h = list(iv)
    data = _md_pad(message)
    for offset in range(0, len(data), 64):
        x = struct.unpack("<16I", data[offset:offset + 64])
        a, b, c, d = h

        def r1(a, b, c, d, k, s):
            return rotl32((a + ((b & c) | (~b & d)) + x[k]) & M32, s)

        def r2(a, b, c, d, k, s):
            return rotl32((a + ((b & c) | (b & d) | (c & d)) + x[k] + k2) & M32, s)

        def r3(a, b, c, d, k, s):
            return rotl32((a + (b ^ c ^ d) + x[k] + k3) & M32, s)

        for k in range(0, 16, 4):
            a = r1(a, b, c, d, k, 3)
            d = r1(d, a, b, c, k + 1, 7)
            c = r1(c, d, a, b, k + 2, 11)
            b = r1(b, c, d, a, k + 3, 19)
        for k in range(4):
            a = r2(a, b, c, d, k, 3)
            d = r2(d, a, b, c, k + 4, 5)
            c = r2(c, d, a, b, k + 8, 9)
            b = r2(b, c, d, a, k + 12, 13)
        for k in (0, 2, 1, 3):
            a = r3(a, b, c, d, k, 3)
            d = r3(d, a, b, c, k + 8, 9)
            c = r3(c, d, a, b, k + 4, 11)
            b = r3(b, c, d, a, k + 12, 15)
        h = [(h[0] + a) & M32, (h[1] + b) & M32, (h[2] + c) & M32, (h[3] + d) & M32]
    return struct.pack("<4I", *h)


# --------------------------------------------------------------------------- SHA-1, SHA-2 (FIPS 180-4)


def sha1(message: bytes, iv: Sequence[int], k: Sequence[int]) -> bytes:
    h = list(iv)
    data = _md_pad(message, big=True)
    for offset in range(0, len(data), 64):
        w = list(struct.unpack(">16I", data[offset:offset + 64]))
        for i in range(16, 80):
            w.append(rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))
        a, b, c, d, e = h
        for i in range(80):
            if i < 20:
                f, kk = (b & c) | (~b & d), k[0]
            elif i < 40:
                f, kk = b ^ c ^ d, k[1]
            elif i < 60:
                f, kk = (b & c) | (b & d) | (c & d), k[2]
            else:
                f, kk = b ^ c ^ d, k[3]
            a, b, c, d, e = (rotl32(a, 5) + (f & M32) + e + kk + w[i]) & M32, a, rotl32(b, 30), c, d
        h = [(x + y) & M32 for x, y in zip(h, (a, b, c, d, e))]
    return struct.pack(">5I", *h)


def sha256(message: bytes, iv: Sequence[int], k: Sequence[int], out_words: int = 8) -> bytes:
    h = list(iv)
    data = _md_pad(message, big=True)
    for offset in range(0, len(data), 64):
        w = list(struct.unpack(">16I", data[offset:offset + 64]))
        for i in range(16, 64):
            s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)
        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            t1 = (hh + (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i]) & M32
            t2 = ((rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & M32
            a, b, c, d, e, f, g, hh = (t1 + t2) & M32, a, b, c, (d + t1) & M32, e, f, g
        h = [(x + y) & M32 for x, y in zip(h, (a, b, c, d, e, f, g, hh))]
    return struct.pack(">8I", *h)[:4 * out_words]


def sha512(message: bytes, iv: Sequence[int], k: Sequence[int], out_words: int = 8) -> bytes:
    h = list(iv)
    data = _md_pad(message, big=True, length_bytes=16)
    for offset in range(0, len(data), 128):
        w = list(struct.unpack(">16Q", data[offset:offset + 128]))
        for i in range(16, 80):
            s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7)
            s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & M64)
        a, b, c, d, e, f, g, hh = h
        for i in range(80):
            t1 = (hh + (rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)) + ((e & f) ^ (~e & g)) + k[i] + w[i]) & M64
            t2 = ((rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))) & M64
            a, b, c, d, e, f, g, hh = (t1 + t2) & M64, a, b, c, (d + t1) & M64, e, f, g
        h = [(x + y) & M64 for x, y in zip(h, (a, b, c, d, e, f, g, hh))]
    return struct.pack(">8Q", *h)[:8 * out_words]


# --------------------------------------------------------------------------- Keccak (FIPS 202)


def _keccak_rho_pi() -> Tuple[List[int], List[int]]:
    """Rotation offsets and lane positions from FIPS 202 3.2.2 and 3.2.3 (index x + 5y)."""
    rho = [0] * 25
    x, y = 1, 0
    for t in range(24):
        rho[x + 5 * y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return rho, [((x + 3 * y) % 5) + 5 * x for y in range(5) for x in range(5)]


def keccak_f(state: List[int], rc: Sequence[int]) -> None:
    rho, _ = _keccak_rho_pi()
    for round_constant in rc:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        a = [state[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(a[x + 5 * y], rho[x + 5 * y])
        for i in range(25):
            x, y = i % 5, i // 5
            state[i] = b[i] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y])
        state[0] ^= round_constant


def keccak_sponge(message: bytes, rate: int, suffix: int, out_len: int, rc: Sequence[int]) -> bytes:
    state = [0] * 25
    data = bytearray(message) + bytes([suffix])
    data += b"\x00" * ((-len(data)) % rate)
    data[-1] |= 0x80
    for offset in range(0, len(data), rate):
        block = data[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        keccak_f(state, rc)
    out = b""
    while len(out) < out_len:
        out += b"".join(state[i].to_bytes(8, "little") for i in range(rate // 8))
        if len(out) < out_len:
            keccak_f(state, rc)
    return out[:out_len]


# --------------------------------------------------------------------------- BLAKE2 (RFC 7693)


def blake2(message: bytes, iv: Sequence[int], sigma: Sequence[Sequence[int]], wide: bool, out_len: int) -> bytes:
    bits, mask, block, rounds = (64, M64, 128, 12) if wide else (32, M32, 64, 10)
    rot = (32, 24, 16, 63) if wide else (16, 12, 8, 7)

    def rr(x: int, n: int) -> int:
        return ((x >> n) | (x << (bits - n))) & mask

    def g(v, a, b, c, d, x, y):
        v[a] = (v[a] + v[b] + x) & mask
        v[d] = rr(v[d] ^ v[a], rot[0])
        v[c] = (v[c] + v[d]) & mask
        v[b] = rr(v[b] ^ v[c], rot[1])
        v[a] = (v[a] + v[b] + y) & mask
        v[d] = rr(v[d] ^ v[a], rot[2])
        v[c] = (v[c] + v[d]) & mask
        v[b] = rr(v[b] ^ v[c], rot[3])

    h = list(iv)
    h[0] ^= 0x01010000 ^ out_len
    data = message
    blocks = max(1, (len(data) + block - 1) // block)
    word = bits // 8
    for index in range(blocks):
        chunk = data[index * block:(index + 1) * block]
        last = index == blocks - 1
        counter = len(data) if last else (index + 1) * block
        m = [int.from_bytes(chunk.ljust(block, b"\x00")[i:i + word], "little") for i in range(0, block, word)]
        v = h + list(iv)
        v[12] ^= counter & mask
        v[13] ^= (counter >> bits) & mask
        if last:
            v[14] ^= mask
        for r in range(rounds):
            s = sigma[r % 10]
            g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        h = [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]
    return b"".join(x.to_bytes(word, "little") for x in h)[:out_len]


# --------------------------------------------------------------------------- Whirlpool (ISO/IEC 10118-3)


def whirlpool(message: bytes, tables: Sequence[Sequence[int]], rc: Sequence[int]) -> bytes:
    """Whirlpool with the 64-bit tables C0..C7 (big-endian rows) and the round constants rc[1..10]."""
    def rho(state: List[int], key: List[int]) -> List[int]:
        out = []
        for i in range(8):
            value = key[i]
            for t in range(8):
                value ^= tables[t][(state[(i - t) % 8] >> (56 - 8 * t)) & 0xFF]
            out.append(value)
        return out

    bits = 8 * len(message)
    data = message + b"\x80" + b"\x00" * ((32 - 1 - len(message)) % 64) + bits.to_bytes(32, "big")
    h = [0] * 8
    for offset in range(0, len(data), 64):
        block = list(struct.unpack(">8Q", data[offset:offset + 64]))
        key = list(h)
        state = [b ^ k for b, k in zip(block, key)]
        for r in range(10):
            key = rho(key, [rc[r]] + [0] * 7)
            state = rho(state, key)
        h = [h[i] ^ state[i] ^ block[i] for i in range(8)]
    return struct.pack(">8Q", *h)


# --------------------------------------------------------------------------- AES (FIPS 197)


def _xtime(x: int) -> int:
    return ((x << 1) ^ 0x11B) & 0xFF if x & 0x80 else x << 1


def _mul(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = _xtime(a)
        b >>= 1
    return out


def aes_expand(key: bytes, sbox: Sequence[int], rcon: Sequence[int]) -> List[int]:
    words = [int.from_bytes(key[i:i + 4], "big") for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = words[i - 1]
        if i % 4 == 0:
            t = rotl32(t, 8)
            t = int.from_bytes(bytes(sbox[b] for b in t.to_bytes(4, "big")), "big") ^ (rcon[i // 4 - 1] << 24)
        words.append(words[i - 4] ^ t)
    return words


def aes_encrypt_sbox(block: bytes, key: bytes, sbox: Sequence[int], rcon: Sequence[int]) -> bytes:
    w = aes_expand(key, sbox, rcon)
    s = [b ^ k for b, k in zip(block, b"".join(x.to_bytes(4, "big") for x in w[:4]))]
    for r in range(1, 11):
        s = [sbox[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows (column-major state)
        if r < 10:
            mixed = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                mixed += [_mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3], a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3],
                          a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3), _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)]
            s = mixed
        rk = b"".join(x.to_bytes(4, "big") for x in w[4 * r:4 * r + 4])
        s = [b ^ k for b, k in zip(s, rk)]
    return bytes(s)


def aes_encrypt_ttable(block: bytes, key: bytes, sbox: Sequence[int], rcon: Sequence[int],
                       te: Sequence[Sequence[int]]) -> bytes:
    """The T-table formulation: each round is four lookups per column into Te0..Te3."""
    w = aes_expand(key, sbox, rcon)
    s = [int.from_bytes(block[i:i + 4], "big") ^ w[i // 4] for i in range(0, 16, 4)]
    for r in range(1, 10):
        s = [te[0][s[c] >> 24] ^ te[1][(s[(c + 1) % 4] >> 16) & 0xFF] ^ te[2][(s[(c + 2) % 4] >> 8) & 0xFF]
             ^ te[3][s[(c + 3) % 4] & 0xFF] ^ w[4 * r + c] for c in range(4)]
    out = []
    for c in range(4):
        value = (sbox[s[c] >> 24] << 24) | (sbox[(s[(c + 1) % 4] >> 16) & 0xFF] << 16) | \
                (sbox[(s[(c + 2) % 4] >> 8) & 0xFF] << 8) | sbox[s[(c + 3) % 4] & 0xFF]
        out.append(value ^ w[40 + c])
    return b"".join(x.to_bytes(4, "big") for x in out)


def aes_decrypt_ttable(block: bytes, key: bytes, sbox: Sequence[int], inv_sbox: Sequence[int],
                       rcon: Sequence[int], td: Sequence[Sequence[int]]) -> bytes:
    """The equivalent inverse cipher with Td0..Td3 (round keys passed through InvMixColumns)."""
    w = aes_expand(key, sbox, rcon)
    keys = [w[4 * r:4 * r + 4] for r in range(11)][::-1]
    for r in range(1, 10):
        keys[r] = [td[0][sbox[k >> 24]] ^ td[1][sbox[(k >> 16) & 0xFF]] ^ td[2][sbox[(k >> 8) & 0xFF]]
                   ^ td[3][sbox[k & 0xFF]] for k in keys[r]]
    s = [int.from_bytes(block[i:i + 4], "big") ^ keys[0][i // 4] for i in range(0, 16, 4)]
    for r in range(1, 10):
        s = [td[0][s[c] >> 24] ^ td[1][(s[(c + 3) % 4] >> 16) & 0xFF] ^ td[2][(s[(c + 2) % 4] >> 8) & 0xFF]
             ^ td[3][s[(c + 1) % 4] & 0xFF] ^ keys[r][c] for c in range(4)]
    out = []
    for c in range(4):
        value = (inv_sbox[s[c] >> 24] << 24) | (inv_sbox[(s[(c + 3) % 4] >> 16) & 0xFF] << 16) | \
                (inv_sbox[(s[(c + 2) % 4] >> 8) & 0xFF] << 8) | inv_sbox[s[(c + 1) % 4] & 0xFF]
        out.append(value ^ keys[10][c])
    return b"".join(x.to_bytes(4, "big") for x in out)


# --------------------------------------------------------------------------- DES (FIPS 46-3)


def _gf_mul(a: int, b: int, poly: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return out


# --------------------------------------------------------------------------- Twofish (Twofish paper, section 4)

_TWOFISH_MDS = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01), (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
_TWOFISH_RS = ((0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E), (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
               (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19), (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03))


def _twofish_h(x: int, words: Sequence[int], q0: Sequence[int], q1: Sequence[int]) -> int:
    """The function h for a 128-bit key (k = 2): two layers of q and key bytes, then the MDS matrix (GF(2^8), 0x169)."""
    y = [(x >> (8 * i)) & 0xFF for i in range(4)]
    l0 = [(words[0] >> (8 * i)) & 0xFF for i in range(4)]
    l1 = [(words[1] >> (8 * i)) & 0xFF for i in range(4)]
    y = [q1[q0[q0[y[0]] ^ l1[0]] ^ l0[0]], q0[q0[q1[y[1]] ^ l1[1]] ^ l0[1]],
         q1[q1[q0[y[2]] ^ l1[2]] ^ l0[2]], q0[q1[q1[y[3]] ^ l1[3]] ^ l0[3]]]
    z = [0, 0, 0, 0]
    for row in range(4):
        for col in range(4):
            z[row] ^= _gf_mul(_TWOFISH_MDS[row][col], y[col], 0x169)
    return z[0] | (z[1] << 8) | (z[2] << 16) | (z[3] << 24)


def twofish128_encrypt(block: bytes, key: bytes, q0: Sequence[int], q1: Sequence[int]) -> bytes:
    """Twofish with a 128-bit key, from the specification (key schedule, 16 rounds, whitening)."""
    m = list(struct.unpack("<4I", key))
    even, odd = (m[0], m[2]), (m[1], m[3])
    s = []
    for i in range(2):
        chunk = key[8 * i:8 * i + 8]
        values = [0, 0, 0, 0]
        for row in range(4):
            for col in range(8):
                values[row] ^= _gf_mul(_TWOFISH_RS[row][col], chunk[col], 0x14D)
        s.append(values[0] | (values[1] << 8) | (values[2] << 16) | (values[3] << 24))
    sbox_key = (s[1], s[0])  # S = (S_{k-1}, ..., S_0)
    rho = 0x01010101
    k = []
    for i in range(20):
        a = _twofish_h(2 * i * rho, even, q0, q1)
        b = rotl32(_twofish_h((2 * i + 1) * rho, odd, q0, q1), 8)
        k.append((a + b) & 0xFFFFFFFF)
        k.append(rotl32((a + 2 * b) & 0xFFFFFFFF, 9))
    r = [w ^ k[i] for i, w in enumerate(struct.unpack("<4I", block))]
    for rnd in range(16):
        t0 = _twofish_h(r[0], sbox_key, q0, q1)
        t1 = _twofish_h(rotl32(r[1], 8), sbox_key, q0, q1)
        f0 = (t0 + t1 + k[2 * rnd + 8]) & 0xFFFFFFFF
        f1 = (t0 + 2 * t1 + k[2 * rnd + 9]) & 0xFFFFFFFF
        r2 = rotr32(r[2] ^ f0, 1)
        r3 = rotl32(r[3], 1) ^ f1
        r = [r2, r3, r[0], r[1]]
    out = [r[2] ^ k[4], r[3] ^ k[5], r[0] ^ k[6], r[1] ^ k[7]]
    return struct.pack("<4I", *out)


def _permute(value: int, table: Sequence[int], width: int) -> int:
    out = 0
    for position in table:
        out = (out << 1) | ((value >> (width - position)) & 1)
    return out


def des_encrypt(block: int, key: int, ip: Sequence[int], fp: Sequence[int], e: Sequence[int], p: Sequence[int],
                pc1: Sequence[int], pc2: Sequence[int], shifts: Sequence[int],
                sboxes: Sequence[Sequence[int]]) -> int:
    cd = _permute(key, pc1, 64)
    c, d = cd >> 28, cd & 0xFFFFFFF
    subkeys = []
    for shift in shifts:
        c = ((c << shift) | (c >> (28 - shift))) & 0xFFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0xFFFFFFF
        subkeys.append(_permute((c << 28) | d, pc2, 56))
    value = _permute(block, ip, 64)
    left, right = value >> 32, value & M32
    for subkey in subkeys:
        x = _permute(right, e, 32) ^ subkey
        out = 0
        for i in range(8):
            six = (x >> (42 - 6 * i)) & 0x3F
            row = ((six >> 4) & 2) | (six & 1)
            col = (six >> 1) & 0xF
            out = (out << 4) | sboxes[i][16 * row + col]
        left, right = right, left ^ _permute(out, p, 32)
    return _permute((right << 32) | left, fp, 64)


def des_encrypt_sp(block: int, key: int, ip: Sequence[int], fp: Sequence[int], e: Sequence[int],
                   pc1: Sequence[int], pc2: Sequence[int], shifts: Sequence[int], sp: Sequence[Sequence[int]],
                   rotation: int = 0) -> int:
    """DES whose round function is eight lookups in combined S-box and P tables (each word rotated left by
    ``rotation`` bits, as d3des-style tables are)."""
    cd = _permute(key, pc1, 64)
    c, d = cd >> 28, cd & 0xFFFFFFF
    subkeys = []
    for shift in shifts:
        c = ((c << shift) | (c >> (28 - shift))) & 0xFFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0xFFFFFFF
        subkeys.append(_permute((c << 28) | d, pc2, 56))
    value = _permute(block, ip, 64)
    left, right = value >> 32, value & M32
    for subkey in subkeys:
        x = _permute(right, e, 32) ^ subkey
        out = 0
        for i in range(8):
            out ^= sp[i][(x >> (42 - 6 * i)) & 0x3F]
        out = rotr32(out, rotation) if rotation else out
        left, right = right, left ^ out
    return _permute((right << 32) | left, fp, 64)


# --------------------------------------------------------------------------- Blowfish


def blowfish_encrypt(block: int, key: bytes, p_init: Sequence[int], s_init: Sequence[Sequence[int]]) -> int:
    p = list(p_init)
    s = [list(box) for box in s_init]

    def f(x: int) -> int:
        return ((((s[0][x >> 24] + s[1][(x >> 16) & 0xFF]) & M32) ^ s[2][(x >> 8) & 0xFF]) + s[3][x & 0xFF]) & M32

    def encrypt(left: int, right: int) -> Tuple[int, int]:
        for i in range(16):
            left ^= p[i]
            right ^= f(left)
            left, right = right, left
        left, right = right, left
        right ^= p[16]
        left ^= p[17]
        return left, right

    for i in range(18):
        word = 0
        for j in range(4):
            word = (word << 8) | key[(4 * i + j) % len(key)]
        p[i] ^= word
    left = right = 0
    for i in range(0, 18, 2):
        left, right = encrypt(left, right)
        p[i], p[i + 1] = left, right
    for box in range(4):
        for i in range(0, 256, 2):
            left, right = encrypt(left, right)
            s[box][i], s[box][i + 1] = left, right
    left, right = encrypt(block >> 32, block & M32)
    return (left << 32) | right


# --------------------------------------------------------------------------- Mersenne Twister


def mt19937(seed: int, count: int, params) -> int:
    n, m, matrix, b, c, f = params
    mt = [seed & M32]
    for i in range(1, n):
        mt.append((f * (mt[-1] ^ (mt[-1] >> 30)) + i) & M32)
    index = n
    value = 0
    for _ in range(count):
        if index >= n:
            for i in range(n):
                y = (mt[i] & 0x80000000) | (mt[(i + 1) % n] & 0x7FFFFFFF)
                mt[i] = mt[(i + m) % n] ^ (y >> 1) ^ (matrix if y & 1 else 0)
            index = 0
        y = mt[index]
        index += 1
        y ^= y >> 11
        y ^= (y << 7) & b
        y ^= (y << 15) & c
        y ^= y >> 18
        value = y
    return value


def mt19937_64(seed: int, count: int, params) -> int:
    n, m, matrix, b, c, d, f = params
    mt = [seed & M64]
    for i in range(1, n):
        mt.append((f * (mt[-1] ^ (mt[-1] >> 62)) + i) & M64)
    index = n
    value = 0
    upper, lower = 0xFFFFFFFF80000000, 0x7FFFFFFF
    for _ in range(count):
        if index >= n:
            for i in range(n):
                x = (mt[i] & upper) | (mt[(i + 1) % n] & lower)
                mt[i] = mt[(i + m) % n] ^ (x >> 1) ^ (matrix if x & 1 else 0)
            index = 0
        x = mt[index]
        index += 1
        x ^= (x >> 29) & d
        x ^= (x << 17) & b
        x ^= (x << 37) & c
        x ^= x >> 43
        value = x
    return value


# --------------------------------------------------------------------------- CRC


def crc(data: bytes, table: Sequence[int], width: int, reflected: bool, init: int, xorout: int) -> int:
    mask = (1 << width) - 1
    value = init
    for byte in data:
        if reflected:
            value = (value >> 8) ^ table[(value ^ byte) & 0xFF]
        else:
            value = ((value << 8) & mask) ^ table[((value >> (width - 8)) ^ byte) & 0xFF]
    return (value ^ xorout) & mask


# --------------------------------------------------------------------------- curves and primes


def on_weierstrass(x: int, y: int, a: int, b: int, p: int) -> bool:
    return (y * y - (x * x * x + a * x + b)) % p == 0


def point_mul(k: int, point, a: int, p: int):
    """``k * point`` on y^2 = x^3 + ax + b (affine; ``None`` is the point at infinity)."""
    def add(p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        (x1, y1), (x2, y2) = p1, p2
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if p1 == p2:
            slope = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
        else:
            slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
        x3 = (slope * slope - x1 - x2) % p
        return x3, (slope * (x1 - x3) - y1) % p

    result = None
    addend = point
    while k:
        if k & 1:
            result = add(result, addend)
        addend = add(addend, addend)
        k >>= 1
    return result


def miller_rabin(n: int, rounds: Sequence[int] = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) -> bool:
    if n < 2:
        return False
    for small in rounds:
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for base in rounds:
        x = pow(base, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True
