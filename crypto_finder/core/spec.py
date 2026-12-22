"""Transcriptions of the few specification tables that no formula generates.

Everything else in the catalog is computed (``mathgen``).  Each table names
the section of the specification it comes from; ``tests/test_core_kat.py``
runs reference implementations on them against published test vectors, so a
wrong digit cannot go unnoticed.  Only tuples, ints and strings live here.
"""

from __future__ import annotations

__all__ = (
    "BLAKE2_SIGMA",
    "CHACHA_SIGMA",
    "CHACHA_TAU",
    "DES_E",
    "DES_IP",
    "DES_P",
    "DES_PC1",
    "DES_PC2",
    "DES_SBOXES",
    "DES_SHIFTS",
    "DIGEST_OIDS",
    "HASH_OIDS",
    "HASH_PARAM_OIDS",
    "MODP_GROUPS",
    "MT19937",
    "MT19937_64",
    "P256",
    "P384",
    "SECP256K1",
    "SHA512_224_IV",
    "SHA512_256_IV",
    "TWOFISH_Q0_T",
    "TWOFISH_Q1_T",
    "WHIRLPOOL_CIRCULANT",
    "WHIRLPOOL_E",
    "WHIRLPOOL_R",
)

# --------------------------------------------------------------------------- DES (FIPS 46-3)

#: Initial permutation IP (FIPS 46-3, "Enciphering"); the final permutation is its inverse.
DES_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
#: E bit-selection table (FIPS 46-3, "The Cipher Function f").
DES_E = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)
#: Permutation P (FIPS 46-3, "The Cipher Function f").
DES_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
#: Permuted choice 1 (FIPS 46-3, Appendix 1 "Key Schedule Calculation").
DES_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
#: Permuted choice 2 (FIPS 46-3, Appendix 1).
DES_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
#: Left shifts of the key schedule (FIPS 46-3, Appendix 1).
DES_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
#: S1 to S8 (FIPS 46-3, Appendix 1 "Primitive Functions"), each as 4 rows of 16 entries, row-major.
DES_SBOXES = (
    (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
)

# --------------------------------------------------------------------------- BLAKE2 (RFC 7693 2.7)

#: The message schedule SIGMA; rounds 10 and 11 of BLAKE2b reuse rows 0 and 1.
BLAKE2_SIGMA = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
)

# --------------------------------------------------------------------------- Twofish (Twofish paper 4.3.5)

#: The 4-bit permutations t0..t3 that build the fixed permutation q0.
TWOFISH_Q0_T = (
    (0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4),
    (0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD),
    (0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1),
    (0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA),
)
#: The 4-bit permutations t0..t3 that build the fixed permutation q1.
TWOFISH_Q1_T = (
    (0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5),
    (0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8),
    (0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF),
    (0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA),
)

# --------------------------------------------------------------------------- Whirlpool (ISO/IEC 10118-3; Whirlpool paper 6.1)

#: The E mini-box of the S-box construction (E^-1 is its inverse).
WHIRLPOOL_E = (0x1, 0xB, 0x9, 0xC, 0xD, 0x6, 0xF, 0x3, 0xE, 0x8, 0x7, 0x4, 0xA, 0x2, 0x5, 0x0)
#: The R mini-box of the S-box construction.
WHIRLPOOL_R = (0x7, 0xC, 0xB, 0xD, 0xE, 0x4, 0x9, 0xF, 0x6, 0x3, 0x8, 0xA, 0x2, 0x5, 0x1, 0x0)
#: First row of the circulant MDS matrix of the diffusion layer.
WHIRLPOOL_CIRCULANT = (1, 1, 4, 1, 8, 5, 2, 9)

# --------------------------------------------------------------------------- Mersenne Twister (Matsumoto and Nishimura)

#: MT19937: (n, m, matrix A, tempering mask b, tempering mask c, initialization multiplier).
MT19937 = (624, 397, 0x9908B0DF, 0x9D2C5680, 0xEFC60000, 1812433253)
#: MT19937-64: (n, m, matrix A, tempering mask b, tempering mask c, tempering mask d, initialization multiplier).
MT19937_64 = (312, 156, 0xB5026F5AA96619E9, 0x71D67FFFEDA60000, 0xFFF7EEE000000000, 0x5555555555555555,
              6364136223846793005)

# --------------------------------------------------------------------------- elliptic curves (FIPS 186-5, SP 800-186, SEC 2)

#: P-256: (b, n, Gx, Gy); p = 2^256 - 2^224 + 2^192 + 2^96 - 1 and a = -3 (SP 800-186 3.2.1.3).
P256 = (
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
#: P-384: (b, n, Gx, Gy); p = 2^384 - 2^128 - 2^96 + 2^32 - 1 and a = -3 (SP 800-186 3.2.1.4).
P384 = (
    0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
)
#: secp256k1: (n, Gx, Gy); p = 2^256 - 2^32 - 977, a = 0 and b = 7 (SEC 2 2.4.1).
SECP256K1 = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

# --------------------------------------------------------------------------- Diffie-Hellman MODP groups

#: (bits, k) of the MODP primes 2^N - 2^(N-64) - 1 + 2^64 * (floor(2^(N-130) pi) + k):
#: RFC 2409 6.1 and 6.2 (768, 1024 bits) and RFC 3526 2 to 7 (1536 to 8192 bits).
MODP_GROUPS = ((768, 149686), (1024, 129093), (1536, 741804), (2048, 124476), (3072, 1690314), (4096, 240904),
               (6144, 929484), (8192, 4743158))

# --------------------------------------------------------------------------- object identifiers

#: Hash algorithms of EMSA-PKCS1-v1_5 DigestInfo: (name, OID, digest bytes) (RFC 8017 9.2, note 1).
DIGEST_OIDS = (
    ("MD5", "1.2.840.113549.2.5", 16),
    ("SHA1", "1.3.14.3.2.26", 20),
    ("SHA224", "2.16.840.1.101.3.4.2.4", 28),
    ("SHA256", "2.16.840.1.101.3.4.2.1", 32),
    ("SHA384", "2.16.840.1.101.3.4.2.2", 48),
    ("SHA512", "2.16.840.1.101.3.4.2.3", 64),
    ("SHA512_224", "2.16.840.1.101.3.4.2.5", 28),
    ("SHA512_256", "2.16.840.1.101.3.4.2.6", 32),
)
#: Object identifiers of the hash families reported in a CBOM: (family id, OID).
HASH_OIDS = (
    ("md4", "1.2.840.113549.2.4"),
    ("md5", "1.2.840.113549.2.5"),
    ("sha1", "1.3.14.3.2.26"),
    ("ripemd160", "1.3.36.3.2.1"),
    ("whirlpool", "1.0.10118.3.0.55"),
)
#: Hash families whose object identifier depends on the parameter set: (family id, parameter set, name, OID)
#: (NIST Computer Security Objects Register, the same OIDs as in DIGEST_OIDS).
HASH_PARAM_OIDS = (
    ("sha256", "224", "SHA-224", "2.16.840.1.101.3.4.2.4"),
    ("sha256", "256", "SHA-256", "2.16.840.1.101.3.4.2.1"),
    ("sha512", "384", "SHA-384", "2.16.840.1.101.3.4.2.2"),
    ("sha512", "512", "SHA-512", "2.16.840.1.101.3.4.2.3"),
    ("sha512", "512/224", "SHA-512/224", "2.16.840.1.101.3.4.2.5"),
    ("sha512", "512/256", "SHA-512/256", "2.16.840.1.101.3.4.2.6"),
)

# --------------------------------------------------------------------------- SHA-512/t (FIPS 180-4 5.3.6)

#: Initial hash value of SHA-512/224 (FIPS 180-4 5.3.6.1; the output of the SHA-512/t IV generation function).
SHA512_224_IV = (
    0x8C3D37C819544DA2, 0x73E1996689DCD4D6, 0x1DFAB7AE32FF9C82, 0x679DD514582F9FCF,
    0x0F6D2B697BD44DA8, 0x77E36F7304C48942, 0x3F9D85A86A1D36C8, 0x1112E6AD91D692A1,
)
#: Initial hash value of SHA-512/256 (FIPS 180-4 5.3.6.2).
SHA512_256_IV = (
    0x22312194FC2BF72C, 0x9F555FA3C84C64C2, 0x2393B86B6F53B151, 0x963877195940EABD,
    0x96283EE2A88EFFE3, 0xBE5E1E2553863992, 0x2B0199FC2C85B8AA, 0x0EB72DDC81C52CA2,
)

# --------------------------------------------------------------------------- ChaCha20 and Salsa20 (RFC 8439 2.3; Salsa20 specification)

#: The constant of 256-bit keys, "expand 32-byte k".
CHACHA_SIGMA = "expand 32-byte k"
#: The constant of 128-bit keys, "expand 16-byte k".
CHACHA_TAU = "expand 16-byte k"
