"""The algorithm families the plugin knows, with their confidence thresholds and IL fingerprints.

A family's code evidence is scored per function: ``medium_hits`` and
``high_hits`` distinct constants of the family reach medium and high
confidence, and matching at least ``fingerprint_min`` of its
``fingerprints`` (rotation or shift amounts at a width) raises the level by
one (for RC6 only once both of its constants are present).  Fingerprints
alone give low confidence, and only for families with at least three
distinctive ones.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from types import MappingProxyType
from typing import FrozenSet, Mapping, Optional, Tuple

from .errors import ParseError

__all__ = ("CBOM_PRIMITIVES", "FAMILIES", "Family", "Level", "by_id", "display_names", "rol", "shl", "shr")

#: ``algorithmProperties.primitive`` values of CycloneDX 1.6.
CBOM_PRIMITIVES = frozenset({
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem",
    "ae", "combiner", "other", "unknown",
})
#: ``algorithmProperties.cryptoFunctions`` values of CycloneDX 1.6.
CBOM_FUNCTIONS = frozenset({
    "generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify", "encapsulate",
    "decapsulate", "other", "unknown",
})


class Level(enum.IntEnum):
    """Confidence of a finding; ``NONE`` is never reported."""

    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, text: object) -> "Level":
        """``"low"``, ``"medium"`` or ``"high"`` (any case); anything else raises :class:`ParseError`."""
        if not isinstance(text, str) or text.strip().upper() not in ("LOW", "MEDIUM", "HIGH"):
            raise ParseError(f"unknown confidence level {text!r} (use low, medium or high)")
        return cls[text.strip().upper()]


Fingerprint = Tuple[str, int, int]


def rol(*amounts: int, width: int = 4) -> FrozenSet[Fingerprint]:
    return frozenset(("rol", a, width) for a in amounts)


def shl(*amounts: int, width: int = 4) -> FrozenSet[Fingerprint]:
    return frozenset(("shl", a, width) for a in amounts)


def shr(*amounts: int, width: int = 4) -> FrozenSet[Fingerprint]:
    return frozenset(("shr", a, width) for a in amounts)


@dataclass(frozen=True, slots=True)
class Family:
    id: str
    name: str
    kind: str
    cbom_primitive: Optional[str]
    crypto_functions: Tuple[str, ...]
    quantum_vulnerable: bool
    medium_hits: int
    high_hits: int
    fingerprints: FrozenSet[Fingerprint] = frozenset()
    fingerprint_min: int = 0
    oid: Optional[str] = None
    spec: str = ""
    #: (evidence name prefix, parameter set) pairs: evidence that fixes the parameter set.
    params: Tuple[Tuple[str, str], ...] = ()
    curve: Optional[str] = None
    #: Distinct constants needed before the fingerprints raise the level (RC6's rotation by 5 is common).
    fp_needs: int = 1
    #: Distinct tables shorter than 32 bytes needed for them to count as medium (one DER DigestInfo prefix is in
    #: every signed file; an RSA implementation holds several).
    short_tables: int = 1


_HASH = ("digest",)
_CIPHER = ("encrypt", "decrypt")

FAMILIES: Tuple[Family, ...] = (
    # ------------------------------------------------------------------ hash functions
    Family("md4", "MD4", "hash", "hash", _HASH, False, 4, 6, rol(3, 7, 11, 19), 4, "1.2.840.113549.2.4", "RFC 1320"),
    Family("md5", "MD5", "hash", "hash", _HASH, False, 4, 16, rol(7, 12, 17, 22), 4, "1.2.840.113549.2.5", "RFC 1321"),
    Family("sha1", "SHA-1", "hash", "hash", _HASH, False, 3, 6, rol(5, 30), 2, "1.3.14.3.2.26", "FIPS 180-4"),
    Family("ripemd160", "RIPEMD-160", "hash", "hash", _HASH, False, 4, 8, frozenset(), 0, "1.3.36.3.2.1",
           "ISO/IEC 10118-3"),
    Family("sha256", "SHA-256", "hash", "hash", _HASH, False, 4, 16, rol(30, 19, 10, 26, 21, 7), 4, None,
           "FIPS 180-4", (("SHA224_", "224"), ("SHA256_IV", "256"))),
    Family("sha512", "SHA-512", "hash", "hash", _HASH, False, 4, 16, rol(36, 30, 25, 50, 46, 23, width=8), 4, None,
           "FIPS 180-4", (("SHA384_", "384"), ("SHA512_IV", "512"), ("SHA512_224_", "512/224"),
                          ("SHA512_256_", "512/256"))),
    Family("sha3", "SHA-3/Keccak", "hash", "hash", _HASH, False, 4, 8,
           rol(1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14, width=8),
           12, None, "FIPS 202"),
    Family("blake2s", "BLAKE2s", "hash", "hash", _HASH, False, 4, 9, rol(16, 20, 24, 25), 4, None, "RFC 7693"),
    Family("blake2b", "BLAKE2b", "hash", "hash", _HASH, False, 4, 9, rol(32, 40, 48, 1, width=8), 4, None,
           "RFC 7693"),
    # BLAKE-256's constants are the first 16 Blowfish P words (both are pi digits); its rotations are BLAKE2s's.
    Family("blake256", "BLAKE-256", "hash", "hash", _HASH, False, 4, 8, rol(16, 20, 24, 25), 4, None,
           "BLAKE SHA-3 proposal"),
    Family("whirlpool", "Whirlpool", "hash", "hash", _HASH, False, 3, 6, frozenset(), 0, "1.0.10118.3.0.55",
           "ISO/IEC 10118-3"),
    # ------------------------------------------------------------------ block ciphers
    Family("aes", "AES", "block-cipher", "block-cipher", _CIPHER, False, 2, 4, spec="FIPS 197"),
    Family("des", "DES/3DES", "block-cipher", "block-cipher", _CIPHER, False, 2, 4, spec="FIPS 46-3"),
    Family("blowfish", "Blowfish", "block-cipher", "block-cipher", _CIPHER, False, 4, 8, spec="Blowfish paper"),
    Family("twofish", "Twofish", "block-cipher", "block-cipher", _CIPHER, False, 2, 4, spec="Twofish paper"),
    Family("camellia", "Camellia", "block-cipher", "block-cipher", _CIPHER, False, 2, 4, spec="RFC 3713"),
    Family("tea", "TEA", "block-cipher", "block-cipher", _CIPHER, False, 2, 3, shl(4) | shr(5), 2,
           spec="TEA paper"),
    Family("xtea", "XTEA", "block-cipher", "block-cipher", _CIPHER, False, 2, 3, shl(4) | shr(5, 11), 3,
           spec="XTEA report"),
    Family("xxtea", "XXTEA", "block-cipher", "block-cipher", _CIPHER, False, 2, 3, shl(2, 4) | shr(3, 5), 4,
           spec="XXTEA report"),
    Family("rc5", "RC5", "block-cipher", "block-cipher", _CIPHER, False, 2, 4, spec="RFC 2040"),
    Family("rc6", "RC6", "block-cipher", "block-cipher", _CIPHER, False, 2, 4, rol(5), 1, spec="RC6 paper",
           fp_needs=2),
    # ------------------------------------------------------------------ stream ciphers
    Family("chacha20", "ChaCha20", "stream-cipher", "stream-cipher", _CIPHER, False, 2, 5, rol(16, 12, 8, 7), 4,
           spec="RFC 8439"),
    Family("salsa20", "Salsa20", "stream-cipher", "stream-cipher", _CIPHER, False, 2, 5, rol(7, 9, 13, 18), 4,
           spec="Salsa20 specification"),
    # ------------------------------------------------------------------ checksums (not in the CBOM)
    Family("crc16", "CRC-16", "checksum", None, (), False, 2, 3, spec="ITU-T V.41 and X.25, ARC"),
    Family("crc32", "CRC-32", "checksum", None, (), False, 2, 3, shr(1) | shl(1), 1, spec="ISO 3309, ITU-T V.42"),
    Family("crc32c", "CRC-32C", "checksum", None, (), False, 2, 3, shr(1) | shl(1), 1, spec="RFC 3720"),
    Family("crc64", "CRC-64", "checksum", None, (), False, 2, 3, shr(1, width=8) | shl(1, width=8), 1,
           spec="ECMA-182"),
    # ------------------------------------------------------------------ pseudo-random generators (not in the CBOM)
    Family("mt19937", "MT19937", "prng", None, (), False, 2, 3, spec="Mersenne Twister paper"),
    Family("mt19937_64", "MT19937-64", "prng", None, (), False, 2, 3, spec="Mersenne Twister paper"),
    # ------------------------------------------------------------------ public-key
    Family("p256", "NIST P-256", "public-key", "other", ("unknown",), True, 2, 4, spec="FIPS 186-5, SP 800-186",
           curve="P-256"),
    Family("p384", "NIST P-384", "public-key", "other", ("unknown",), True, 2, 4, spec="FIPS 186-5, SP 800-186",
           curve="P-384"),
    Family("secp256k1", "secp256k1", "public-key", "other", ("unknown",), True, 2, 4, spec="SEC 2",
           curve="secp256k1"),
    Family("curve25519", "X25519/Ed25519", "public-key", "other", ("unknown",), True, 2, 4,
           spec="RFC 7748, RFC 8032", curve="Curve25519"),
    Family("dh_modp", "Diffie-Hellman MODP", "public-key", "key-agree", ("keygen",), True, 2, 4,
           spec="RFC 2409, RFC 3526",
           params=(("MODP768", "768"), ("MODP1024", "1024"), ("MODP1536", "1536"), ("MODP2048", "2048"),
                   ("MODP3072", "3072"), ("MODP4096", "4096"), ("MODP6144", "6144"), ("MODP8192", "8192"))),
    Family("rsa_pkcs1", "RSA PKCS#1 v1.5", "public-key", "signature", ("sign", "verify"), True, 2, 4,
           spec="RFC 8017", short_tables=3),
    # ------------------------------------------------------------------ post-quantum
    Family("mlkem", "ML-KEM", "pqc", "kem", ("keygen", "encapsulate", "decapsulate"), False, 2, 4,
           spec="FIPS 203"),
    Family("mldsa", "ML-DSA", "pqc", "signature", ("keygen", "sign", "verify"), False, 2, 4, spec="FIPS 204"),
)


def by_id() -> Mapping[str, Family]:
    """Read-only mapping of family id to :class:`Family`."""
    return MappingProxyType({f.id: f for f in FAMILIES})


def display_names(ids) -> str:
    """``"SHA-256/BLAKE2s"`` for a group of family ids (in the given order)."""
    table = by_id()
    return "/".join(table[i].name if i in table else str(i) for i in ids)
