from __future__ import annotations

import pytest

from crypto_finder.core import spec
from crypto_finder.core.errors import ParseError
from crypto_finder.core.families import CBOM_FUNCTIONS, CBOM_PRIMITIVES, FAMILIES, Level, by_id, display_names


def test_family_ids_are_unique_and_complete():
    ids = [f.id for f in FAMILIES]
    assert len(ids) == len(set(ids)) == 37
    for expected in ("md4", "md5", "sha1", "ripemd160", "sha256", "sha512", "sha3", "blake2s", "blake2b", "blake256",
                     "whirlpool",
                     "aes", "des", "blowfish", "twofish", "camellia", "tea", "xtea", "xxtea", "rc5", "rc6", "chacha20",
                     "salsa20", "crc16", "crc32", "crc32c", "crc64", "mt19937", "mt19937_64", "p256", "p384",
                     "secp256k1", "curve25519", "dh_modp", "rsa_pkcs1", "mlkem", "mldsa"):
        assert expected in ids


def test_thresholds_and_fingerprints():
    for family in FAMILIES:
        assert 1 <= family.medium_hits <= family.high_hits, family.id
        assert 0 <= family.fingerprint_min <= len(family.fingerprints), family.id
        assert family.fp_needs >= 1 and family.short_tables >= 1
        for op, amount, width in family.fingerprints:
            assert op in ("rol", "shl", "shr") and width in (4, 8) and 0 < amount < 8 * width


def test_cbom_fields():
    for family in FAMILIES:
        if family.kind in ("checksum", "prng"):
            assert family.cbom_primitive is None and not family.crypto_functions
        else:
            assert family.cbom_primitive in CBOM_PRIMITIVES, family.id
            assert family.crypto_functions and set(family.crypto_functions) <= CBOM_FUNCTIONS
        assert family.quantum_vulnerable == (family.kind == "public-key"), family.id
    oids = dict(spec.HASH_OIDS)
    for family in FAMILIES:
        if family.id in oids:
            assert family.oid == oids[family.id]


def test_level_parse_and_labels():
    assert Level.parse("Medium") is Level.MEDIUM and Level.parse(" high ") is Level.HIGH and Level.LOW.label == "low"
    for bad in ("", "critical", None, 2):
        with pytest.raises(ParseError):
            Level.parse(bad)


def test_lookup_helpers():
    table = by_id()
    assert table["sha256"].name == "SHA-256"
    with pytest.raises(TypeError):
        table["new"] = None  # type: ignore[index]
    assert display_names(("sha256", "blake2s")) == "SHA-256/BLAKE2s" and display_names(("unknown",)) == "unknown"
