from __future__ import annotations

import json
import uuid

import synth
from crypto_finder.core.catalog import sha_constants
from crypto_finder.core.cbom import ROOT_REF, SPEC_VERSION, cbom, serial_number
from crypto_finder.core.code import FunctionFacts, score_function
from crypto_finder.core.families import CBOM_PRIMITIVES, Level, by_id
from crypto_finder.core.inventory import build_inventory
from crypto_finder.core.scan import TableHit

INFO = {"name": "firmware.bin", "sha256": "0" * 64}


def table(catalog, name, layout, address, kind="segment"):
    item = synth.pattern(catalog, name, layout)
    return TableHit(address, address, kind, item.pid, item.length, True)


def full_inventory(catalog):
    hits = [table(catalog, "AES_TE0", "le", 0x1000), table(catalog, "P256_GX", "bn_be", 0x2000),
            table(catalog, "MODP2048_P", "bn_be", 0x3000), table(catalog, "DIGESTINFO_SHA256", "u8", 0x4000),
            table(catalog, "CRC32_TABLE", "le", 0x5000), table(catalog, "SHA256_K", "le", 0x6000),
            table(catalog, "SHA256_IV", "le", 0x7000), table(catalog, "MLKEM_ZETAS", "le", 0x8000),
            table(catalog, "SECP256K1_N", "bn_be", 0x9000, "unmapped"), table(catalog, "CHACHA20_SIGMA", "le", 0xA000)]
    mt = FunctionFacts.create(0xB000, "rng", [(0x9908B0DF, 4, 0), (0x9D2C5680, 4, 0), (0xEFC60000, 4, 0)], [])
    return build_inventory(catalog, hits, findings=[score_function(mt, catalog)])


def test_required_fields(catalog):
    doc = cbom(full_inventory(catalog), INFO, "1.0.0", "2026-01-01T00:00:00Z")
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == SPEC_VERSION == "1.6" and doc["version"] == 1
    assert doc["serialNumber"].startswith("urn:uuid:") and uuid.UUID(doc["serialNumber"][9:])
    assert doc["metadata"]["timestamp"] == "2026-01-01T00:00:00Z"
    assert doc["metadata"]["tools"]["components"] == [{"type": "application", "name": "Crypto Finder", "version": "1.0.0"}]
    assert doc["metadata"]["component"]["hashes"] == [{"alg": "SHA-256", "content": "0" * 64}]
    refs = [c["bom-ref"] for c in doc["components"]]
    assert doc["dependencies"] == [{"ref": ROOT_REF, "dependsOn": refs}] and len(refs) == len(set(refs))
    assert json.loads(json.dumps(doc)) == doc


def test_components(catalog):
    doc = cbom(full_inventory(catalog), INFO, "1.0.0", "t")
    by_name = {c["name"]: c for c in doc["components"]}
    assert "CRC-32" not in by_name and "MT19937" not in by_name  # checksums and PRNGs are not crypto assets
    for component in doc["components"]:
        assert component["type"] == "cryptographic-asset"
        props = component["cryptoProperties"]
        assert props["assetType"] == "algorithm" and props["algorithmProperties"]["primitive"] in CBOM_PRIMITIVES
        values = {p["name"]: p["value"] for p in component["properties"]}
        assert values["crypto-finder:confidence"] in ("medium", "high")
        family = by_id().get(component["bom-ref"].split(":")[-1])
        vulnerable = values["crypto-finder:quantumVulnerable"] == "true"
        assert ("nistQuantumSecurityLevel" in props["algorithmProperties"]) == vulnerable
        if vulnerable:
            assert props["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
            assert family is not None and family.kind == "public-key"
        assert component["evidence"]["occurrences"][0]["location"]
    assert by_name["NIST P-256"]["cryptoProperties"]["algorithmProperties"]["curve"] == "P-256"
    assert by_name["Diffie-Hellman MODP"]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "2048"
    assert by_name["SHA-256"]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "256"
    assert by_name["ML-KEM"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"
    assert "nistQuantumSecurityLevel" not in by_name["ML-KEM"]["cryptoProperties"]["algorithmProperties"]
    assert by_name["secp256k1"]["evidence"]["occurrences"][0]["location"] == "file offset 0x9000"
    group = by_name["ChaCha20/Salsa20"]
    assert {"name": "crypto-finder:alternatives", "value": "ChaCha20 or Salsa20"} in group["properties"]
    assert group["cryptoProperties"]["algorithmProperties"]["primitive"] == "stream-cipher"
    assert "oid" not in group["cryptoProperties"]


def test_hash_oids_and_minimum_level(catalog):
    md5 = FunctionFacts.create(0x1000, "md5", [(v, 4, 0) for v in sha_constants()["MD5_T"][:20]], [])
    inventory = build_inventory(catalog, [], findings=[score_function(md5, catalog)])
    (component,) = cbom(inventory, INFO, "1.0.0", "t")["components"]
    assert component["cryptoProperties"]["oid"] == "1.2.840.113549.2.5"
    assert cbom(inventory, INFO, "1.0.0", "t", Level.HIGH)["components"]
    weak = build_inventory(catalog, [], findings=[score_function(
        FunctionFacts.create(0x1000, "f", [(0x9E3779B9, 4, 0)], []), catalog)])
    assert cbom(weak, INFO, "1.0.0", "t")["components"] == []
    assert cbom(weak, INFO, "1.0.0", "t", Level.LOW)["components"][0]["name"] == "TEA/XTEA/XXTEA/RC5/RC6"


def test_sha2_components_carry_the_oid_and_name_of_their_parameter_set(catalog):
    cases = (("SHA256_IV", "SHA256_K", "SHA-256", "2.16.840.1.101.3.4.2.1"),
             ("SHA224_IV", "SHA256_K", "SHA-224", "2.16.840.1.101.3.4.2.4"),
             ("SHA512_IV", "SHA512_K", "SHA-512", "2.16.840.1.101.3.4.2.3"),
             ("SHA384_IV", "SHA512_K", "SHA-384", "2.16.840.1.101.3.4.2.2"))
    for iv, k, name, oid in cases:
        hits = [table(catalog, iv, "le", 0x1000), table(catalog, k, "le", 0x2000)]
        (component,) = cbom(build_inventory(catalog, hits), INFO, "1.0.0", "t")["components"]
        assert component["name"] == name and component["cryptoProperties"]["oid"] == oid, iv
    unfixed = build_inventory(catalog, [table(catalog, "SHA256_K", "le", 0x2000)])  # 224 or 256: no OID
    (component,) = cbom(unfixed, INFO, "1.0.0", "t")["components"]
    assert component["name"] == "SHA-256" and "oid" not in component["cryptoProperties"]


def test_different_documents_never_share_a_serial_number(catalog):
    inventory = full_inventory(catalog)
    medium = cbom(inventory, INFO, "1.0.0", "2026-01-01T00:00:00Z")
    assert medium["serialNumber"] == cbom(inventory, INFO, "1.0.0", "2026-01-01T00:00:00Z")["serialNumber"]
    for other in (cbom(inventory, INFO, "1.0.0", "2026-01-01T00:00:00Z", Level.HIGH),
                  cbom(inventory, INFO, "1.0.0", "2026-01-01T00:00:01Z"),
                  cbom(build_inventory_empty(), INFO, "1.0.0", "2026-01-01T00:00:00Z")):
        assert other["serialNumber"] != medium["serialNumber"]


def test_serial_number_is_deterministic():
    assert serial_number("ab", "x", "1.0.0") == serial_number("ab", "y", "1.0.0")
    assert serial_number("ab", "x", "1.0.0") != serial_number("ab", "x", "1.0.1")
    assert serial_number("", "x", "1") != serial_number("", "y", "1")
    doc = cbom(build_inventory_empty(), {}, "1.0.0", "t")
    assert doc["metadata"]["component"] == {"type": "file", "bom-ref": ROOT_REF, "name": "binary"}


def build_inventory_empty():
    from crypto_finder.core.catalog import build_catalog

    return build_inventory(build_catalog(include_pqc=False), [])


def test_cut_location_lists_are_marked(catalog):
    from dataclasses import replace
    inventory = full_inventory(catalog)
    document = cbom(inventory, INFO, "1.0", "2026-01-01T00:00:00Z")
    for component in document["components"]:
        assert all(p["name"] != "crypto-finder:locationsTruncated" for p in component["properties"])
    cut = replace(inventory, algorithms=tuple(replace(a, locations_total=len(a.locations) + 3)
                                              for a in inventory.algorithms))
    document = cbom(cut, INFO, "1.0", "2026-01-01T00:00:00Z")
    for component in document["components"]:
        assert {"name": "crypto-finder:locationsTruncated", "value": "3"} in component["properties"]


def test_sha512_t_evidence_names_the_parameter_set(catalog):
    for bits, oid in ((224, "2.16.840.1.101.3.4.2.5"), (256, "2.16.840.1.101.3.4.2.6")):
        inventory = build_inventory(catalog, [table(catalog, f"SHA512_{bits}_IV", "le", 0x1000),
                                              table(catalog, "SHA512_K", "le", 0x2000)])
        (record,) = inventory.algorithms
        assert record.parameter == f"512/{bits}"
        (component,) = cbom(inventory, INFO, "1.0", "2026-01-01T00:00:00Z")["components"]
        assert component["name"] == f"SHA-512/{bits}" and component["cryptoProperties"]["oid"] == oid
    code = FunctionFacts.create(0x401000, "init", [(v, 8, 0) for v in sha_constants()["SHA512_K"][:2]] +
                                [(0x22312194FC2BF72C, 8, 0), (0x9F555FA3C84C64C2, 8, 0)], [])
    inventory = build_inventory(catalog, [], findings=[score_function(code, catalog)])
    assert inventory.algorithms[0].parameter == "512/256"
