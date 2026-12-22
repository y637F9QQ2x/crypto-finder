"""CycloneDX 1.6 cryptography bill of materials (CBOM) of an inventory.

One ``cryptographic-asset`` component of asset type ``algorithm`` per
algorithm found at the minimum confidence or above, with its primitive,
crypto functions, parameter set and curve where the evidence fixes them, its
object identifier (hash functions; for SHA-2 when the parameter set is
fixed, and the component is then named after it, such as SHA-384),
``nistQuantumSecurityLevel`` 0 for the quantum-vulnerable public-key families
(elliptic curves, Diffie-Hellman, RSA), the evidence locations as
occurrences (at most 64; the property ``crypto-finder:locationsTruncated``
gives the number left out), and the plugin's confidence as a property.  Checksums and
pseudo-random generators are not cryptographic assets and are left out.  A
component records evidence of presence, not proof of use.

The serial number is a name-based UUID of the file, the tool version and the
document's content (components, minimum confidence and timestamp), so two
different documents never share a serial number while the same inputs give
the same document.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Dict, List, Mapping, Optional, Tuple

from . import spec
from .families import Level, by_id
from .inventory import AlgorithmRecord, Inventory

__all__ = ("CBOM_SCHEMA", "SPEC_VERSION", "cbom", "serial_number")

SPEC_VERSION = "1.6"
CBOM_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
TOOL_NAME = "Crypto Finder"
ROOT_REF = "crypto-finder:file"
MAX_OCCURRENCES = 64


def serial_number(sha256: str, file_name: str, tool_version: str, content: str = "") -> str:
    """A name-based ``urn:uuid`` of the file (by its SHA-256, else its name), the tool version and ``content``."""
    identity = sha256 or f"name:{file_name}"
    suffix = f":{content}" if content else ""
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'crypto-finder:{identity}:{tool_version}{suffix}')}"


def _named(family_id: str, parameter: Optional[str]) -> Optional[Tuple[str, str]]:
    """``(name, OID)`` of a hash whose parameter set is fixed (SHA-224 for SHA-256 evidence with parameter 224)."""
    for family, value, name, oid in spec.HASH_PARAM_OIDS:
        if family == family_id and value == parameter:
            return name, oid
    return None


def _location(kind: str, location: int) -> str:
    return f"file offset {location:#x}" if kind == "file-offset" else f"{location:#x}"


def _component(record: AlgorithmRecord) -> Dict[str, Any]:
    families = by_id()
    members = [families[f] for f in record.families if f in families]
    primitives = {m.cbom_primitive for m in members}
    functions: List[str] = []
    for member in members:
        for item in member.crypto_functions:
            if item not in functions:
                functions.append(item)
    properties: Dict[str, Any] = {"primitive": primitives.pop() if len(primitives) == 1 else "other",
                                  "executionEnvironment": "software-plain-ram"}
    if record.parameter:
        properties["parameterSetIdentifier"] = record.parameter
    if len(members) == 1 and members[0].curve:
        properties["curve"] = members[0].curve
    properties["cryptoFunctions"] = functions or ["unknown"]
    if record.quantum_vulnerable:
        properties["nistQuantumSecurityLevel"] = 0
    crypto: Dict[str, Any] = {"assetType": "algorithm", "algorithmProperties": properties}
    name = record.name
    named = _named(members[0].id, record.parameter) if len(members) == 1 else None
    if named is not None:
        name, crypto["oid"] = named
    elif len(members) == 1 and members[0].oid:
        crypto["oid"] = members[0].oid
    occurrences = [{"location": _location(kind, location), "additionalContext": f"{kind}: {context}"[:200]}
                   for kind, location, context in record.locations[:MAX_OCCURRENCES]]
    component: Dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto-finder:algorithm:{record.key}",
        "name": name,
        "cryptoProperties": crypto,
        "properties": [
            {"name": "crypto-finder:confidence", "value": record.level.label},
            {"name": "crypto-finder:quantumVulnerable", "value": "true" if record.quantum_vulnerable else "false"},
        ],
    }
    if len(record.families) > 1:
        component["properties"].append({"name": "crypto-finder:alternatives", "value": " or ".join(
            m.name for m in members)})
    dropped = max(record.locations_total, len(record.locations)) - len(occurrences)
    if dropped > 0:
        component["properties"].append({"name": "crypto-finder:locationsTruncated", "value": str(dropped)})
    if occurrences:
        component["evidence"] = {"occurrences": occurrences}
    return component


def cbom(inventory: Inventory, file_info: Mapping[str, Any], tool_version: str, timestamp: str,
         min_level: Level = Level.MEDIUM) -> Dict[str, Any]:
    """The CBOM document (a JSON-ready dict); ``timestamp`` is passed in so the output is reproducible."""
    families = by_id()
    sha256 = str(file_info.get("sha256") or "")
    name = str(file_info.get("name") or "binary")
    components = []
    for record in inventory.algorithms:
        if record.level < min_level:
            continue
        members = [families.get(f) for f in record.families]
        if not members or any(m is None or m.cbom_primitive is None for m in members):
            continue  # checksums and pseudo-random generators are not cryptographic assets
        components.append(_component(record))
    root: Dict[str, Any] = {"type": "file", "bom-ref": ROOT_REF, "name": name}
    if sha256:
        root["hashes"] = [{"alg": "SHA-256", "content": sha256}]
    content = hashlib.sha256(json.dumps({"components": components, "minConfidence": min_level.label,
                                         "timestamp": timestamp}, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        "$schema": CBOM_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial_number(sha256, name, tool_version, content),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": tool_version}]},
            "component": root,
        },
        "components": components,
        "dependencies": [{"ref": ROOT_REF, "dependsOn": [c["bom-ref"] for c in components]}],
    }
