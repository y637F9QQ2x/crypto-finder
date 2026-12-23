"""Combine table hits, ML-KEM/ML-DSA hits and function findings into one inventory, and plan the annotations.

Confidence of an algorithm is the highest confidence of its evidence: a
complete table is high, a truncated prefix (at least the pattern's minimum
length) or a table shorter than 32 bytes is medium (a truncated prefix that
holds a whole table of 32 bytes or more is high), and function findings
bring their own level.  Evidence shared by several algorithms (an ambiguity
group, such as the SHA-256/BLAKE2s IV) is attributed to the one member that
other evidence in the binary confirms unambiguously at medium or above; with
none or several confirmed members it stays a group.

:func:`annotation_plan` turns the inventory into a pure list of edits, so
every decision is made here and the adapter only applies them.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from .catalog import Catalog, group_name
from .code import Claim, FunctionFinding
from .errors import Limit, ScanCancelled
from .families import Level, by_id, display_names
from .pqc import PqcHit
from .scan import TableHit

__all__ = (
    "AlgorithmRecord",
    "Comment",
    "Edit",
    "FunctionRecord",
    "Inventory",
    "NameTable",
    "RenderMap",
    "TableRecord",
    "TagData",
    "TagFunction",
    "TypeTable",
    "annotation_plan",
    "build_inventory",
    "describe_layout",
)

#: Tables shorter than this many bytes give at most medium confidence.
SHORT_TABLE = 32
MAX_LOCATIONS = 64
#: Which locations of an algorithm are kept first when there are more than :data:`MAX_LOCATIONS`.
#: Tables found outside the segments ("file-offset") are table evidence too and rank with the mapped tables.
_LOCATION_PRIORITY = MappingProxyType({"table": 0, "file-offset": 0, "function": 1})
ANNOTATED_KINDS = ("segment", "raw")
_POLL = 1024


@dataclass(frozen=True, slots=True)
class TableRecord:
    address: int
    file_offset: Optional[int]
    region_kind: str
    name: str
    families: Tuple[str, ...]
    labels: Tuple[Tuple[str, str], ...]
    layout: str
    type_width: int
    order: Optional[str]
    signed: bool
    matched_bytes: int
    total_bytes: int
    complete: bool
    level: Level
    source: str = "pattern"
    detail: str = ""

    @property
    def count(self) -> int:
        return self.matched_bytes // self.type_width

    @property
    def coverage(self) -> float:
        return round(self.matched_bytes / self.total_bytes, 4) if self.total_bytes else 0.0

    @property
    def mapped(self) -> bool:
        return self.region_kind != "unmapped"


@dataclass(frozen=True, slots=True)
class FunctionRecord:
    start: int
    name: str
    claims: Tuple[Claim, ...]

    @property
    def level(self) -> Level:
        return max((c.level for c in self.claims), default=Level.NONE)


@dataclass(frozen=True, slots=True)
class AlgorithmRecord:
    families: Tuple[str, ...]
    name: str
    kind: str
    level: Level
    tables: int
    functions: int
    pqc: int
    locations: Tuple[Tuple[str, int, str], ...]
    parameter: Optional[str]
    quantum_vulnerable: bool
    #: How many locations the evidence had before the list was cut to :data:`MAX_LOCATIONS` (0: not counted).
    locations_total: int = 0

    @property
    def key(self) -> str:
        return "+".join(self.families)

    @property
    def locations_dropped(self) -> int:
        """Locations left out of :attr:`locations` by the :data:`MAX_LOCATIONS` cap."""
        return max(0, self.locations_total - len(self.locations))


@dataclass(frozen=True, slots=True)
class Inventory:
    algorithms: Tuple[AlgorithmRecord, ...]
    tables: Tuple[TableRecord, ...]
    functions: Tuple[FunctionRecord, ...]
    skipped: Mapping[str, int]
    limits: Tuple[Limit, ...]
    stats: Mapping[str, int]

    @property
    def empty(self) -> bool:
        return not (self.tables or self.functions)


# --------------------------------------------------------------------------- building


def _table_from_hit(hit: TableHit, catalog: Catalog) -> TableRecord:
    pattern = catalog.patterns[hit.pid]
    complete = hit.complete
    if complete:
        level = Level.HIGH if pattern.length >= SHORT_TABLE else Level.MEDIUM
        detail = "complete"
    else:
        # A truncated table that holds a whole table (zlib's four CRC-32 slicing tables hold the CRC-32 table) is
        # as strong as that table would be on its own; scan.suppress_nested dropped its record to keep one per address.
        inside = hit.complete_inside
        level = Level.HIGH if inside >= SHORT_TABLE else Level.MEDIUM
        detail = f"first {hit.matched_bytes} of {pattern.length} bytes"
        if inside > 0:
            detail += "; holds a complete table"
    return TableRecord(hit.address, hit.file_offset, hit.region_kind, pattern.name, pattern.families, pattern.labels,
                       pattern.layout, pattern.type_width, pattern.order, pattern.signed, hit.matched_bytes,
                       pattern.length, complete, level, "pattern", detail)


def _table_from_pqc(hit: PqcHit) -> TableRecord:
    full = hit.coverage >= 1.0
    level = Level.HIGH if hit.ordered or full else Level.MEDIUM
    order = "ordered" if hit.ordered else "reordered"
    detail = f"{hit.representation}, {hit.coverage:.1%} of the roots in {hit.elements} elements, {order}"
    return TableRecord(hit.address, hit.file_offset, hit.region_kind, hit.name or hit.table.upper(), (hit.scheme,),
                       ((hit.scheme, hit.name or hit.table.upper()),), hit.byte_order, hit.width, hit.byte_order,
                       hit.representation.endswith("signed"), hit.length, hit.length, True, level, "pqc", detail)


def _weak_short_tables(tables: List[TableRecord]) -> List[TableRecord]:
    """Short tables of families that need several of them (``Family.short_tables``) stay low until enough appear.

    A single DER DigestInfo prefix is also part of every certificate and
    Authenticode signature, while an RSA implementation holds the prefixes of
    several hash functions.  Only tables in mapped bytes count: a signed PE
    file carries several DigestInfo prefixes in its certificate overlay.  A
    family that needs a single short table (the AES round constants) is never
    demoted for the table it has, wherever that table is.
    """
    families = by_id()
    found: Dict[str, Set[str]] = {}
    for record in tables:
        if record.total_bytes < SHORT_TABLE and len(record.families) == 1 and record.mapped:
            found.setdefault(record.families[0], set()).add(record.name)
    out = []
    for record in tables:
        family = families.get(record.families[0]) if len(record.families) == 1 else None
        if family is not None and family.short_tables > 1 and record.total_bytes < SHORT_TABLE and \
                len(found.get(family.id, ())) < family.short_tables:
            record = replace(record, level=Level.LOW, detail=record.detail + f" (fewer than {family.short_tables} "
                                                                             "such tables in the file)")
        out.append(record)
    return out


def _overlaps(a_start: int, a_len: int, b_start: int, b_len: int) -> bool:
    return a_start < b_start + b_len and b_start < a_start + a_len


def _resolve_table(record: TableRecord, confirmed: Set[str]) -> TableRecord:
    if len(record.families) < 2:
        return record
    members = [f for f in record.families if f in confirmed]
    if len(members) != 1:
        return record
    chosen = members[0]
    names = [n for f, n in record.labels if f == chosen]
    return replace(record, name=group_name(names), families=(chosen,))


def _resolve_claim(claim: Claim, confirmed: Set[str]) -> Claim:
    if len(claim.families) < 2:
        return claim
    members = [f for f in claim.families if f in confirmed]
    if len(members) != 1:
        return claim
    return claim.restricted(members)


def _merge_claims(claims: Iterable[Claim]) -> Tuple[Claim, ...]:
    merged: Dict[Tuple[str, ...], Claim] = {}
    for claim in claims:
        old = merged.get(claim.families)
        if old is None:
            merged[claim.families] = claim
            continue
        matches = list(old.matches) + [m for m in claim.matches if m not in old.matches]
        merged[claim.families] = Claim(
            claim.families, max(old.level, claim.level), tuple(sorted(set(old.evidence) | set(claim.evidence))),
            tuple(sorted(set(old.fingerprints) | set(claim.fingerprints))),
            tuple(sorted(set(old.tables) | set(claim.tables))), tuple(matches))
    # A group whose members are all claimed on their own adds nothing.
    out = [c for c in merged.values()
           if len(c.families) == 1 or not all((f,) in merged for f in c.families)]
    return tuple(sorted(out, key=lambda c: (-c.level, c.families)))


def _confirmed(tables: Iterable[TableRecord], claims: Iterable[Claim]) -> Set[str]:
    found: Set[str] = set()
    for record in tables:
        if len(record.families) == 1 and record.level >= Level.MEDIUM:
            found.add(record.families[0])
    for claim in claims:
        if len(claim.families) == 1 and claim.level >= Level.MEDIUM:
            found.add(claim.families[0])
    return found


class _ByScheme:
    """Table records of one (family, region kind), sorted by address, for overlap queries in O(log n)."""

    __slots__ = ("addresses", "records")

    def __init__(self) -> None:
        self.addresses: List[int] = []
        self.records: List[TableRecord] = []

    def add(self, record: TableRecord) -> None:
        index = bisect_right(self.addresses, record.address)
        self.addresses.insert(index, record.address)
        self.records.insert(index, record)

    def overlapping(self, start: int, length: int, longest: int) -> List[TableRecord]:
        """Records that overlap ``[start, start + length)``; none is longer than ``longest`` bytes."""
        lo = bisect_left(self.addresses, start - longest + 1)
        hi = bisect_left(self.addresses, start + length)
        return [r for r in self.records[lo:hi] if _overlaps(r.address, r.matched_bytes, start, length)]


def _merge_pqc(tables: List[TableRecord], pqc_hits: Sequence[PqcHit], check: Callable[[int], None]) -> List[TableRecord]:
    """Add the ML-KEM/ML-DSA hits; an exact pattern at the same address wins, a partial one gives way."""
    index: Dict[Tuple[str, str], _ByScheme] = {}
    for record in tables:
        for family in record.families:
            index.setdefault((family, record.region_kind), _ByScheme()).add(record)
    longest = max((r.matched_bytes for r in tables), default=0)
    removed: Set[int] = set()
    added: List[TableRecord] = []
    for position, hit in enumerate(pqc_hits):
        check(position)
        group = index.get((hit.scheme, hit.region_kind))
        same = [r for r in group.overlapping(hit.address, hit.length, max(longest, hit.length))
                if id(r) not in removed] if group is not None else []
        if any(r.complete and r.address == hit.address for r in same):
            continue  # the exact pattern already describes this table
        # A partial exact match (a prefix left in place by a reordering build) gives way to the whole table.
        removed.update(id(r) for r in same)
        record = _table_from_pqc(hit)
        added.append(record)
        index.setdefault((hit.scheme, hit.region_kind), _ByScheme()).add(record)
        longest = max(longest, record.matched_bytes)
    return [r for r in tables if id(r) not in removed] + [r for r in added if id(r) not in removed]


def build_inventory(catalog: Catalog, table_hits: Sequence[TableHit], pqc_hits: Sequence[PqcHit] = (),
                    findings: Sequence[FunctionFinding] = (),
                    table_refs: Optional[Mapping[int, Sequence[Tuple[int, str]]]] = None,
                    skipped: Optional[Mapping[str, int]] = None, limits: Sequence[Limit] = (),
                    stats: Optional[Mapping[str, int]] = None,
                    should_cancel: Optional[Callable[[], bool]] = None) -> Inventory:
    """Everything that was found, with ambiguity groups resolved where other evidence allows (O(n log n))."""
    def check(index: int) -> None:
        if should_cancel is not None and index % _POLL == 0 and should_cancel():
            raise ScanCancelled("cancelled while building the inventory")

    tables = []
    for position, hit in enumerate(table_hits):
        check(position)
        tables.append(_table_from_hit(hit, catalog))
    tables = _merge_pqc(tables, pqc_hits, check)
    tables = _weak_short_tables(tables)
    tables.sort(key=lambda r: (r.region_kind, r.address, r.name))
    claims_by_function: Dict[int, List[Claim]] = {}
    names: Dict[int, str] = {}
    for position, finding in enumerate(findings):
        check(position)
        claims_by_function.setdefault(finding.start, []).extend(finding.claims)
        names[finding.start] = finding.name
    confirmed = _confirmed(tables, (c for claims in claims_by_function.values() for c in claims))
    tables = [_resolve_table(record, confirmed) for record in tables]
    refs = table_refs or {}
    for position, record in enumerate(tables):
        check(position)
        for start, name in refs.get(record.address, ()) if record.mapped else ():
            names.setdefault(start, name)
            claims_by_function.setdefault(start, []).append(Claim(record.families, record.level, (), (),
                                                                  (record.name,), ()))
    confirmed |= _confirmed((), (c for claims in claims_by_function.values() for c in claims))
    tables = [_resolve_table(record, confirmed) for record in tables]
    functions = []
    for position, start in enumerate(sorted(claims_by_function)):
        check(position)
        claims = _merge_claims(_resolve_claim(c, confirmed) for c in claims_by_function[start])
        functions.append(FunctionRecord(start, names.get(start, ""), claims))
    algorithms = _algorithms(tables, functions)
    return Inventory(tuple(algorithms), tuple(tables), tuple(functions), MappingProxyType(dict(skipped or {})),
                     tuple(limits), MappingProxyType(dict(stats or {})))


def _param(family_ids: Sequence[str], evidence: Iterable[str]) -> Optional[str]:
    if len(family_ids) != 1:
        return None
    family = by_id().get(family_ids[0])
    if family is None or not family.params:
        return None
    found = {value for name in evidence for prefix, value in family.params if name.startswith(prefix)}
    return found.pop() if len(found) == 1 else None


def _algorithms(tables: Sequence[TableRecord], functions: Sequence[FunctionRecord]) -> List[AlgorithmRecord]:
    families = by_id()
    acc: Dict[Tuple[str, ...], Dict[str, object]] = {}

    def entry(key: Tuple[str, ...]) -> Dict[str, object]:
        return acc.setdefault(key, {"level": Level.NONE, "tables": 0, "functions": 0, "pqc": 0, "locations": [],
                                    "evidence": set()})

    for record in tables:
        item = entry(record.families)
        item["level"] = max(item["level"], record.level)
        item["pqc" if record.source == "pqc" else "tables"] += 1
        kind = "table" if record.mapped else "file-offset"
        location = record.address if record.mapped else (record.file_offset or 0)
        item["locations"].append((kind, location, record.name))
        item["evidence"].add(record.name)
    for function in functions:
        for claim in function.claims:
            item = entry(claim.families)
            item["level"] = max(item["level"], claim.level)
            item["functions"] += 1
            item["locations"].append(("function", function.start, function.name))
            item["evidence"].update(claim.constants)
            item["evidence"].update(claim.tables)
    out = []
    for key, item in acc.items():
        if len(key) > 1 and all((f,) in acc for f in key):
            continue  # every member is reported on its own
        members = [families[f] for f in key if f in families]
        kinds = {m.kind for m in members}
        everything = item["locations"]
        # Tables (mapped or at a file offset) are kept first, then functions, so a cut never drops the tables in
        # favour of the many functions of a large library; the kept locations are listed in (kind, address) order.
        kept = sorted(everything, key=lambda loc: (_LOCATION_PRIORITY.get(loc[0], 3), loc[1]))[:MAX_LOCATIONS]
        locations = sorted(kept, key=lambda loc: (loc[0], loc[1]))
        out.append(AlgorithmRecord(key, display_names(key), kinds.pop() if len(kinds) == 1 else "mixed",
                                   item["level"], item["tables"], item["functions"], item["pqc"], tuple(locations),
                                   _param(key, item["evidence"]), any(m.quantum_vulnerable for m in members),
                                   len(everything)))
    out.sort(key=lambda a: (-a.level, a.name))
    return out


# --------------------------------------------------------------------------- annotation plan


@dataclass(frozen=True, slots=True)
class NameTable:
    address: int
    name: str


@dataclass(frozen=True, slots=True)
class TypeTable:
    address: int
    width: int
    count: int
    signed: bool
    native: bool


@dataclass(frozen=True, slots=True)
class TagData:
    address: int
    text: str


@dataclass(frozen=True, slots=True)
class TagFunction:
    start: int
    text: str


@dataclass(frozen=True, slots=True)
class Comment:
    """One comment line (the adapter adds the ``[crypto-finder]`` prefix)."""

    address: int
    text: str


@dataclass(frozen=True, slots=True)
class RenderMap:
    start: int
    entries: Tuple[Tuple[int, int, str], ...]


Edit = Union[NameTable, TypeTable, TagData, TagFunction, Comment, RenderMap]


def describe_layout(layout: str, type_width: int, order: Optional[str]) -> str:
    """How a table is stored, in words (``"32-bit big-endian words"``)."""
    endian = {"le": "little-endian", "be": "big-endian"}.get(order or "", "")
    if layout == "u8":
        return "bytes"
    if layout in ("bn_be", "bn_le"):
        return f"a {'big' if layout == 'bn_be' else 'little'}-endian byte string"
    if layout in ("le", "be"):
        return f"{8 * type_width}-bit {endian} words"
    if layout == "hl_le":
        return "64-bit values as little-endian 32-bit words, high word first"
    if layout == "lh_be":
        return "64-bit values as big-endian 32-bit words, low word first"
    if layout.startswith("dbl_"):
        return f"32-bit {endian} words, each stored twice"
    if layout.startswith("dup16_"):
        return f"{8 * type_width}-bit {endian} words, each 16-byte row stored twice"
    if layout.startswith("ilv_"):
        first = "even" if layout.startswith("ilv_eo") else "odd"
        return f"bit-interleaved 32-bit {endian} words, {first} bits first"
    if layout.startswith(("w4_", "w8_")):
        limb = "most" if layout[3:5] == "ms" else "least"
        return f"{8 * type_width}-bit {endian} limbs, {limb} significant first"
    return layout


def _table_text(record: TableRecord) -> str:
    families = display_names(record.families)
    return (f"{record.name}: {families}, {describe_layout(record.layout, record.type_width, record.order)}, "
            f"{record.detail}, confidence {record.level.label}")


def _function_text(record: FunctionRecord, min_level: Level) -> str:
    parts = []
    for claim in record.claims:
        if claim.level < min_level:
            continue
        bits = []
        if claim.constants:
            bits.append(f"{len(claim.constants)} constants")
        if claim.fingerprints:
            bits.append(f"{len(claim.fingerprints)} rotations/shifts")
        if claim.tables:
            bits.append("uses " + ", ".join(claim.tables[:4]) + (" ..." if len(claim.tables) > 4 else ""))
        parts.append(f"{claim.label} ({claim.level.label}" + (": " + "; ".join(bits) if bits else "") + ")")
    return "; ".join(parts)


def annotation_plan(inventory: Inventory, min_level: Level = Level.MEDIUM, view_order: str = "le",
                    kinds: Sequence[str] = ANNOTATED_KINDS) -> Tuple[Edit, ...]:
    """The edits that annotate ``inventory`` in a view of byte order ``view_order``.

    Tables are named, typed (as ``int<w>[count]`` when the stored byte order is
    the view's, else as bytes with a comment naming the stored order), tagged
    and commented; functions are tagged and their constants labelled.  Only
    evidence at ``min_level`` or above, and only tables in regions of one of
    ``kinds``, are annotated.
    """
    edits: List[Edit] = []
    for record in inventory.tables:
        if record.level < min_level or record.region_kind not in kinds:
            continue
        edits.append(NameTable(record.address, record.name))
        native = record.order is None or record.order == view_order
        if native:
            edits.append(TypeTable(record.address, record.type_width, record.count, record.signed, True))
        else:
            edits.append(TypeTable(record.address, 1, record.matched_bytes, False, False))
        edits.append(TagData(record.address, _table_text(record)))
        line = _table_text(record)
        if not native:
            line += f" (stored {describe_layout(record.layout, record.type_width, record.order)}, typed as bytes)"
        edits.append(Comment(record.address, line))
    for function in inventory.functions:
        if function.level < min_level:
            continue
        edits.append(TagFunction(function.start, _function_text(function, min_level)))
        entries: Dict[Tuple[int, int], str] = {}
        for claim in function.claims:
            if claim.level < min_level:
                continue
            for match in claim.matches:
                entries.setdefault((match.value, match.width), match.label)
        if entries:
            edits.append(RenderMap(function.start, tuple((v, w, label) for (v, w), label in sorted(entries.items()))))
    return tuple(edits)
