"""Per-function scoring of the constants and rotation amounts that MLIL shows.

Every function is scored on its own (no first-match suppression across
functions).  A constant counts for a family when the function holds it as an
immediate, negated, byte-swapped, or (for a 64-bit constant on a 32-bit
target) as both of its 32-bit halves.  Rotations and shifts by constant
amounts are fingerprints.  Families whose evidence in a function is a strict
subset of another family's evidence there are dropped; families with
exactly the same evidence form an ambiguity group (MD5 and SHA-1 share their
first four IV words, SHA-256 and BLAKE2s their IV).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .catalog import Catalog, CodeRef, group_name
from .errors import ParseError, ScanCancelled
from .families import FAMILIES, Level, display_names

__all__ = (
    "Claim",
    "ConstObs",
    "FunctionFacts",
    "FunctionFinding",
    "Match",
    "OpObs",
    "analyze_functions",
    "normalize",
    "render_labels",
    "score_function",
)

OPS = ("rol", "ror", "shl", "shr")
WIDTHS = (1, 2, 4, 8)
MAX_CONSTANTS = 4096
MAX_OPS = 256
MAX_NAME = 512
#: Fingerprints alone give low confidence only for families with at least this many of them.
FINGERPRINT_ALONE = 3


@dataclass(frozen=True, slots=True)
class ConstObs:
    value: int
    width: int
    address: int


@dataclass(frozen=True, slots=True)
class OpObs:
    op: str
    amount: int
    width: int


def _int(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"{what} must be an integer, not {type(value).__name__}")
    return value


def _const(item: object) -> Optional[ConstObs]:
    if isinstance(item, ConstObs):
        value, width, address = item.value, item.width, item.address
    elif isinstance(item, (tuple, list)) and len(item) == 3:
        value, width, address = item
    else:
        raise ParseError(f"a constant is (value, width, address), not {type(item).__name__}")
    value, width, address = _int(value, "a constant"), _int(width, "a constant's width"), _int(address, "an address")
    if width not in WIDTHS:
        return None  # vector and odd-sized constants are not searched
    return ConstObs(value & ((1 << (8 * width)) - 1), width, address)


def _op(item: object) -> Optional[OpObs]:
    if isinstance(item, OpObs):
        op, amount, width = item.op, item.amount, item.width
    elif isinstance(item, (tuple, list)) and len(item) == 3:
        op, amount, width = item
    else:
        raise ParseError(f"an operation is (op, amount, width), not {type(item).__name__}")
    if not isinstance(op, str):
        raise ParseError(f"an operation name is a string, not {type(op).__name__}")
    amount, width = _int(amount, "a shift amount"), _int(width, "an operation width")
    bits = 8 * width
    if op not in OPS or width not in WIDTHS or not 0 < amount < bits:
        return None
    if op == "ror":
        return OpObs("rol", bits - amount, width)
    return OpObs(op, amount, width)


@dataclass(frozen=True, slots=True)
class FunctionFacts:
    """What the adapter read from one function's MLIL, validated and capped."""

    start: int
    name: str
    constants: Tuple[ConstObs, ...]
    ops: Tuple[OpObs, ...]
    dropped: int = 0  # distinct constants over ``max_constants`` (not scored)
    ops_dropped: int = 0  # distinct rotations and shifts over ``max_ops`` (not scored)

    @classmethod
    def create(cls, start: object, name: object, constants: Iterable[object], ops: Iterable[object],
               max_constants: int = MAX_CONSTANTS, max_ops: int = MAX_OPS) -> "FunctionFacts":
        start = _int(start, "a function start")
        if start < 0:
            raise ParseError(f"negative function start {start}")
        if not isinstance(name, str):
            raise ParseError(f"a function name is a string, not {type(name).__name__}")
        kept: List[ConstObs] = []
        seen: Set[Tuple[int, int]] = set()
        dropped = 0
        for item in constants:
            obs = _const(item)
            if obs is None or (obs.value, obs.width) in seen:
                continue
            seen.add((obs.value, obs.width))  # before the cap check: each lost constant is counted once
            if len(kept) >= max_constants:
                dropped += 1
                continue
            kept.append(obs)
        op_list: List[OpObs] = []
        op_seen: Set[OpObs] = set()
        ops_dropped = 0
        for item in ops:
            obs_op = _op(item)
            if obs_op is None or obs_op in op_seen:
                continue
            op_seen.add(obs_op)
            if len(op_list) >= max_ops:
                ops_dropped += 1
                continue
            op_list.append(obs_op)
        return cls(start, name[:MAX_NAME], tuple(kept), tuple(op_list), dropped, ops_dropped)


def normalize(value: int, width: int) -> Tuple[int, ...]:
    """Index keys of an immediate: its masked value, plus the low 32 bits of a sign-extended 64-bit immediate."""
    mask = (1 << (8 * width)) - 1
    value &= mask
    if width == 8 and value >> 32 == 0xFFFFFFFF and value & 0x80000000:
        return value, value & 0xFFFFFFFF
    return (value,)


@dataclass(frozen=True, slots=True)
class Match:
    """An immediate of the function (``width``, masked ``value``) and the (family, label) pairs it stands for."""

    value: int
    width: int
    labels: Tuple[Tuple[str, str], ...]

    @property
    def label(self) -> str:
        """The label the renderer shows (``SHA256_BLAKE2S_IV0`` while ambiguous)."""
        return group_name([label for _family, label in self.labels])

    def only(self, families: Sequence[str]) -> Optional["Match"]:
        labels = tuple(item for item in self.labels if item[0] in families)
        return Match(self.value, self.width, labels) if labels else None


@dataclass(frozen=True, slots=True)
class Claim:
    """One algorithm (or ambiguity group of algorithms) a function implements.

    ``evidence`` pairs each family with the names of its constants found in the
    function, so that resolving a group keeps only the chosen member's names.
    """

    families: Tuple[str, ...]
    level: Level
    evidence: Tuple[Tuple[str, str], ...] = ()
    fingerprints: Tuple[Tuple[str, int, int], ...] = ()
    tables: Tuple[str, ...] = ()
    matches: Tuple[Match, ...] = ()

    @property
    def label(self) -> str:
        return display_names(self.families)

    @property
    def ambiguous(self) -> bool:
        return len(self.families) > 1

    @property
    def constants(self) -> Tuple[str, ...]:
        return tuple(sorted({name for _family, name in self.evidence}))

    def restricted(self, families: Sequence[str]) -> "Claim":
        """The claim for ``families`` only (a resolved ambiguity group)."""
        matches = tuple(m for m in (match.only(families) for match in self.matches) if m is not None)
        return Claim(tuple(families), self.level, tuple(e for e in self.evidence if e[0] in families),
                     self.fingerprints, self.tables, matches)


@dataclass(frozen=True, slots=True)
class FunctionFinding:
    start: int
    name: str
    claims: Tuple[Claim, ...]
    dominated: Tuple[str, ...] = ()

    @property
    def level(self) -> Level:
        return max((c.level for c in self.claims), default=Level.NONE)


class _Evidence:
    __slots__ = ("names", "keys", "refs")

    def __init__(self) -> None:
        self.names: Set[str] = set()
        self.keys: Set[int] = set()
        self.refs: List[Tuple[int, CodeRef]] = []


def _level(count: int, fp_ok: bool, family) -> Level:
    if count == 0:
        return Level.LOW if fp_ok and family.fingerprint_min >= FINGERPRINT_ALONE else Level.NONE
    if count >= family.high_hits:
        level = Level.HIGH
    elif count >= family.medium_hits:
        level = Level.MEDIUM
    else:
        level = Level.LOW
    return Level(min(Level.HIGH, level + 1)) if fp_ok else level


def score_function(facts: FunctionFacts, catalog: Catalog) -> Optional[FunctionFinding]:
    """The algorithms ``facts`` show evidence of, or ``None``."""
    if not isinstance(facts, FunctionFacts):
        raise TypeError("score_function needs FunctionFacts")
    values = {c.value for c in facts.constants}
    by_key: Dict[int, List[ConstObs]] = {}
    for const in facts.constants:
        for key in normalize(const.value, const.width):
            by_key.setdefault(key, []).append(const)
    evidence: Dict[str, _Evidence] = {}
    for key in by_key:
        for ref in catalog.code_index.get(key, ()):
            if ref.partner is not None and ref.partner not in values:
                continue
            item = evidence.setdefault(ref.family, _Evidence())
            item.names.add(ref.name)
            item.keys.add(key)
            if ref.partner is not None:
                item.keys.add(ref.partner)
            item.refs.append((key, ref))
    ops = {(o.op, o.amount, o.width) for o in facts.ops}
    atoms: Dict[str, frozenset] = {}
    levels: Dict[str, Level] = {}
    fps: Dict[str, Tuple[Tuple[str, int, int], ...]] = {}
    for family in FAMILIES:
        item = evidence.get(family.id)
        matched = family.fingerprints & ops if family.fingerprints else frozenset()
        count = len(item.names) if item else 0
        fp_ok = bool(family.fingerprint_min) and len(matched) >= family.fingerprint_min and             (count == 0 or count >= family.fp_needs)
        level = _level(count, fp_ok, family)
        if level == Level.NONE:
            continue
        levels[family.id] = level
        fps[family.id] = tuple(sorted(matched)) if fp_ok else ()
        atoms[family.id] = frozenset(item.keys if item else ()) | frozenset(("fp",) + f for f in fps[family.id])
    if not levels:
        return None
    order = [f.id for f in FAMILIES if f.id in levels]
    survivors = [f for f in order if not any(atoms[f] < atoms[g] for g in order if g != f)]
    dominated = tuple(f for f in order if f not in survivors)
    groups: Dict[frozenset, List[str]] = {}
    for family_id in survivors:
        groups.setdefault(atoms[family_id], []).append(family_id)
    claims = [_claim(members, levels, fps, evidence, by_key) for members in groups.values()]
    claims.sort(key=lambda c: (-c.level, c.families))
    return FunctionFinding(facts.start, facts.name, tuple(claims), dominated)


def _claim(members: Sequence[str], levels: Dict[str, Level], fps: Dict[str, Tuple[Tuple[str, int, int], ...]],
           evidence: Dict[str, _Evidence], by_key: Dict[int, List[ConstObs]]) -> Claim:
    names: Set[Tuple[str, str]] = set()
    labels_by_key: Dict[int, List[Tuple[str, str]]] = {}
    for family_id in members:
        item = evidence.get(family_id)
        if item is None:
            continue
        names |= {(family_id, name) for name in item.names}
        for key, ref in item.refs:
            labels = labels_by_key.setdefault(key, [])
            if (ref.family, ref.label) not in labels:
                labels.append((ref.family, ref.label))
    matches: List[Match] = []
    for key in sorted(labels_by_key):
        for const in by_key[key]:
            match = Match(const.value, const.width, tuple(labels_by_key[key]))
            if match not in matches:
                matches.append(match)
    fingerprints = sorted({f for family_id in members for f in fps[family_id]})
    return Claim(tuple(members), max(levels[f] for f in members), tuple(sorted(names)), tuple(fingerprints), (),
                 tuple(matches))


def render_labels(finding: FunctionFinding, min_level: Level = Level.LOW) -> Dict[Tuple[int, int], str]:
    """``{(width, masked value): label}`` of the claims of ``finding`` at ``min_level`` or above."""
    labels: Dict[Tuple[int, int], str] = {}
    for claim in finding.claims:
        if claim.level < min_level:
            continue
        for match in claim.matches:
            labels.setdefault((match.width, match.value), match.label)
    return labels


def analyze_functions(facts: Iterable[FunctionFacts], catalog: Catalog,
                      should_cancel: Optional[Callable[[], bool]] = None,
                      progress: Optional[Callable[[int], None]] = None) -> List[FunctionFinding]:
    """Score every function; findings in input order (functions without evidence are left out)."""
    findings: List[FunctionFinding] = []
    for count, item in enumerate(facts, 1):
        if should_cancel is not None and should_cancel():
            raise ScanCancelled("cancelled while scoring functions")
        finding = score_function(item, catalog)
        if finding is not None:
            findings.append(finding)
        if progress is not None and count % 256 == 0:
            progress(count)
    return findings
