"""ML-KEM and ML-DSA number-theoretic-transform root tables, and the multiset search for reordered copies.

Both schemes must store the roots of unity of their NTT (FIPS 203 Appendix A,
FIPS 204 Appendix B).  The tables are generated here in the forms
implementations use: plain residues in ``[0, q)``, signed centred residues,
and Montgomery forms (R = 2^16 for ML-KEM, 2^32 for ML-DSA), unsigned and
signed, as 16- or 32-bit elements in either byte order.

Canonically ordered tables are exact catalog patterns.  Vectorised builds
(AVX2, NEON) reorder them, so :func:`scan_window` also looks for windows that
hold the same *multiset* of roots in any order: a structural filter on the
top byte of each element finds runs of plausible elements, runs of one
repeated element (zero fill, erased flash) are skipped without decoding, a
distinct-root gate drops text and arrays of small numbers, and a sliding
window of the table's length counts how many of the table's roots it holds.

The NTT and inverse NTT of both schemes never read ``zetas[0]`` (FIPS 203
Algorithms 9 and 10, FIPS 204 Algorithms 41 and 42), so implementations store
different values there (the Montgomery form of 1, or 0 in the ML-DSA
reference code).  That element is a wildcard when a table's order is checked.

The work is capped by :class:`PqcBudget` and counted in a :class:`PqcUsage`
that every window of a run shares: runs that pass the gate, elements the
sliding window visits, and hits.  A cap that is reached stops the search for
the rest of the run and is reported as a :class:`Limit`.
"""

from __future__ import annotations

import math
from array import array
from dataclasses import dataclass
from itertools import compress
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .bytesrc import ByteReader, IntervalSet, Region, u32_typecode
from .errors import Limit, ScanCancelled
from .mathgen import bitrev

__all__ = (
    "MLDSA_Q",
    "MLDSA_ZETA",
    "MLKEM_Q",
    "MLKEM_ZETA",
    "PqcBudget",
    "PqcHit",
    "PqcSet",
    "PqcTable",
    "PqcUsage",
    "build_sets",
    "inverse_table",
    "mldsa_zetas",
    "mlkem_gammas",
    "mlkem_zetas",
    "pqc_tables",
    "represent",
    "scan_window",
    "wildcard_index",
)

MLKEM_Q = 3329
MLKEM_ZETA = 17
MLDSA_Q = 8380417
MLDSA_ZETA = 1753
REPRESENTATIONS = ("plain", "signed", "mont", "mont_signed")
#: Fraction of a table's roots a window must hold.
MIN_COVERAGE = 0.9
_CHUNK = 4096
#: Elements of one run that are decoded: the most 16-bit elements a 1 MiB window and its overlap hold.
MAX_RUN_ELEMENTS = (1 << 19) + (1 << 14)
#: Elements the sliding-window count may visit in a run (the pure-Python part of the search, under 1 us each).
MAX_WORK = 1 << 24
#: ML-KEM and ML-DSA tables reported in a run.
MAX_HITS = 1024


def mlkem_zetas() -> Tuple[int, ...]:
    """``17^BitRev7(i) mod 3329`` for i = 0..127 (FIPS 203 Appendix A, first table)."""
    return tuple(pow(MLKEM_ZETA, bitrev(i, 7), MLKEM_Q) for i in range(128))


def mlkem_gammas() -> Tuple[int, ...]:
    """``17^(2 BitRev7(i) + 1) mod 3329`` for i = 0..127 (FIPS 203 Appendix A, second table)."""
    return tuple(pow(MLKEM_ZETA, 2 * bitrev(i, 7) + 1, MLKEM_Q) for i in range(128))


def mldsa_zetas() -> Tuple[int, ...]:
    """``1753^BitRev8(i) mod 8380417`` for i = 0..255 (FIPS 204 Appendix B)."""
    return tuple(pow(MLDSA_ZETA, bitrev(i, 8), MLDSA_Q) for i in range(256))


def inverse_table(zetas: Sequence[int], q: int) -> Tuple[int, ...]:
    """The roots an inverse NTT consumes when it stores them: the negated roots in reverse order."""
    return tuple((-zetas[len(zetas) - 1 - i]) % q for i in range(len(zetas)))


def represent(values: Sequence[int], q: int, representation: str, r_bits: int) -> Tuple[int, ...]:
    """``values`` (residues in ``[0, q)``) in one of :data:`REPRESENTATIONS`."""
    if representation not in REPRESENTATIONS:
        raise ValueError(f"unknown representation {representation!r}")
    if representation.startswith("mont"):
        values = [(v << r_bits) % q for v in values]
    if representation.endswith("signed"):
        return tuple(v - q if v > q // 2 else v for v in values)
    return tuple(values)


@dataclass(frozen=True, slots=True)
class PqcTable:
    """One canonically ordered table: ``values`` are signed for the signed representations."""

    family: str
    table: str
    representation: str
    width: int
    values: Tuple[int, ...]
    name: str

    @property
    def signed(self) -> bool:
        return self.representation.endswith("signed")


def pqc_tables() -> Tuple[PqcTable, ...]:
    """Every generated table: ML-KEM (zetas, inverse, gammas; 16 and 32 bits) and ML-DSA (zetas, inverse; 32 bits)."""
    kem_zetas = mlkem_zetas()
    sources = (
        ("mlkem", "MLKEM", MLKEM_Q, 16, (2, 4), (("zetas", kem_zetas), ("zetas_inv", inverse_table(kem_zetas, MLKEM_Q)),
                                                ("gammas", mlkem_gammas()))),
        ("mldsa", "MLDSA", MLDSA_Q, 32, (4,), (("zetas", mldsa_zetas()),
                                               ("zetas_inv", inverse_table(mldsa_zetas(), MLDSA_Q)))),
    )
    out = []
    for family, prefix, q, r_bits, widths, tables in sources:
        for table, values in tables:
            for representation in REPRESENTATIONS:
                converted = represent(values, q, representation, r_bits)
                for width in widths:
                    suffix = "" if representation == "plain" else "_" + representation.upper()
                    wide = "_32" if family == "mlkem" and width == 4 else ""
                    name = f"{prefix}_{table.upper()}{suffix}{wide}"
                    out.append(PqcTable(family, table, representation, width, converted, name))
    return tuple(out)


@dataclass(frozen=True, slots=True)
class PqcSet:
    """A table as an unordered set of unsigned element values (two's complement for signed forms).

    ``wildcard`` is the index of the element no NTT reads (``zetas[0]``, the
    last element of the inverse table), ignored when the order is checked.
    """

    table: PqcTable
    ordered: Tuple[int, ...]
    members: frozenset
    need: int
    wildcard: Optional[int] = None

    @property
    def length(self) -> int:
        return len(self.ordered)

    def same_order(self, window: Sequence[int]) -> bool:
        """True when ``window`` holds the table in its canonical order (the wildcard element may differ)."""
        if len(window) != len(self.ordered):
            return False
        index = self.wildcard
        if index is None:
            return tuple(window) == self.ordered
        return tuple(window[:index]) == self.ordered[:index] and \
            tuple(window[index + 1:]) == self.ordered[index + 1:]


def wildcard_index(table: PqcTable) -> Optional[int]:
    """The element of ``table`` that no NTT reads: ``zetas[0]`` and the inverse table's last element."""
    if table.table == "zetas":
        return 0
    if table.table == "zetas_inv":
        return len(table.values) - 1
    return None


def build_sets(tables: Sequence[PqcTable]) -> Tuple[PqcSet, ...]:
    out = []
    for table in tables:
        mask = (1 << (8 * table.width)) - 1
        ordered = tuple(v & mask for v in table.values)
        members = frozenset(ordered)
        out.append(PqcSet(table, ordered, members, math.ceil(MIN_COVERAGE * len(members)), wildcard_index(table)))
    return tuple(out)


@dataclass(frozen=True, slots=True)
class PqcHit:
    address: int
    file_offset: Optional[int]
    region_kind: str
    scheme: str
    table: str
    representation: str
    width: int
    byte_order: str
    elements: int
    distinct: int
    coverage: float
    ordered: bool
    name: str = ""

    @property
    def length(self) -> int:
        return self.elements * self.width


@dataclass(frozen=True, slots=True)
class PqcBudget:
    """Caps of the ML-KEM/ML-DSA search; a :class:`PqcUsage` shared by the windows of a run counts against them."""

    #: Runs of plausible elements that pass the distinct-root gate.
    max_runs: int = 1024
    #: Elements of one run that are decoded.
    max_run_elements: int = MAX_RUN_ELEMENTS
    #: Elements the sliding-window count visits.
    max_work: int = MAX_WORK
    #: Reported tables.
    max_hits: int = MAX_HITS


class PqcUsage:
    """What the windows of one run have used of a :class:`PqcBudget`; ``stopped`` once a cap is reached."""

    __slots__ = ("runs", "work", "hits", "stopped")

    def __init__(self) -> None:
        self.runs = 0
        self.work = 0
        self.hits = 0
        self.stopped = False


#: Work charged for every sliding-window count on top of the elements it visits.
_EVALUATION_COST = 64


class _Pass:
    """One element width: the structural filter and the sets it serves."""

    __slots__ = ("width", "sets", "union", "gate", "min_run", "longest", "translate", "typecode")

    def __init__(self, width: int, sets: Sequence[PqcSet]) -> None:
        self.width = width
        self.sets = tuple(sets)
        union = frozenset().union(*(s.members for s in sets))
        self.union = union
        self.gate = min(s.need for s in sets)
        self.min_run = min(s.length for s in sets)
        self.longest = max(s.length for s in sets)
        top = {(m >> (8 * (width - 1))) & 0xFF for m in union}
        self.translate = bytes(65 if i in top else 46 for i in range(256))
        self.typecode = "H" if width == 2 else u32_typecode()


def _passes(sets: Sequence[PqcSet]) -> List[_Pass]:
    by_width: Dict[int, List[PqcSet]] = {}
    for item in sets:
        by_width.setdefault(item.table.width, []).append(item)
    return [_Pass(width, items) for width, items in sorted(by_width.items())]


@dataclass(frozen=True, slots=True)
class _Candidate:
    start: int
    byte_len: int
    set_index: int
    byte_order: str
    covered: int
    ordered: bool


def _best_window(values: Sequence[int], target: PqcSet) -> Tuple[int, int, int]:
    """``(covered, position, work)``: the first window of ``target.length`` elements holding the most distinct roots.

    Only the positions of the table's roots are visited.  The first best
    window starts at 0 or ends at a root: a window that ends at any other
    element (or at a root it already holds) holds no more roots than the
    window one element earlier.
    """
    length = target.length
    size = len(values)
    if size < length:
        return 0, 0, 0
    members = target.members
    positions = list(compress(range(size), map(members.__contains__, values)))
    counts: Dict[int, int] = {}
    covered = 0
    first = 0
    while first < len(positions) and positions[first] < length:
        value = values[positions[first]]
        seen = counts.get(value, 0)
        counts[value] = seen + 1
        if not seen:
            covered += 1
        first += 1
    best, best_at = covered, 0
    low = 0
    for index in range(first, len(positions)):
        end = positions[index]
        start = end - length + 1
        while positions[low] < start:
            old = values[positions[low]]
            left = counts[old] - 1
            counts[old] = left
            if not left:
                covered -= 1
            low += 1
        value = values[end]
        seen = counts.get(value, 0)
        counts[value] = seen + 1
        if not seen:
            covered += 1
            if covered > best:
                best, best_at = covered, start
    return best, best_at, len(positions)


def _repeated(data: bytes, start: int, count: int, width: int) -> bool:
    """True when the ``count`` elements at ``start`` are all the same (zero fill, erased flash): two C-level passes."""
    segment = data[start:start + count * width]
    return segment == segment[:width] * count


def scan_window(data: bytes, accept_end: int, sets: Sequence[PqcSet], budget: PqcBudget = PqcBudget(),
                usage: Optional[PqcUsage] = None, should_cancel: Optional[Callable[[], bool]] = None
                ) -> Tuple[List[Tuple[int, PqcSet, str, int, int, bool]], List[Limit]]:
    """Reordered (and ordered) root tables that start in ``data[:accept_end]``.

    Returns ``(offset, set, byte order, covered, elements, ordered)`` tuples,
    best coverage first and without overlaps, plus the caps that were reached.
    ``usage`` is shared by the windows of a run; once a cap is reached it is
    ``stopped`` and later windows return nothing.
    """
    usage = usage if usage is not None else PqcUsage()
    limits: List[Limit] = []
    candidates: List[_Candidate] = []
    if usage.stopped:
        return [], limits
    reader = ByteReader(data)
    index_of = {id(s): i for i, s in enumerate(sets)}
    for pass_ in _passes(sets):
        width = pass_.width
        needle = b"A" * pass_.min_run
        for big in (False, True):
            top = 0 if big else width - 1
            order = "be" if big else "le"
            for align in range(width):
                if should_cancel is not None and should_cancel():
                    raise ScanCancelled("cancelled while searching for ML-KEM and ML-DSA tables")
                stream = data[align + top::width].translate(pass_.translate)
                position = stream.find(needle)
                while position != -1:
                    end = stream.find(b".", position)
                    end = len(stream) if end == -1 else end
                    run_start = align + position * width
                    if run_start >= accept_end:
                        break
                    if usage.runs >= budget.max_runs:
                        limits.append(Limit("pqc-runs", f"only the first {budget.max_runs} candidate runs of "
                                                        "plausible elements were examined"))
                        usage.stopped = True
                        return _select(candidates, sets), limits
                    # The top byte of the last element can be present while the element is cut off.
                    count = min(end - position, (len(data) - run_start) // width)
                    if count > budget.max_run_elements:
                        limits.append(Limit("pqc-run-elements", f"a run of {count} plausible elements was cut to "
                                                                f"{budget.max_run_elements}"))
                        count = budget.max_run_elements
                    if count >= pass_.min_run and not _repeated(data, run_start, count, width):
                        values = reader.array(run_start, count, pass_.typecode, big)
                        gated, exhausted = _examine(values, run_start, width, order, pass_, index_of, accept_end,
                                                    candidates, budget, usage, should_cancel)
                        if gated:
                            usage.runs += 1  # only runs that pass the distinct-root gate count against the cap
                        if exhausted:
                            limits.append(Limit("pqc-work", "the ML-KEM and ML-DSA search reached its work cap "
                                                            f"({budget.max_work} elements counted); it stopped there"))
                            usage.stopped = True
                            return _select(candidates, sets), limits
                    position = stream.find(needle, end)
    return _select(candidates, sets), limits


def _examine(values: array, run_start: int, width: int, order: str, pass_: _Pass, index_of: Dict[int, int],
             accept_end: int, candidates: List[_Candidate], budget: PqcBudget, usage: PqcUsage,
             should_cancel: Optional[Callable[[], bool]]) -> Tuple[bool, bool]:
    """Look for root windows in one run: ``(some part passed the distinct-root gate, the work cap was reached)``.

    Every copy of a table in a chunk is looked for: once a window is found,
    the parts of the chunk before and after it are searched again (each pass
    is charged to the work cap), so nearby copies of one table are all found,
    and so is a copy that starts in the accepted part before a better one that
    does not.  A found window takes a table length out of its part, so one
    target costs at most about ``2 * len(chunk) / length + 1`` passes a chunk.
    Overlapping windows of different tables are left to :func:`_select`.
    """
    longest = pass_.longest
    gated = False
    for chunk_start in range(0, len(values), _CHUNK):
        if run_start + chunk_start * width >= accept_end:
            break  # no window that starts in the accepted part is left
        if should_cancel is not None and should_cancel():
            raise ScanCancelled("cancelled while searching for ML-KEM and ML-DSA tables")
        chunk = values[chunk_start:chunk_start + _CHUNK + longest]
        present = set(chunk)
        if len(pass_.union.intersection(present)) < pass_.gate:
            continue
        gated = True
        for target in pass_.sets:
            length = target.length
            if len(chunk) < length or len(target.members.intersection(present)) < target.need:
                continue
            parts = [(0, len(chunk))]  # chunk positions [low, high) still to search
            first = True
            while parts:
                low, high = parts.pop()
                if first:
                    part, first = chunk, False
                else:
                    if high - low < length:
                        continue
                    part = chunk[low:high]
                    if len(target.members.intersection(part)) < target.need:
                        continue  # one C-level set operation rules the part out
                    if should_cancel is not None and should_cancel():
                        raise ScanCancelled("cancelled while searching for ML-KEM and ML-DSA tables")
                if usage.work >= budget.max_work:
                    return gated, True
                covered, at, work = _best_window(part, target)
                usage.work += work + _EVALUATION_COST
                if covered < target.need:
                    continue
                at, covered, ordered = _in_order(part, at, covered, target)
                position = low + at
                parts.append((low, position))  # copies before this one
                start = run_start + (chunk_start + position) * width
                if start >= accept_end:
                    continue  # this window, and every later one, belongs to the next window of the region
                candidates.append(_Candidate(start, length * width, index_of[id(target)], order, covered, ordered))
                parts.append((position + length, high))  # copies after this one
    return gated, False


def _in_order(chunk: Sequence[int], at: int, covered: int, target: PqcSet) -> Tuple[int, int, bool]:
    """``(position, covered, ordered)``: the canonically ordered copy among the windows that may hold as many roots
    as the first best one (a table whose wildcard element is no root also fits one element earlier)."""
    length = target.length
    last = min(at + length - covered, len(chunk) - length)
    for position in range(at, last + 1):
        window = chunk[position:position + length]
        if target.same_order(window):
            return position, len(target.members.intersection(window)), True
    return at, covered, False


def _select(candidates: List[_Candidate], sets: Sequence[PqcSet]) -> List[Tuple[int, PqcSet, str, int, int, bool]]:
    chosen: List[_Candidate] = []
    taken = IntervalSet()
    ranked = sorted(candidates, key=lambda c: (-c.covered / len(sets[c.set_index].members), not c.ordered, c.start,
                                               c.set_index, c.byte_order))
    for item in ranked:
        if taken.add(item.start, item.start + item.byte_len):
            chosen.append(item)
    chosen.sort(key=lambda c: c.start)
    return [(c.start, sets[c.set_index], c.byte_order, c.covered, sets[c.set_index].length, c.ordered) for c in chosen]


def hits_for_region(region: Region, base_offset: int,
                    found: Sequence[Tuple[int, PqcSet, str, int, int, bool]]) -> List[PqcHit]:
    """:class:`PqcHit` records for ``scan_window`` results of the window at ``base_offset`` of ``region``."""
    out = []
    for offset, target, order, covered, elements, ordered in found:
        address = region.start + base_offset + offset
        table = target.table
        out.append(PqcHit(address, region.file_offset_of(address), region.kind, table.family, table.table,
                          table.representation, table.width, order, elements, covered,
                          round(covered / len(target.members), 4), ordered, table.name))
    return out
