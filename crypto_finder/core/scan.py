"""Windowed multi-pattern search for the catalog's tables, with a 32-bit key-set prefilter.

A region is read in 1 MiB windows that overlap by the longest pattern (plus
the anchor), so no table is missed at a window boundary and no C-level call
ever spans a large buffer.  Each window is cut into 64 KiB sub-blocks; for
each sub-block, the 32-bit words at all four alignments are intersected with
the catalog's key set in C, and only the anchors of the keys present are
searched for.  The patterns whose key is present are visited round-robin, one
anchor find each per round, so decoy anchors of one pattern cannot use up the
work of a sub-block before another pattern is looked at.  A candidate is
verified from its start: a prefix shorter than the pattern's ``min_bytes``
is rejected by one comparison, otherwise the longest prefix of the pattern
that is present is found by binary search and accepted (``complete`` when it
is the whole table).  The cost per byte does not depend on the number of
patterns.

Every cap counts in a :class:`ScanTally` that all regions of a run share, so
the caps bound the whole run.  When a hit cap is reached, a complete table
still replaces a truncated copy of the same pattern (or, for the run-wide
cap, any truncated copy), so decoy prefixes cannot crowd out the real tables.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from .bytesrc import ByteReader, IntervalSet, ReadFn, Region, iter_windows, read_window
from .catalog import Catalog, TablePattern, build_catalog
from .errors import Limit, ScanCancelled
from .pqc import PqcBudget, PqcHit, PqcUsage, hits_for_region, scan_window

__all__ = ("RegionResult", "ScanBudget", "ScanTally", "TableHit", "scan_bytes", "scan_region", "select_pqc",
           "suppress_nested")

Cancel = Optional[Callable[[], bool]]
Progress = Optional[Callable[[int], None]]
_NATIVE_BIG = sys.byteorder == "big"
_POLL = 1024


@dataclass(frozen=True, slots=True)
class ScanBudget:
    window: int = 1 << 20
    sub_block: int = 1 << 16
    #: Table hits of one pattern (run-wide when a :class:`ScanTally` is shared).
    hits_per_pattern: int = 256
    #: Table hits of all patterns together (run-wide when a :class:`ScanTally` is shared).
    total_hits: int = 4096
    #: Anchor finds verified in one sub-block, all patterns together (a safety bound: anchors are 8 bytes, so a
    #: 64 KiB block rarely holds more than 8192 of them).
    finds_per_sub_block: int = 1 << 16
    #: Anchor finds verified for one pattern in one sub-block.
    finds_per_pattern: int = 256
    pqc: PqcBudget = field(default_factory=PqcBudget)


@dataclass(frozen=True, slots=True)
class TableHit:
    address: int
    file_offset: Optional[int]
    region_kind: str
    pid: int
    matched_bytes: int
    complete: bool
    #: Bytes of the longest complete table that :func:`suppress_nested` dropped inside this truncated hit (0: none).
    complete_inside: int = 0


@dataclass(frozen=True, slots=True)
class RegionResult:
    hits: Tuple[TableHit, ...]
    pqc: Tuple[PqcHit, ...]
    limits: Tuple[Limit, ...]
    bytes_scanned: int


class ScanTally:
    """What one run has used of its caps, shared by every region of the run; each limit is recorded once."""

    __slots__ = ("table_hits", "per_pattern", "pqc", "limits", "_names")

    def __init__(self) -> None:
        self.table_hits = 0
        self.per_pattern: Dict[int, int] = {}
        self.pqc = PqcUsage()
        self.limits: List[Limit] = []
        self._names: Set[str] = set()

    def limit(self, name: str, detail: str) -> None:
        if name not in self._names:
            self._names.add(name)
            self.limits.append(Limit(name, detail))


class _State:
    """The hits of one region; truncated hits are kept by pattern so that a complete one can replace them."""

    __slots__ = ("tally", "hits", "seen", "truncated", "full")

    def __init__(self, tally: ScanTally, budget: ScanBudget) -> None:
        self.tally = tally
        self.hits: List[TableHit] = []
        self.seen: Set[Tuple[int, int]] = set()
        self.truncated: Dict[int, List[int]] = {}
        # Set once a table over the run-wide cap is found with no truncated hit left to replace; a region that
        # starts after the cap was reached is still scanned up to that table, so the limit is reported truthfully.
        self.full = False

    def append(self, hit: TableHit) -> None:
        if not hit.complete:
            self.truncated.setdefault(hit.pid, []).append(len(self.hits))
        self.hits.append(hit)

    def take_truncated(self, pid: Optional[int] = None) -> Optional[int]:
        """Index of a truncated hit (of ``pid``, or of any pattern) that a complete hit may replace."""
        for key in ([pid] if pid is not None else list(self.truncated)):
            stack = self.truncated.get(key)
            if stack:
                index = stack.pop()
                if not stack:
                    del self.truncated[key]
                return index
        return None


def _matched(data: bytes, start: int, pattern: TablePattern) -> int:
    """Length of the longest prefix of the pattern at ``data[start:]``, or 0 when it is shorter than ``min_bytes``."""
    view = memoryview(pattern.data)
    if not data.startswith(view[:pattern.min_bytes], start):
        return 0  # one comparison rejects a decoy anchor
    if data.startswith(view, start):
        return pattern.length
    lo, hi = pattern.min_bytes, min(pattern.length, len(data) - start)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if data.startswith(view[:mid], start):
            lo = mid
        else:
            hi = mid - 1
    return lo


def _keys(reader: ByteReader, start: int, end: int, catalog: Catalog) -> frozenset:
    """Catalog keys among the native 32-bit words of ``[start, end)`` at every alignment."""
    found = frozenset()
    for align in range(4):
        count = (end - start - align) // 4
        if count <= 0:
            continue
        words = reader.array(start + align, count, catalog.typecode, _NATIVE_BIG)
        hit = catalog.keys.intersection(words)
        if hit:
            found = found | hit
    return found


def _scan_window(data: bytes, window_offset: int, accept_end: int, region: Region, catalog: Catalog,
                 budget: ScanBudget, state: _State, should_cancel: Cancel) -> None:
    size = len(data)
    reader = ByteReader(data)
    # Anchors of tables that start in the accepted part can lie up to max_anchor_off bytes after it.
    anchor_end = min(size, accept_end + catalog.max_anchor_off + 1)
    for sub_start in range(0, anchor_end, budget.sub_block):
        if should_cancel is not None and should_cancel():
            raise ScanCancelled("cancelled while scanning for tables")
        sub_end = min(sub_start + budget.sub_block, anchor_end)
        keys = _keys(reader, sub_start, min(sub_end + 3, size), catalog)
        if not keys:
            continue
        active = [(pid, sub_start, 0) for pid in sorted({pid for key in keys for pid in catalog.by_key[key]})]
        finds = 0
        while active:
            waiting = []
            for pid, start, count in active:
                pattern = catalog.patterns[pid]
                limit = sub_end + len(pattern.anchor) - 1
                position = data.find(pattern.anchor, start, limit)
                if position == -1:
                    continue
                if finds >= budget.finds_per_sub_block:
                    state.tally.limit("anchor-finds", f"more than {budget.finds_per_sub_block} anchor matches in "
                                                      "one 64 KiB block; the rest of that block was skipped")
                    waiting = []
                    break
                finds += 1
                _candidate(data, position - pattern.anchor_off, window_offset, accept_end, region, pid, catalog,
                           budget, state)
                if state.full:
                    return
                if count + 1 >= budget.finds_per_pattern:
                    if data.find(pattern.anchor, position + 1, limit) != -1:
                        state.tally.limit("pattern-finds", f"the anchor of a table was found more than "
                                                           f"{budget.finds_per_pattern} times in one 64 KiB block; "
                                                           "the later copies there were not checked")
                    continue
                waiting.append((pid, position + 1, count + 1))
            active = waiting


def _candidate(data: bytes, start: int, window_offset: int, accept_end: int, region: Region, pid: int,
               catalog: Catalog, budget: ScanBudget, state: _State) -> None:
    if start < 0 or start >= accept_end:
        return  # another window accepts it
    offset = window_offset + start
    if (pid, offset) in state.seen:
        return
    state.seen.add((pid, offset))
    pattern = catalog.patterns[pid]
    matched = _matched(data, start, pattern)
    if matched < pattern.min_bytes:
        return
    address = region.start + offset
    hit = TableHit(address, region.file_offset_of(address), region.kind, pid, matched, matched == pattern.length)
    tally = state.tally
    count = tally.per_pattern.get(pid, 0)
    if count >= budget.hits_per_pattern:
        index = state.take_truncated(pid) if hit.complete else None
        if index is None:
            tally.limit(f"pattern-hits-{pattern.name}", f"{pattern.name} ({pattern.layout}) was found more than "
                                                        f"{budget.hits_per_pattern} times; the rest are not listed")
        else:
            state.hits[index] = hit  # a complete copy replaces a truncated one of the same pattern
        return
    if tally.table_hits >= budget.total_hits:
        index = state.take_truncated() if hit.complete else None
        if index is None:
            tally.limit("table-hits", f"more than {budget.total_hits} tables were found; the rest are not listed")
            state.full = not state.truncated  # only complete tables that replace truncated ones are left to find
            return
        old = state.hits[index]
        if old.pid != pid:  # a copy of the same pattern replaces its own count
            tally.per_pattern[old.pid] -= 1
            tally.per_pattern[pid] = count + 1
        state.hits[index] = hit
        return
    tally.per_pattern[pid] = count + 1
    tally.table_hits += 1
    state.append(hit)


def suppress_nested(hits: Sequence[TableHit]) -> List[TableHit]:
    """Drop every hit that lies inside a longer hit (the MD5 IV inside the SHA-1 IV, a CRC table of a set).

    One record per address keeps the annotations from conflicting, but the
    evidence is kept: a truncated hit that encloses a dropped complete table
    (four of the eight CRC-32 slicing tables hold a whole CRC-32 table) records
    its length in ``complete_inside``.
    """
    ordered = sorted(hits, key=lambda h: (h.address, -h.matched_bytes, h.pid))
    kept: List[TableHit] = []
    best_end = -1
    best_start = best_len = best_index = -1
    for hit in ordered:
        end = hit.address + hit.matched_bytes
        if end <= best_end and not (hit.address == best_start and hit.matched_bytes == best_len):
            if hit.complete:
                # The enclosing hit set best_end; kept[best_index:] are it and the hits with its exact range.
                for index in range(best_index, len(kept)):
                    outer = kept[index]
                    if not outer.complete and outer.complete_inside < hit.matched_bytes:
                        kept[index] = replace(outer, complete_inside=hit.matched_bytes)
            continue
        kept.append(hit)
        if end > best_end:
            best_end, best_start, best_len, best_index = end, hit.address, hit.matched_bytes, len(kept) - 1
    return kept


def select_pqc(hits: Sequence[PqcHit], should_cancel: Cancel = None) -> List[PqcHit]:
    """Best-covered hits first, then any hit that does not overlap one already chosen (O(n log n))."""
    chosen: List[PqcHit] = []
    taken = IntervalSet()
    ranked = sorted(hits, key=lambda h: (-h.coverage, not h.ordered, h.address, h.name, h.byte_order))
    for index, hit in enumerate(ranked):
        if should_cancel is not None and index % _POLL == 0 and should_cancel():
            raise ScanCancelled("cancelled while selecting ML-KEM and ML-DSA tables")
        if taken.add(hit.address, hit.address + hit.length):
            chosen.append(hit)
    return sorted(chosen, key=lambda h: h.address)


def _cap_pqc(found: List[Tuple], budget: PqcBudget, tally: ScanTally) -> List[Tuple]:
    """Keep at most ``budget.max_hits`` ML-KEM/ML-DSA tables in the run (best coverage first)."""
    usage = tally.pqc
    room = budget.max_hits - usage.hits
    if len(found) > room:
        tally.limit("pqc-hits", f"more than {budget.max_hits} ML-KEM and ML-DSA tables were found; the search "
                                "stopped there")
        usage.stopped = True
        ranked = sorted(found, key=lambda item: (-item[3] / len(item[1].members), item[0]))[:max(0, room)]
        found = sorted(ranked, key=lambda item: item[0])
    usage.hits += len(found)
    return found


def _short_read(tally: ScanTally, region: Region, done: int) -> None:
    label = region.label or hex(region.start)
    tally.limit(f"short-read-{label}", f"only {done:#x} of the {region.length:#x} bytes of region {label} could be "
                                       "read")


def scan_region(region: Region, read: ReadFn, catalog: Catalog, budget: ScanBudget = ScanBudget(),
                should_cancel: Cancel = None, progress: Progress = None, pqc: bool = True,
                tally: Optional[ScanTally] = None) -> RegionResult:
    """Every catalog table (and, with ``pqc``, every reordered ML-KEM/ML-DSA table) in ``region``.

    ``read(address, length)`` returns the region's bytes; a short read ends the
    region there.  ``progress`` receives the number of bytes scanned so far.
    Pass one ``tally`` to every region of a run so that the caps bound the run;
    the result lists the limits that were first reached in this region.
    """
    tally = tally if tally is not None else ScanTally()
    first_limit = len(tally.limits)
    pqc_sets = catalog.pqc_sets if pqc else ()
    longest_pqc = max((s.length * s.table.width for s in pqc_sets), default=0)
    overlap = max(catalog.max_pattern_len, longest_pqc) + catalog.max_anchor_off + 8
    state = _State(tally, budget)
    pqc_hits: List[PqcHit] = []
    scanned = 0
    for window in iter_windows(region.length, budget.window, overlap):
        if should_cancel is not None and should_cancel():
            raise ScanCancelled("cancelled while scanning for tables")
        data = read_window(read, region, window)
        short = len(data) < window.end - window.offset  # the region ends early: this is its last window
        # A short read ends the region, so every byte that was read is accepted (also those in the overlap).
        accept_end = len(data) if short else window.accept_end - window.offset
        if accept_end <= 0:
            _short_read(tally, region, window.offset)  # nothing more could be read
            break
        state.seen.clear()  # a table start belongs to exactly one window, so the set only spans one window
        if not state.full:
            _scan_window(data, window.offset, accept_end, region, catalog, budget, state, should_cancel)
        if pqc_sets and not tally.pqc.stopped:
            found, limits = scan_window(data, accept_end, pqc_sets, budget.pqc, tally.pqc, should_cancel)
            for item in limits:
                tally.limit(item.name, item.detail)
            pqc_hits.extend(hits_for_region(region, window.offset, _cap_pqc(found, budget.pqc, tally)))
        scanned += accept_end
        if progress is not None:
            progress(scanned)
        if short:
            if window.offset + len(data) < region.length:
                _short_read(tally, region, window.offset + len(data))
            break
    return RegionResult(tuple(suppress_nested(state.hits)), tuple(select_pqc(pqc_hits, should_cancel)),
                        tuple(tally.limits[first_limit:]), scanned)


def scan_bytes(data: bytes, catalog: Optional[Catalog] = None, base: int = 0, budget: ScanBudget = ScanBudget(),
               pqc: bool = True) -> RegionResult:
    """Scan a byte string as one ``raw`` region starting at ``base`` (scripts and tests; no Binary Ninja needed)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("scan_bytes needs bytes")
    blob = bytes(data)
    region = Region(base, len(blob), "raw", base, "bytes")

    def read(address: int, length: int) -> bytes:
        offset = address - base
        return blob[offset:offset + length]

    return scan_region(region, read, catalog if catalog is not None else build_catalog(), budget, pqc=pqc)
