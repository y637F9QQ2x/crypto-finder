"""Bounds-checked byte access, scan regions and the overlapping windows a region is read in.

Nothing here trusts a size from the scanned file: a region's extent comes from
the view (segments, the Raw view's length) and a window's length is the
number of bytes the reader actually returned.
"""

from __future__ import annotations

import sys
from array import array
from bisect import bisect_left
from dataclasses import dataclass
from typing import Callable, Iterator, List, Optional, Sequence, Tuple

from .errors import Limit, ParseError

__all__ = (
    "KINDS",
    "ByteReader",
    "IntervalSet",
    "ReadFn",
    "Region",
    "Window",
    "clip_regions",
    "iter_windows",
    "merge_regions",
    "read_window",
    "u32_typecode",
)

#: Where a region's bytes come from: a mapped segment, file bytes outside every segment, or a Raw view.
KINDS = ("segment", "unmapped", "raw")
ReadFn = Callable[[int, int], bytes]
_WIDTHS = (1, 2, 4, 8)


class ByteReader:
    """Little- or big-endian integers from a memoryview; every read past the end raises :class:`ParseError`."""

    __slots__ = ("_view",)

    def __init__(self, data) -> None:
        if isinstance(data, memoryview):
            view = data.cast("B") if data.format != "B" or data.ndim != 1 else data
        elif isinstance(data, (bytes, bytearray)):
            view = memoryview(data)
        else:
            raise TypeError("ByteReader needs bytes, bytearray or a memoryview")
        self._view = view

    def __len__(self) -> int:
        return len(self._view)

    def _span(self, offset: int, length: int) -> memoryview:
        if isinstance(offset, bool) or not isinstance(offset, int) or isinstance(length, bool) or \
                not isinstance(length, int):
            raise TypeError("offsets and lengths are integers")
        if offset < 0 or length < 0 or offset + length > len(self._view):
            raise ParseError(f"read of {length} bytes at {offset:#x} is outside the {len(self._view):#x} bytes")
        return self._view[offset:offset + length]

    def uint(self, offset: int, width: int, big: bool = False) -> int:
        if width not in _WIDTHS:
            raise ValueError(f"unsupported integer width {width}")
        return int.from_bytes(self._span(offset, width), "big" if big else "little")

    def u8(self, offset: int) -> int:
        return self.uint(offset, 1)

    def u16(self, offset: int, big: bool = False) -> int:
        return self.uint(offset, 2, big)

    def u32(self, offset: int, big: bool = False) -> int:
        return self.uint(offset, 4, big)

    def u64(self, offset: int, big: bool = False) -> int:
        return self.uint(offset, 8, big)

    def slice(self, offset: int, length: int) -> bytes:
        return bytes(self._span(offset, length))

    def elements(self, offset: int, count: int, width: int, big: bool = False, signed: bool = False) -> Tuple[int, ...]:
        """``count`` integers of ``width`` bytes; the whole span is checked before anything is decoded."""
        if width not in _WIDTHS:
            raise ValueError(f"unsupported integer width {width}")
        if isinstance(count, bool) or not isinstance(count, int):
            raise TypeError("count is an integer")
        if count < 0:
            raise ParseError(f"negative element count {count}")
        span = self._span(offset, count * width)
        order = "big" if big else "little"
        return tuple(int.from_bytes(span[i:i + width], order, signed=signed) for i in range(0, count * width, width))

    def array(self, offset: int, count: int, typecode: str, big: bool = False) -> array:
        """``count`` unsigned elements of the ``array`` type ``typecode`` (2- or 4-byte items) in one C-level copy.

        The whole span is checked first, so a count or offset from a slip in
        the caller's arithmetic raises :class:`ParseError`, never ``ValueError``.
        """
        values = array(typecode)
        if values.itemsize not in (2, 4) or typecode not in ("H", "I", "L"):
            raise ValueError(f"unsupported element type {typecode!r}")
        if isinstance(count, bool) or not isinstance(count, int):
            raise TypeError("count is an integer")
        if count < 0:
            raise ParseError(f"negative element count {count}")
        values.frombytes(self._span(offset, count * values.itemsize))
        if big != (sys.byteorder == "big"):
            values.byteswap()
        return values


class IntervalSet:
    """Disjoint half-open intervals; :meth:`overlaps` and :meth:`add` cost O(log n) comparisons.

    The chosen intervals never overlap, so sorted by start they are also
    sorted by end, and only the two neighbours of a new interval can overlap it.
    """

    __slots__ = ("_starts", "_ends")

    def __init__(self) -> None:
        self._starts: List[int] = []
        self._ends: List[int] = []

    def __len__(self) -> int:
        return len(self._starts)

    def overlaps(self, start: int, end: int) -> bool:
        index = bisect_left(self._starts, start)
        if index < len(self._starts) and self._starts[index] < end:
            return True
        return index > 0 and self._ends[index - 1] > start

    def add(self, start: int, end: int) -> bool:
        """Add ``[start, end)`` unless it overlaps an interval already in the set; True when it was added."""
        if end <= start or self.overlaps(start, end):
            return False
        index = bisect_left(self._starts, start)
        self._starts.insert(index, start)
        self._ends.insert(index, end)
        return True


@dataclass(frozen=True, slots=True)
class Region:
    """A range to scan: ``start`` is an address (a file offset for ``unmapped`` and ``raw`` regions)."""

    start: int
    length: int
    kind: str = "segment"
    file_offset: Optional[int] = None
    label: str = ""

    def __post_init__(self) -> None:
        for name in ("start", "length"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ParseError(f"region {name} must be a non-negative integer, not {value!r}")
        if self.kind not in KINDS:
            raise ParseError(f"unknown region kind {self.kind!r}")
        if self.file_offset is not None and (isinstance(self.file_offset, bool) or not isinstance(self.file_offset, int)
                                             or self.file_offset < 0):
            raise ParseError(f"region file offset must be a non-negative integer, not {self.file_offset!r}")
        if not isinstance(self.label, str):
            raise ParseError("region label must be a string")

    @property
    def end(self) -> int:
        return self.start + self.length

    def file_offset_of(self, address: int) -> Optional[int]:
        if self.file_offset is None:
            return None
        return self.file_offset + (address - self.start)


@dataclass(frozen=True, slots=True)
class Window:
    """Bytes ``[offset, end)`` of a region are read; hits that start before ``accept_end`` belong to this window."""

    offset: int
    end: int
    accept_end: int


def iter_windows(length: int, window: int = 1 << 20, overlap: int = 0) -> Iterator[Window]:
    """Windows that cover ``[0, length)``: each accepts ``window`` bytes and reads ``overlap`` more.

    Every position is accepted by exactly one window, and a match that starts
    in a window's accepted part and is at most ``overlap`` bytes long lies
    completely inside the bytes that window reads.
    """
    for name, value in (("length", length), ("window", window), ("overlap", overlap)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} must be an integer")
    if window <= 0 or overlap < 0 or length < 0:
        raise ValueError("window must be positive, overlap and length not negative")
    offset = 0
    while offset < length:
        accept_end = min(offset + window, length)
        yield Window(offset, min(accept_end + overlap, length), accept_end)
        offset = accept_end


def read_window(read: ReadFn, region: Region, window: Window) -> bytes:
    """The bytes of ``window`` of ``region``; a short read means the region ends early.

    Anything but ``bytes``/``bytearray`` from the reader is a contract violation
    (:class:`ParseError`); more bytes than asked for are cut off.
    """
    wanted = window.end - window.offset
    data = read(region.start + window.offset, wanted)
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ParseError(f"the reader returned {type(data).__name__}, not bytes")
    return data[:wanted]


def merge_regions(regions: Sequence[Region]) -> List[Region]:
    """Sort ``regions`` and join neighbours that are contiguous in the address space and in the file.

    A table that crosses the boundary of two such segments is then read in one
    piece.  Regions of different kinds, or whose file offsets are not
    contiguous, stay separate; overlapping regions are clipped so that no byte
    is scanned twice.
    """
    merged: List[Region] = []
    for region in sorted(regions, key=lambda r: (r.kind, r.start, r.length)):
        if region.length == 0:
            continue
        if merged:
            last = merged[-1]
            if last.kind == region.kind and region.start < last.end:
                overlap = last.end - region.start
                if overlap >= region.length:
                    continue
                offset = None if region.file_offset is None else region.file_offset + overlap
                region = Region(last.end, region.length - overlap, region.kind, offset, region.label)
            contiguous_file = (last.file_offset is None and region.file_offset is None) or (
                last.file_offset is not None and region.file_offset is not None
                and last.file_offset + last.length == region.file_offset)
            if last.kind == region.kind and last.end == region.start and contiguous_file:
                label = last.label if last.label.endswith("+") else last.label + "+"
                merged[-1] = Region(last.start, last.length + region.length, last.kind, last.file_offset, label)
                continue
        merged.append(region)
    return merged


def clip_regions(regions: Sequence[Region], total: int) -> Tuple[List[Region], List[Limit]]:
    """Keep at most ``total`` bytes of ``regions`` (in order); a cut is reported as a :class:`Limit`."""
    kept: List[Region] = []
    left = total
    dropped = 0
    for region in regions:
        if left <= 0:
            dropped += region.length
            continue
        if region.length > left:
            kept.append(Region(region.start, left, region.kind, region.file_offset, region.label))
            dropped += region.length - left
            left = 0
            continue
        kept.append(region)
        left -= region.length
    limits = [Limit("scan-bytes", f"only the first {total:#x} bytes were scanned; {dropped:#x} bytes were not")] \
        if dropped else []
    return kept, limits


def u32_typecode() -> str:
    """The ``array`` typecode whose items are 4 bytes on this host (``'I'`` or ``'L'``)."""
    for code in ("I", "L"):
        if array(code).itemsize == 4:
            return code
    raise ValueError("this Python has no 4-byte unsigned array type")  # pragma: no cover - every CPython has one
