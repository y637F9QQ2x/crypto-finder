from __future__ import annotations

import random
from array import array

import pytest

from crypto_finder.core.bytesrc import (ByteReader, IntervalSet, Region, Window, clip_regions, iter_windows,
                                        merge_regions, read_window, u32_typecode)
from crypto_finder.core.errors import ParseError

DATA = bytes(range(16))


def test_reader_at_exact_bounds_and_one_past():
    reader = ByteReader(DATA)
    assert len(reader) == 16
    assert reader.u8(15) == 15 and reader.u16(14) == 0x0F0E and reader.u16(14, big=True) == 0x0E0F
    assert reader.u32(12) == 0x0F0E0D0C and reader.u64(8) == 0x0F0E0D0C0B0A0908
    assert reader.u64(8, big=True) == 0x08090A0B0C0D0E0F and reader.slice(14, 2) == b"\x0e\x0f"
    for call in (lambda: reader.u8(16), lambda: reader.u16(15), lambda: reader.u32(13), lambda: reader.u64(9),
                 lambda: reader.slice(10, 7), lambda: reader.u8(-1), lambda: reader.slice(0, -1)):
        with pytest.raises(ParseError):
            call()


def test_reader_elements_checks_the_whole_span_first():
    reader = ByteReader(memoryview(DATA))
    assert reader.elements(0, 4, 2) == (0x0100, 0x0302, 0x0504, 0x0706)
    assert reader.elements(0, 2, 4, big=True) == (0x00010203, 0x04050607)
    assert ByteReader(b"\xff\xff").elements(0, 1, 2, signed=True) == (-1,)
    with pytest.raises(ParseError):
        reader.elements(0, 1 << 40, 8)  # an inflated count is rejected before anything is decoded
    with pytest.raises(ParseError):
        reader.elements(0, -1, 4)
    with pytest.raises(ValueError):
        reader.elements(0, 1, 3)
    with pytest.raises(ValueError):
        reader.uint(0, 3)
    with pytest.raises(TypeError):
        reader.elements(0, True, 4)
    with pytest.raises(TypeError):
        reader.u8("0")  # type: ignore[arg-type]


def test_reader_array_decodes_in_either_order_and_checks_the_span():
    reader = ByteReader(DATA)
    code = u32_typecode()
    assert list(reader.array(0, 2, "H")) == [0x0100, 0x0302]
    assert list(reader.array(0, 2, "H", big=True)) == [0x0001, 0x0203]
    assert list(reader.array(1, 1, code)) == [0x04030201] and list(reader.array(12, 1, code, True)) == [0x0C0D0E0F]
    assert len(reader.array(16, 0, "H")) == 0
    for offset, count in ((15, 1), (0, 9), (-1, 1), (1 << 40, 1)):
        with pytest.raises(ParseError):
            reader.array(offset, count, "H")  # truncated or inflated: never ValueError from array.frombytes
    with pytest.raises(ParseError):
        reader.array(0, -1, "H")
    with pytest.raises(ValueError):
        reader.array(0, 1, "d")
    with pytest.raises(TypeError):
        reader.array(0, True, "H")


def test_interval_set_matches_a_brute_force_check():
    rng = random.Random(5)
    for _ in range(200):
        taken = IntervalSet()
        kept = []
        for _item in range(40):
            start = rng.randrange(1000)
            end = start + rng.randrange(0, 60)
            expected = end > start and not any(start < e and s < end for s, e in kept)
            assert taken.overlaps(start, max(end, start + 1)) == any(start < e and s < max(end, start + 1)
                                                                     for s, e in kept)
            assert taken.add(start, end) == expected
            if expected:
                kept.append((start, end))
        assert len(taken) == len(kept)


def test_reader_accepts_bytearray_and_other_memoryviews_only():
    assert ByteReader(bytearray(b"\x01\x02")).u16(0) == 0x0201
    assert ByteReader(memoryview(array("H", [0x0201]))).u8(0) in (1, 2)
    with pytest.raises(TypeError):
        ByteReader("text")  # type: ignore[arg-type]


def test_region_validation_and_file_offsets():
    region = Region(0x1000, 0x100, "segment", 0x400, "text")
    assert region.end == 0x1100 and region.file_offset_of(0x1010) == 0x410
    assert Region(0, 1, "raw").file_offset_of(0) is None
    for bad in (dict(start=-1, length=1), dict(start=0, length=True), dict(start=0, length=1, kind="heap"),
                dict(start=0, length=1, file_offset=-4), dict(start=0, length=1, label=7)):
        with pytest.raises(ParseError):
            Region(**bad)


@pytest.mark.parametrize("length", [0, 1, 7, 100, 4096, 4097, 10_000, 65_537])
@pytest.mark.parametrize("window, overlap", [(16, 0), (100, 13), (4096, 300)])
def test_windows_cover_every_byte_once_and_overlap(length, window, overlap):
    windows = list(iter_windows(length, window, overlap))
    accepted = [(w.offset, w.accept_end) for w in windows]
    position = 0
    for (start, end), w in zip(accepted, windows):
        assert start == position and start < end <= w.end <= length
        assert w.end == min(w.accept_end + overlap, length)
        position = end
    assert position == length


def test_window_arguments_are_checked():
    with pytest.raises(ValueError):
        list(iter_windows(10, 0))
    with pytest.raises(ValueError):
        list(iter_windows(10, 4, -1))
    with pytest.raises(TypeError):
        list(iter_windows(10.0, 4))  # type: ignore[arg-type]


def test_read_window_contract():
    region = Region(0x100, 64)
    window = Window(16, 48, 32)
    calls = []

    def read(address, length):
        calls.append((address, length))
        return bytes(range(length + 5))

    assert read_window(read, region, window) == bytes(range(32)) and calls == [(0x110, 32)]
    assert read_window(lambda a, n: bytearray(b"ab"), region, window) == b"ab"  # short: the region ends early
    with pytest.raises(ParseError):
        read_window(lambda a, n: None, region, window)
    with pytest.raises(ParseError):
        read_window(lambda a, n: "text", region, window)


def test_merge_regions_joins_contiguous_file_backed_segments():
    merged = merge_regions([Region(0x2000, 0x100, "segment", 0x1100, "b"), Region(0x1000, 0x1000, "segment", 0x100, "a"),
                            Region(0x3000, 0x10, "segment", 0x9000, "c"), Region(0x2100, 0, "segment", 0, "empty")])
    assert [(r.start, r.length, r.file_offset) for r in merged] == [(0x1000, 0x1100, 0x100), (0x3000, 0x10, 0x9000)]
    assert merged[0].label == "a+"


def test_merge_regions_keeps_discontiguous_file_offsets_and_kinds_apart():
    regions = merge_regions([Region(0, 16, "segment", 0), Region(16, 16, "segment", 100), Region(32, 16, "unmapped", 32)])
    assert len(regions) == 3
    assert merge_regions([Region(0, 16, "raw"), Region(16, 16, "raw")])[0].length == 32


def test_merge_regions_clips_overlaps():
    merged = merge_regions([Region(0, 32, "segment", 0), Region(16, 32, "segment", 16), Region(20, 4, "segment", 20)])
    assert [(r.start, r.length) for r in merged] == [(0, 48)]
    assert merge_regions([Region(0, 32, "segment", None), Region(8, 40, "segment", None)])[0].length == 48


def test_clip_regions_reports_a_limit():
    regions = [Region(0, 100), Region(200, 100), Region(400, 50)]
    kept, limits = clip_regions(regions, 150)
    assert [(r.start, r.length) for r in kept] == [(0, 100), (200, 50)] and kept[0] is regions[0]
    assert len(limits) == 1 and limits[0].name == "scan-bytes"
    assert clip_regions(regions, 1000) == (regions, [])


def test_typecode_has_four_byte_items():
    code = u32_typecode()
    assert code in ("I", "L") and array(code).itemsize == 4
