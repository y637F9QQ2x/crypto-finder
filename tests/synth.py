"""Synthetic test images and fake views, generated in memory (nothing is bundled).

Images are random filler with catalog tables embedded at chosen offsets, plus
decoys (a table with one flipped byte), truncated tables, zero runs and
shuffled ML-KEM/ML-DSA tables.  Fake views carry functions whose MLIL holds
given constants and rotation or shift amounts.
"""

from __future__ import annotations

import random
from typing import Iterable, List, Optional, Sequence, Tuple

import binaryninja as bn

from crypto_finder.core.catalog import Catalog, TablePattern

OPS = {"rol": bn.MediumLevelILOperation.MLIL_ROL, "ror": bn.MediumLevelILOperation.MLIL_ROR,
       "shl": bn.MediumLevelILOperation.MLIL_LSL, "shr": bn.MediumLevelILOperation.MLIL_LSR,
       "asr": bn.MediumLevelILOperation.MLIL_ASR}


def pattern(catalog: Catalog, name: str, layout: Optional[str] = None) -> TablePattern:
    """The pattern whose label names ``name`` (and whose layout is ``layout``)."""
    for item in catalog.patterns:
        if any(n == name for _f, n in item.labels) and (layout is None or item.layout == layout):
            return item
    raise KeyError(f"no pattern {name} {layout}")


def filler(rng: random.Random, size: int) -> bytearray:
    return bytearray(rng.randbytes(size))


def embed(buf: bytearray, offset: int, data: bytes) -> int:
    buf[offset:offset + len(data)] = data
    return offset


def image(catalog: Catalog, items: Sequence[Tuple[str, Optional[str]]], *, seed: int = 1, size: int = 0x20000,
          align: int = 16, gap: int = 64) -> Tuple[bytes, List[Tuple[int, TablePattern]]]:
    """Random bytes with the named patterns laid out one after another (offset, pattern) pairs."""
    rng = random.Random(seed)
    buf = filler(rng, size)
    placed = []
    offset = 0x100
    for name, layout in items:
        item = pattern(catalog, name, layout)
        offset = (offset + align - 1) // align * align
        embed(buf, offset, item.data)
        placed.append((offset, item))
        offset += len(item.data) + gap + rng.randrange(17)
    assert offset < size, "the image is too small for the tables"
    return bytes(buf), placed


def flipped(data: bytes, index: int) -> bytes:
    """``data`` with one bit of byte ``index`` flipped (a decoy)."""
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def shuffled_blocks(data: bytes, width: int, rng: random.Random, block: int = 16) -> bytes:
    """The elements of ``data`` with its blocks of ``block`` elements in another order (vectorized layouts)."""
    size = width * block
    blocks = [data[i:i + size] for i in range(0, len(data), size)]
    order = list(range(len(blocks)))
    while order[0] == 0:  # the first block moves, so no prefix of the ordered table is left in place
        rng.shuffle(order)
    return b"".join(blocks[i] for i in order)


# --------------------------------------------------------------------------- MLIL


def mlil_for(constants: Iterable[Tuple[int, int]] = (), ops: Iterable[Tuple[str, int, int]] = (),
             base: int = 0x1000, pointers: Iterable[Tuple[int, int]] = ()) -> List[bn.MediumLevelILInstruction]:
    """MLIL statements that hold ``constants`` ((value, width)) and ``ops`` ((op, amount, width))."""
    out = []
    address = base
    for value, width in constants:
        out.append(bn.mlil_set(bn.mlil_const(value, width, address), address))
        address += 4
    for value, width in pointers:
        out.append(bn.mlil_set(bn.mlil_const(value, width, address, pointer=True), address))
        address += 4
    for op, amount, width in ops:
        if op == "or_rotate":
            left = bn.mlil_binary(OPS["shl"], bn.mlil_var(width), bn.mlil_const(amount, 1), width)
            right = bn.mlil_binary(OPS["shr"], bn.mlil_var(width), bn.mlil_const(8 * width - amount, 1), width)
            expr = bn.mlil_binary(bn.MediumLevelILOperation.MLIL_OR, left, right, width)
        else:
            expr = bn.mlil_binary(OPS[op], bn.mlil_var(width), bn.mlil_const(amount, 1), width)
        out.append(bn.mlil_set(expr, address))
        address += 4
    return out


def view(data: bytes = b"", *, start: int = 0x400000, segments=None, raw: Optional[bytes] = None,
         filename: str = "sample.bin", arch: Optional[bn.Architecture] = None, view_type: str = "ELF"
         ) -> bn.BinaryView:
    if segments is None:
        segments = [bn.Segment(start, len(data), bn.SegmentFlag.SegmentReadable, len(data), 0)]
    return bn.BinaryView(data, start=start, segments=segments, raw=raw if raw is not None else data,
                         filename=filename, arch=arch, view_type=view_type)


def add_function(bv: bn.BinaryView, start: int, name: str, constants: Iterable[Tuple[int, int]] = (),
                 ops: Iterable[Tuple[str, int, int]] = ()) -> bn.Function:
    return bv.add_fake_function(start, name, mlil_for(constants, ops, start))
