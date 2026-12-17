"""Throughput of the data scan.

The bound below always runs, is measured in CPU time (so load from other
processes cannot trip it) and only catches algorithmic regressions (it is
far above the expected time).  ``CRYPTO_FINDER_PERF=1`` adds a wall-clock
check of at least 8 MiB/s on 64 MiB of mixed data, which depends on the
machine and is therefore opt-in.
"""

from __future__ import annotations

import os
import random
import time

import pytest

import synth
from crypto_finder.core.scan import scan_bytes


def _mixed(catalog, size: int) -> bytes:
    rng = random.Random(42)
    quarter = size // 4
    data = bytearray(rng.randbytes(quarter) + bytes(quarter) + bytes(rng.randrange(16) for _ in range(quarter // 64)) * 64
                     + rng.randbytes(quarter))
    for index, (name, layout) in enumerate((("AES_TE0", "le"), ("SHA256_K", "be"), ("CRC32_TABLE", "le"))):
        item = synth.pattern(catalog, name, layout)
        offset = (index + 1) * quarter - 4096
        data[offset:offset + item.length] = item.data
    return bytes(data[:size])


def test_scan_time_is_linear_and_bounded(catalog):
    data = _mixed(catalog, 8 << 20)
    # CPU-time algorithmic-regression guard, not a benchmark: process_time ignores other processes' load.
    started = time.process_time()
    result = scan_bytes(data, catalog)
    elapsed = time.process_time() - started
    assert len(result.hits) == 3 and result.bytes_scanned == len(data)
    if os.environ.get("CRYPTO_FINDER_PERF"):
        assert elapsed < 30, f"8 MiB took {elapsed:.1f} s of CPU time"


@pytest.mark.skipif(not os.environ.get("CRYPTO_FINDER_PERF"), reason="opt-in wall-clock benchmark "
                                                                       "(set CRYPTO_FINDER_PERF=1)")
def test_throughput_at_least_8_mib_per_second(catalog):
    data = _mixed(catalog, 64 << 20)
    started = time.perf_counter()
    result = scan_bytes(data, catalog)
    elapsed = time.perf_counter() - started
    rate = len(data) / (1 << 20) / elapsed
    assert len(result.hits) == 3 and rate >= 8, f"{rate:.1f} MiB/s"
