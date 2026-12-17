"""Opt-in checks against real files (skipped unless asked for).

What is installed differs between machines, so this never runs by default;
the generated fixtures cover the code.  ``CRYPTO_FINDER_SAMPLES=<dir>`` scans
every file below a directory (up to 256 MiB each) with ``scan_bytes`` and
checks that it finishes without an exception and that every hit is a real
match of its pattern.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from crypto_finder.core.catalog import build_catalog
from crypto_finder.core.scan import scan_bytes

MAX_SAMPLE = 256 * 1024 * 1024


def _samples():
    root = os.environ.get("CRYPTO_FINDER_SAMPLES")
    if not root or not Path(root).is_dir():
        return []
    return [p for p in sorted(Path(root).rglob("*")) if p.is_file() and 0 < p.stat().st_size <= MAX_SAMPLE]


SAMPLES = _samples()
pytestmark = pytest.mark.skipif(not SAMPLES, reason="opt-in: scans files of a directory (set "
                                                     "CRYPTO_FINDER_SAMPLES=<dir>)")


@pytest.fixture(scope="module")
def built():
    return build_catalog()


@pytest.mark.parametrize("path", SAMPLES, ids=lambda p: p.name)
def test_real_file(path, built):
    data = path.read_bytes()
    result = scan_bytes(data, built)
    for hit in result.hits:
        pattern = built.patterns[hit.pid]
        assert data[hit.address:hit.address + hit.matched_bytes] == pattern.data[:hit.matched_bytes]
    for hit in result.pqc:
        assert 0 <= hit.address < len(data) and hit.coverage >= 0.9
