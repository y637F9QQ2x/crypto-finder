"""Exceptions of the core, and the notes that record a cap that was reached.

The core raises only these (and ``TypeError`` / ``ValueError`` for programmer
errors).  A cap that is reached is not an error: it is recorded as a
:class:`Limit` note in the result and shown in the report.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ("CryptoFinderError", "Limit", "ParseError", "ScanCancelled")


class CryptoFinderError(Exception):
    """Base class of every error the core raises on purpose."""


class ParseError(CryptoFinderError):
    """Malformed stored state, invalid facts from the adapter, or a reader that broke its contract."""


class ScanCancelled(CryptoFinderError):
    """The user cancelled the task; nothing partial is reported."""


@dataclass(frozen=True, slots=True)
class Limit:
    """A work cap that was reached (``name`` is stable, ``detail`` is for people)."""

    name: str
    detail: str
