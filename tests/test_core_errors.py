from __future__ import annotations

import pytest

from crypto_finder.core.errors import CryptoFinderError, Limit, ParseError, ScanCancelled


def test_hierarchy():
    assert issubclass(ParseError, CryptoFinderError) and issubclass(ScanCancelled, CryptoFinderError)
    assert issubclass(CryptoFinderError, Exception) and not issubclass(ParseError, ScanCancelled)


def test_messages_survive():
    with pytest.raises(CryptoFinderError, match="bad input"):
        raise ParseError("bad input")
    assert str(ScanCancelled("stop")) == "stop"


def test_limit_is_an_immutable_note():
    note = Limit("table-hits", "too many")
    assert note.name == "table-hits" and note.detail == "too many" and note == Limit("table-hits", "too many")
    with pytest.raises(AttributeError):
        note.name = "other"  # type: ignore[misc]
