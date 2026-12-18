"""The per-view state document stored in the view metadata (``crypto_finder.state``).

It records what the last run changed (so Remove Annotations undoes exactly
that and nothing the user made), the labels the constant renderer shows, and
the JSON report.  Addresses and values are ``"0x..."`` strings, so no integer
exceeds the 64-bit metadata range.  Loading validates everything: wrong
types (a whole-number float is not an integer), oversized lists, overlong or
unprintable labels, deep nesting and a document written by a newer version
raise :class:`ParseError`.  Writing enforces the same caps
(:meth:`State.bounded`): the lists are cut to what loading accepts and an
oversized report loses its last function and table entries, with a note.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Tuple

from .errors import ParseError

__all__ = ("STATE_FORMAT", "STATE_VERSION", "Applied", "State", "fit_report", "parse_hex")

STATE_FORMAT = "crypto-finder-state"
STATE_VERSION = 1
MAX_ENTRIES = 200_000
MAX_RENDER_FUNCTIONS = 100_000
MAX_RENDER_ENTRIES = 4096
#: Labels of all functions together.
MAX_RENDER_TOTAL = 500_000
MAX_LABEL = 128
MAX_DEPTH = 64
MAX_REPORT_NODES = 2_000_000
MAX_STRING = 4096
_MASK = (1 << 64) - 1
_SHIFTED = ("address", "start", "location")


#: Integers up to this size are shown in error messages; ``str()`` of a huge one raises ``ValueError``.
_SHOWN_INT = 10 ** 9


def _shown(value: object) -> str:
    """``value`` for an error message, formatting nothing that was not validated.

    A string is cut before it is shown, a small number is shown as is, and
    anything else only by its type: ``str()`` of an integer of thousands of
    digits raises ``ValueError`` and of a list nested thousands deep raises
    ``RecursionError``.
    """
    if value is None or isinstance(value, (bool, float)):
        return repr(value)
    if isinstance(value, int):
        return repr(int(value)) if -_SHOWN_INT < value < _SHOWN_INT else "an out-of-range integer"
    if isinstance(value, str):
        return repr(value[:40])
    return f"a {type(value).__name__}"


def parse_hex(value: object, what: str) -> int:
    """``"0x1f"`` -> 31; at most 16 hex digits."""
    if not isinstance(value, str) or not value.startswith("0x") or not 3 <= len(value) <= 18:
        raise ParseError(f"{what} must be a hex string such as 0x401000, not {_shown(value)}")
    digits = value[2:]
    if any(ch not in "0123456789abcdefABCDEF" for ch in digits):
        raise ParseError(f"{what} is not a hex number: {value!r}")
    return int(digits, 16)


def _hex(value: int) -> str:
    return f"{value:#x}"


def _text(value: object, what: str, limit: int = MAX_LABEL) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= limit or not value.isprintable():
        raise ParseError(f"{what} must be 1 to {limit} printable characters")
    return value


def _list(value: object, what: str, limit: int) -> List[Any]:
    if not isinstance(value, list):
        raise ParseError(f"{what} must be a list, not {type(value).__name__}")
    if len(value) > limit:
        raise ParseError(f"{what} has {len(value)} entries (at most {limit})")
    return value


def _pair(item: object, what: str) -> Tuple[int, str]:
    if not isinstance(item, list) or len(item) != 2:
        raise ParseError(f"each entry of {what} is [address, text]")
    return parse_hex(item[0], f"an address in {what}"), _text(item[1], f"a name in {what}")


def _check_tree(root: object) -> None:
    """JSON-like values only, at most :data:`MAX_DEPTH` deep and :data:`MAX_REPORT_NODES` nodes (iterative)."""
    stack = [(root, 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_REPORT_NODES:
            raise ParseError("the stored report is too large")
        if depth > MAX_DEPTH:
            raise ParseError("the stored report nests too deeply")
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str) or len(key) > MAX_LABEL:
                    raise ParseError("report keys must be short strings")
                stack.append((item, depth + 1))
        elif isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)
        elif isinstance(value, str):
            if len(value) > MAX_STRING:
                raise ParseError("a string in the stored report is too long")
        elif isinstance(value, bool) or value is None or isinstance(value, float):
            continue
        elif isinstance(value, int):
            if not -(1 << 63) <= value <= _MASK:
                raise ParseError("an integer in the stored report does not fit in 64 bits")
        else:
            raise ParseError(f"the stored report holds a {type(value).__name__}")


def _moved(value: str, delta: int) -> str:
    """``value`` moved by ``delta``, or unchanged when it is not a valid address string (a corrupt report entry)."""
    try:
        return _hex((parse_hex(value, "an address") + delta) & _MASK)
    except ParseError:
        return value


def _rebase_tree(root: Any, delta: int) -> Any:
    """A copy of ``root`` whose address strings (``address``, ``start``, ``location`` keys) moved by ``delta``.

    A string that is not a valid address stays as it is: an optional report
    entry must not make the state, and the names it records, unreadable.
    """
    def move(value: Any, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise ParseError("the stored report nests too deeply")
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if key in _SHIFTED and isinstance(item, str) and item.startswith("0x") and \
                        not (key == "location" and value.get("kind") == "file-offset"):
                    out[key] = _moved(item, delta)
                elif key == "image_base" and isinstance(item, str) and item.startswith("0x"):
                    out[key] = _moved(item, delta)
                else:
                    out[key] = move(item, depth + 1)
            return out
        if isinstance(value, list):
            return [move(item, depth + 1) for item in value]
        return value
    return move(root, 0)


def _count_nodes(root: Any) -> int:
    count = 0
    stack = [root]
    while stack:
        value = stack.pop()
        count += 1
        if isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, (list, tuple)):
            stack.extend(value)
    return count


#: Nodes kept free for the note :func:`fit_report` adds.
_NOTE_NODES = 64


def fit_report(report: Mapping[str, Any], max_nodes: int = MAX_REPORT_NODES) -> Dict[str, Any]:
    """``report`` with at most ``max_nodes`` nodes (what loading accepts).

    An oversized report keeps everything but the last entries of its
    ``tables`` and then ``functions`` lists; ``truncated`` counts what was
    left out and a ``report-truncated`` entry is added to ``limits``.
    """
    doc = dict(report)
    if _count_nodes(doc) <= max_nodes:
        return doc
    keys = [key for key in ("tables", "functions") if isinstance(doc.get(key), list)]
    full = {key: doc[key] for key in keys}
    for key in keys:
        doc[key] = []
    room = max_nodes - _count_nodes(doc) - _NOTE_NODES
    dropped: Dict[str, int] = {}
    for key in keys:
        kept = []
        for item in full[key]:
            size = _count_nodes(item)
            if size > room:
                room = -1  # the lists after a cut one stay empty
                break
            kept.append(item)
            room -= size
        doc[key] = kept
        dropped[key] = len(full[key]) - len(kept)
    doc["truncated"] = dropped
    limits = doc.get("limits")
    doc["limits"] = (list(limits) if isinstance(limits, list) else []) + [{
        "name": "report-truncated",
        "detail": "the stored report was too large; " + ", ".join(f"{count} {key}" for key, count in dropped.items())
                  + " entries were left out (export the JSON report for all of them)"}]
    return doc


def _without_none(root: Any) -> Any:
    """``root`` with ``None`` dictionary values dropped and ``None`` list items as ``""`` (metadata has no null)."""
    def walk(value: Any, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise ParseError("the report nests too deeply")
        if isinstance(value, dict):
            return {k: walk(v, depth + 1) for k, v in value.items() if v is not None}
        if isinstance(value, (list, tuple)):
            return ["" if v is None else walk(v, depth + 1) for v in value]
        return value
    return walk(root, 0)


@dataclass(frozen=True, slots=True)
class Applied:
    """What one run changed: (address, name) symbols, (address, type text) data variables, tags and comments."""

    symbols: Tuple[Tuple[int, str], ...] = ()
    data_vars: Tuple[Tuple[int, str], ...] = ()
    data_tags: Tuple[int, ...] = ()
    function_tags: Tuple[int, ...] = ()
    comments: Tuple[int, ...] = ()

    def moved(self, delta: int) -> "Applied":
        def shift(address: int) -> int:
            return (address + delta) & _MASK
        return Applied(tuple((shift(a), n) for a, n in self.symbols), tuple((shift(a), t) for a, t in self.data_vars),
                       tuple(shift(a) for a in self.data_tags), tuple(shift(a) for a in self.function_tags),
                       tuple(shift(a) for a in self.comments))


RenderEntries = Tuple[Tuple[int, int, str], ...]


@dataclass(frozen=True, slots=True)
class State:
    image_base: int
    applied: Applied = Applied()
    render: Tuple[Tuple[int, RenderEntries], ...] = ()
    report: Dict[str, Any] = field(default_factory=dict)

    def render_map(self) -> Dict[int, Dict[Tuple[int, int], str]]:
        """``{function start: {(width, value): label}}``."""
        return {start: {(width, value): label for value, width, label in entries} for start, entries in self.render}

    def rebased(self, delta: int) -> "State":
        """The state of a view whose image base moved by ``delta``."""
        if not delta:
            return self
        return State((self.image_base + delta) & _MASK, self.applied.moved(delta),
                     tuple(((start + delta) & _MASK, entries) for start, entries in self.render),
                     _rebase_tree(self.report, delta))

    def bounded(self) -> "State":
        """This state within the caps that :meth:`from_json` enforces (newest entries first are kept)."""
        a = self.applied
        applied = Applied(a.symbols[:MAX_ENTRIES], a.data_vars[:MAX_ENTRIES], a.data_tags[:MAX_ENTRIES],
                          a.function_tags[:MAX_ENTRIES], a.comments[:MAX_ENTRIES])
        render = []
        room = MAX_RENDER_TOTAL
        for start, entries in self.render[:MAX_RENDER_FUNCTIONS]:
            entries = entries[:min(MAX_RENDER_ENTRIES, room)]
            if not entries:
                break
            render.append((start, entries))
            room -= len(entries)
        return State(self.image_base, applied, tuple(render), fit_report(self.report))

    def to_json(self) -> Dict[str, Any]:
        return {
            "format": STATE_FORMAT,
            "version": STATE_VERSION,
            "image_base": _hex(self.image_base),
            "applied": {
                "symbols": [[_hex(a), n] for a, n in self.applied.symbols],
                "data_vars": [[_hex(a), t] for a, t in self.applied.data_vars],
                "data_tags": [_hex(a) for a in self.applied.data_tags],
                "function_tags": [_hex(a) for a in self.applied.function_tags],
                "comments": [_hex(a) for a in self.applied.comments],
            },
            "render": [[_hex(start), [[_hex(v), w, label] for v, w, label in entries]] for start, entries in self.render],
            "report": _without_none(self.report),
        }

    @classmethod
    def from_json(cls, doc: object) -> "State":
        if not isinstance(doc, Mapping):
            raise ParseError(f"the stored state is a {type(doc).__name__}, not a dictionary")
        if doc.get("format") != STATE_FORMAT:
            raise ParseError(f"the stored state has the format {_shown(doc.get('format'))}, not {STATE_FORMAT!r}")
        version = doc.get("version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ParseError(f"the stored state has an invalid version {_shown(version)}")
        if version > STATE_VERSION:
            raise ParseError(f"the stored state was written by a newer version of the plugin (format version "
                             f"{_shown(version)}; this version reads {STATE_VERSION})")
        image_base = parse_hex(doc.get("image_base"), "image_base")
        applied_doc = doc.get("applied")
        if not isinstance(applied_doc, Mapping):
            raise ParseError("the stored state lacks 'applied'")
        applied = Applied(
            tuple(_pair(i, "symbols") for i in _list(applied_doc.get("symbols"), "symbols", MAX_ENTRIES)),
            tuple(_pair(i, "data_vars") for i in _list(applied_doc.get("data_vars"), "data_vars", MAX_ENTRIES)),
            tuple(parse_hex(i, "a tag address") for i in _list(applied_doc.get("data_tags"), "data_tags",
                                                                 MAX_ENTRIES)),
            tuple(parse_hex(i, "a function address") for i in _list(applied_doc.get("function_tags"), "function_tags",
                                                                      MAX_ENTRIES)),
            tuple(parse_hex(i, "a comment address") for i in _list(applied_doc.get("comments"), "comments",
                                                                     MAX_ENTRIES)),
        )
        render = []
        total = 0
        for item in _list(doc.get("render"), "render", MAX_RENDER_FUNCTIONS):
            if not isinstance(item, list) or len(item) != 2:
                raise ParseError("each render entry is [function, entries]")
            start = parse_hex(item[0], "a function start")
            entries = []
            total += len(_list(item[1], "render entries", MAX_RENDER_ENTRIES))
            if total > MAX_RENDER_TOTAL:
                raise ParseError(f"the stored state has more than {MAX_RENDER_TOTAL} constant labels")
            for entry in item[1]:
                if not isinstance(entry, list) or len(entry) != 3:
                    raise ParseError("each render label is [value, width, label]")
                value = parse_hex(entry[0], "a constant")
                width = entry[1]
                if type(width) is not int or width not in (1, 2, 4, 8):  # not bool, not 4.0
                    raise ParseError(f"invalid constant width {_shown(width)}")
                if value >> (8 * width):
                    raise ParseError(f"{entry[0]} does not fit in {width} bytes")
                entries.append((value, width, _text(entry[2], "a label")))
            render.append((start, tuple(entries)))
        report = doc.get("report", {})
        if not isinstance(report, dict):
            raise ParseError("the stored report is not a dictionary")
        _check_tree(report)
        return cls(image_base, applied, tuple(render), report)
