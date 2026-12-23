"""Binary Ninja glue: view facts in, annotations out, and the constant renderer.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.
The adapter only *collects* facts (segment extents, MLIL constants and
rotation amounts, code references to tables) and *applies* the edit list the
core planned; every decision is made in ``crypto_finder.core``.

The constant renderer is registered only when the first labels are published
(a command, or a reopened database that stores labels), so binaries the
plugin never touched pay nothing for it.  It runs on analysis threads for the
constants on screen, turns away every function without labels with one set
lookup, only reads an immutable per-view mapping that commands swap under a
lock, never calls into Binary Ninja to change anything, and never raises.
"""

from __future__ import annotations

import hashlib
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Hashable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import binaryninja as bn

from .core.bytesrc import ReadFn, Region, merge_regions
from .core.catalog import Catalog, build_catalog
from .core.code import FunctionFacts
from .core.errors import Limit, ParseError, ScanCancelled
from .core.inventory import Comment, Edit, NameTable, RenderMap, TagData, TagFunction, TypeTable
from .core.options import Budget
from .core.report import COMMENT_PREFIX, merge_comment, plain, strip_comment
from .core.state import Applied, State

__all__ = [
    "LOGGER_NAME",
    "METADATA_KEY",
    "RENDER",
    "RENDERER_NAME",
    "TAG_TYPE",
    "ApplySummary",
    "CryptoConstantRenderer",
    "RemoveSummary",
    "accepts",
    "accepts_type",
    "analysis_busy",
    "apply_plan",
    "catalog",
    "count_noun",
    "ensure_renderer",
    "file_info",
    "function_count",
    "function_facts",
    "is_raw",
    "load_state",
    "log",
    "mapped_regions",
    "on_view_ready",
    "read_state",
    "reader",
    "refresh_functions",
    "refresh_functions_counted",
    "register_renderer",
    "remove_annotations",
    "render_constant",
    "sha256_of_file",
    "show_message",
    "show_report",
    "sync_labels",
    "table_refs",
    "ui_enabled",
    "unmapped_regions",
    "view_key",
    "view_order",
]

LOGGER_NAME = "Crypto Finder"
METADATA_KEY = "crypto_finder.state"
TAG_TYPE = "Crypto Finder"
TAG_ICON = "\U0001F511"
RENDERER_NAME = "CryptoFinderConstants"
RENDER_SETTING = "crypto_finder.renderConstants"
MAX_LOGGED_ERRORS = 20
MAX_RENDER_ERRORS = 3
CHUNK = 1 << 20
_POLL = 256

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]

_OP = bn.MediumLevelILOperation
_CONSTANTS = frozenset({_OP.MLIL_CONST, _OP.MLIL_CONST_PTR})
_SHIFTS = {_OP.MLIL_ROL: "rol", _OP.MLIL_ROR: "ror", _OP.MLIL_LSL: "shl", _OP.MLIL_LSR: "shr", _OP.MLIL_ASR: "shr"}


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def count_noun(count: int, one: str, many: str) -> str:
    """``count`` followed by ``one`` when it is 1, else by ``many`` (e.g. ``'table has'`` / ``'tables have'``)."""
    return f"{count} {one if count == 1 else many}"


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    """The Markdown report in the UI; the plain-text report in the log when headless."""
    if not ui_enabled():
        log("info", plaintext)
        return
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- catalog


_CATALOG: List[Catalog] = []
_CATALOG_LOCK = threading.Lock()


def catalog() -> Catalog:
    """The signature catalog, generated once per session (about half a second)."""
    with _CATALOG_LOCK:
        if not _CATALOG:
            _CATALOG.append(build_catalog())
        return _CATALOG[0]


# --------------------------------------------------------------------------- view facts


def view_key(bv) -> Hashable:
    """Identity of a view in the render registry (file session and view type)."""
    try:
        return ("session", bv.file.session_id, bv.view_type)
    except Exception:
        return ("object", id(bv))


def view_order(bv) -> str:
    try:
        return "be" if bv.endianness == bn.Endianness.BigEndian else "le"
    except Exception:
        return "le"


def image_base(bv) -> int:
    try:
        base = bv.image_base
    except Exception:
        return 0
    return base if isinstance(base, int) and not isinstance(base, bool) and 0 <= base < (1 << 64) else 0


def is_raw(bv) -> bool:
    return getattr(bv, "view_type", "") == "Raw"


def analysis_busy(bv) -> bool:
    """True while auto-analysis is still running (function results may then be incomplete)."""
    try:
        return bv.analysis_state != bn.AnalysisState.IdleState
    except Exception:
        return False


def function_count(bv) -> int:
    """The number of functions (one core call); -1 when it cannot be read."""
    try:
        return len(bv.functions)
    except Exception:
        return -1


def _file_name(bv) -> str:
    raw = str(getattr(getattr(bv, "file", None), "filename", "") or "view")
    return raw.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def file_info(bv, sha256: str) -> Dict[str, Any]:
    arch = getattr(getattr(bv, "arch", None), "name", None)
    try:
        address_size = int(bv.address_size)
    except Exception:
        address_size = 0
    return {"name": _file_name(bv), "sha256": sha256, "view_type": str(getattr(bv, "view_type", "")),
            "arch": str(arch) if arch else None, "image_base": image_base(bv), "endianness": view_order(bv),
            "address_size": address_size}


def mapped_regions(bv) -> List[Region]:
    """The file-backed part of every readable segment (the whole view for a Raw view or a view without segments)."""
    if is_raw(bv):
        return [Region(bv.start, max(0, bv.end - bv.start), "raw", bv.start, "raw")]
    regions = []
    segments = list(getattr(bv, "segments", None) or [])
    for segment in segments:
        if not getattr(segment, "readable", True):
            continue
        length = min(segment.end - segment.start, max(0, int(getattr(segment, "data_length", 0))))
        if length <= 0:
            continue  # zero fill (.bss) is never read
        offset = getattr(segment, "data_offset", None)
        regions.append(Region(segment.start, length, "segment", offset if isinstance(offset, int) else None,
                              f"{segment.start:#x}"))
    if not segments and bv.end > bv.start:
        regions.append(Region(bv.start, bv.end - bv.start, "segment", None, "view"))
    return merge_regions(regions)


def raw_view(bv):
    try:
        return bv.get_view_of_type("Raw")
    except Exception as exc:
        log("debug", f"no Raw view: {exc}")
        return None


def unmapped_regions(bv) -> Tuple[List[Region], Optional[str]]:
    """File ranges that :func:`mapped_regions` does not scan (headers, unloaded sections, the file bytes of segments
    that are not readable, overlays), or a note why there are none."""
    if is_raw(bv):
        return [], None
    raw = raw_view(bv)
    if raw is None:
        return [], "the view has no Raw view, so file bytes outside the segments were not scanned"
    try:
        start, end = int(raw.start), int(raw.end)
    except Exception as exc:
        return [], f"the Raw view could not be read ({exc}), so file bytes outside the segments were not scanned"
    covered = []
    for segment in getattr(bv, "segments", None) or []:
        if not getattr(segment, "readable", True):
            continue  # mapped_regions does not scan it, so its file bytes are searched here
        offset, length = getattr(segment, "data_offset", None), getattr(segment, "data_length", 0)
        if isinstance(offset, int) and isinstance(length, int) and length > 0:
            length = min(length, segment.end - segment.start)  # what mapped_regions scans of it
            if length > 0:
                covered.append((offset, offset + length))
    regions = []
    position = start
    for low, high in sorted(covered):
        if low > position:
            regions.append(Region(position, min(low, end) - position, "unmapped", position, f"file {position:#x}"))
        position = max(position, high)
        if position >= end:
            break
    if position < end:
        regions.append(Region(position, end - position, "unmapped", position, f"file {position:#x}"))
    return [r for r in regions if r.length > 0], None


def reader(view) -> ReadFn:
    """``read(address, length)`` over ``view``; a failing read returns no bytes (the region ends there)."""
    def read(address: int, length: int) -> bytes:
        try:
            data = view.read(address, length)
        except Exception as exc:
            log("debug", f"could not read {length:#x} bytes at {address:#x}: {exc}")
            return b""
        return data if data is not None else b""
    return read


def sha256_of_file(bv, cancelled: Cancelled = None) -> str:
    """SHA-256 of the file (read through the Raw view in 1 MiB chunks); empty when it cannot be read."""
    view = bv if is_raw(bv) else raw_view(bv)
    if view is None:
        return ""
    digest = hashlib.sha256()
    try:
        position, end = int(view.start), int(view.end)
        while position < end:
            if cancelled is not None and cancelled():
                raise ScanCancelled("cancelled while hashing the file")
            data = view.read(position, min(CHUNK, end - position))
            if not data:
                break
            digest.update(data)
            position += len(data)
    except ScanCancelled:
        raise
    except Exception as exc:
        log("debug", f"could not hash the file: {exc}")
        return ""
    return digest.hexdigest()


# --------------------------------------------------------------------------- MLIL facts


def _shift_amount(node) -> Optional[int]:
    right = getattr(node, "right", None)
    if right is not None and getattr(right, "operation", None) == _OP.MLIL_CONST:
        return int(right.constant)
    return None


def _same_variable(shl, shr) -> bool:
    """True when both shifts read the same variable: ``(x << a) | (x >> b)`` is a rotation, ``(hi << a) | (lo >> b)``
    (a funnel shift or bit-field packing) is not."""
    left, right = getattr(shl, "left", None), getattr(shr, "left", None)
    if getattr(left, "operation", None) != _OP.MLIL_VAR or getattr(right, "operation", None) != _OP.MLIL_VAR:
        return False
    return left.src == right.src


def _collect(instr) -> Optional[tuple]:
    """``traverse`` callback: a constant ``("c", value, size, address)`` or an operation ``("o", op, amount, size)``."""
    operation = instr.operation
    if operation in _CONSTANTS:
        return "c", int(instr.constant), int(instr.size), int(instr.address)
    if operation in _SHIFTS:
        amount = _shift_amount(instr)
        return ("o", _SHIFTS[operation], amount, int(instr.size)) if amount is not None else None
    if operation == _OP.MLIL_OR:
        left, right = getattr(instr, "left", None), getattr(instr, "right", None)
        ops = {getattr(left, "operation", None), getattr(right, "operation", None)}
        if ops == {_OP.MLIL_LSL, _OP.MLIL_LSR}:
            shl = left if left.operation == _OP.MLIL_LSL else right
            shr = right if shl is left else left
            a, b = _shift_amount(shl), _shift_amount(shr)
            size = int(instr.size)
            if a is not None and b is not None and a + b == 8 * size and _same_variable(shl, shr):
                return "o", "rol", a, size  # (x << a) | (x >> (bits - a))
    return None


@dataclass
class FactsReport:
    """What :func:`function_facts` skipped (filled in while the generator runs)."""

    scanned: int = 0
    no_mlil: int = 0
    too_large: int = 0
    not_scanned: int = 0
    errors: int = 0
    constants_capped: int = 0  # functions with more distinct constants than the per-function cap
    constants_lost: int = 0
    ops_capped: int = 0  # functions with more distinct rotations and shifts than the per-function cap
    ops_lost: int = 0

    def skipped(self) -> Dict[str, int]:
        return {"functions without MLIL": self.no_mlil, "functions over the MLIL instruction cap": self.too_large,
                "functions not scanned (maxFunctions)": self.not_scanned, "functions that failed": self.errors}

    def limits(self, budget: Budget) -> List[Limit]:
        """The per-function caps that were reached (their evidence was not scored)."""
        found = []
        if self.constants_capped:
            found.append(Limit("constants-per-function", f"{self.constants_capped} functions had more than "
                               f"{budget.constants_per_function} distinct constants; at least {self.constants_lost} "
                               "constants were not scored"))
        if self.ops_capped:
            found.append(Limit("ops-per-function", f"{self.ops_capped} functions had more than "
                               f"{budget.ops_per_function} distinct rotations and shifts; at least {self.ops_lost} "
                               "of them were not scored"))
        return found


def _mlil_length(mlil) -> int:
    """The number of MLIL instructions (``len`` is one core call); -1 when it cannot be read."""
    try:
        size = len(mlil)
    except Exception:
        return -1
    return size if isinstance(size, int) and not isinstance(size, bool) else -1


def function_facts(bv, max_functions: int, budget: Budget, report: FactsReport, cancelled: Cancelled = None,
                   progress: Progress = None) -> Iterator[FunctionFacts]:
    """The MLIL constants and rotation/shift amounts of every function (at most ``max_functions``; 0 = all).

    A function over the instruction cap is skipped by its length before any
    instruction is read, and cancelling is checked every few hundred
    instructions, so one huge (flattened or virtualized) function neither
    costs a full walk nor delays a Cancel.
    """
    try:
        functions = list(bv.functions)
    except Exception as exc:
        log("warn", f"could not list the functions: {exc}")
        return
    if max_functions and len(functions) > max_functions:
        report.not_scanned = len(functions) - max_functions
        functions = functions[:max_functions]
    for index, function in enumerate(functions):
        if cancelled is not None and cancelled():
            raise ScanCancelled("cancelled while reading functions")
        if progress is not None and index % _POLL == 0:
            progress(f"Scoring functions ({index}/{len(functions)})")
        try:
            mlil = function.mlil
        except Exception:
            mlil = None
        if mlil is None:
            report.no_mlil += 1
            continue
        try:
            if _mlil_length(mlil) > budget.mlil_instructions:
                report.too_large += 1  # one core call; none of its instructions is read
                continue
            constants, ops, count = [], [], 0
            for instr in mlil.instructions:
                count += 1
                if count > budget.mlil_instructions:
                    break  # the length was not available: the count is the cap
                if count % _POLL == 0 and cancelled is not None and cancelled():
                    raise ScanCancelled("cancelled while reading functions")
                for item in instr.traverse(_collect):
                    (constants if item[0] == "c" else ops).append(item[1:])
            if count > budget.mlil_instructions:
                report.too_large += 1
                continue
            facts = FunctionFacts.create(function.start, str(function.name), constants, ops,
                                         budget.constants_per_function, budget.ops_per_function)
        except ScanCancelled:
            raise
        except Exception as exc:
            report.errors += 1
            if report.errors <= MAX_LOGGED_ERRORS:
                log("warn", f"could not read the MLIL of {getattr(function, 'start', 0):#x}: {exc}")
            continue
        report.scanned += 1
        if facts.dropped:
            report.constants_capped += 1
            report.constants_lost += facts.dropped
        if facts.ops_dropped:
            report.ops_capped += 1
            report.ops_lost += facts.ops_dropped
        yield facts


def table_refs(bv, tables: Sequence[Tuple[int, int]], budget: Budget,
               cancelled: Cancelled = None,
               capped: Optional[List[int]] = None) -> Dict[int, List[Tuple[int, str]]]:
    """``{table address: [(function start, name), ...]}`` from the code references into each table.

    The addresses of the tables whose references reached ``budget.code_refs``
    (so their function lists may be incomplete) are appended to ``capped``.
    """
    refs: Dict[int, List[Tuple[int, str]]] = {}
    for index, (address, length) in enumerate(tables):
        if cancelled is not None and index % _POLL == 0 and cancelled():
            raise ScanCancelled("cancelled while reading table references")
        try:
            found = []
            seen: Set[int] = set()
            raw = 0
            for ref in bv.get_code_refs(address, max(1, length), max_items=budget.code_refs):
                raw += 1
                if raw == budget.code_refs and capped is not None:
                    capped.append(address)
                function = ref.function
                if function is None or function.start in seen:
                    continue
                seen.add(function.start)
                found.append((int(function.start), str(function.name)))
        except Exception as exc:
            log("debug", f"could not read the references to {address:#x}: {exc}")
            continue
        if found:
            refs[address] = found
    return refs


# --------------------------------------------------------------------------- stored state


def _query(bv, key: str) -> Any:
    try:
        return bv.query_metadata(key)
    except KeyError:
        return None


def read_state(bv, *, warn: bool = True) -> Tuple[Optional[State], bool]:
    """``(state, unreadable)``: the stored state moved to the view's current image base, and whether a state is
    stored that cannot be used (corrupt, written by a newer version, or the database cannot be read).

    Nothing a database holds can make this raise: a stored state that cannot
    be read must never block Scan and Annotate or Remove Annotations.
    """
    try:
        raw = _query(bv, METADATA_KEY)
    except Exception as exc:
        if warn:
            log("warn", f"could not read the stored state: {exc}")
        return None, True
    if raw is None:
        return None, False
    try:
        state = State.from_json(raw)
        return state.rebased((image_base(bv) - state.image_base) & ((1 << 64) - 1)), False
    except ParseError as exc:
        if warn:
            log("warn", f"ignoring the stored state ({METADATA_KEY}): {exc}")
    except Exception as exc:  # defence in depth: the core raises only ParseError on bad input
        if warn:
            log("warn", f"ignoring the stored state ({METADATA_KEY}): {type(exc).__name__}: {exc}")
    return None, True


def load_state(bv, *, warn: bool = True) -> Optional[State]:
    """The stored state, moved to the view's current image base; ``None`` when absent, corrupt or newer."""
    return read_state(bv, warn=warn)[0]


def stored_state_unreadable(bv) -> bool:
    """True when a state is stored that :func:`load_state` cannot use."""
    return read_state(bv, warn=False)[1]


# --------------------------------------------------------------------------- render registry


class _Registry:
    """Per-view render maps (and the image base they were made for): immutable mappings swapped under a lock,
    read without one."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._maps: Mapping[Hashable, Mapping[int, Mapping[Tuple[int, int], str]]] = MappingProxyType({})
        self._bases: Mapping[Hashable, Optional[int]] = MappingProxyType({})
        self._starts: frozenset = frozenset()

    def any(self) -> bool:
        return bool(self._maps)

    def has_start(self, start: int) -> bool:
        """True when some view has labels for a function at ``start`` (one set lookup, no Binary Ninja call)."""
        return start in self._starts

    def get(self, key: Hashable) -> Optional[Mapping[int, Mapping[Tuple[int, int], str]]]:
        return self._maps.get(key)

    def base_of(self, key: Hashable) -> Optional[int]:
        return self._bases.get(key)

    @staticmethod
    def freeze(render: Mapping[int, Mapping[Tuple[int, int], str]]) -> Mapping[int, Mapping[Tuple[int, int], str]]:
        return MappingProxyType({start: MappingProxyType(dict(labels)) for start, labels in render.items() if labels})

    def _swap(self, key: Hashable, frozen, base: Optional[int]) -> None:
        maps, bases = dict(self._maps), dict(self._bases)
        if frozen:
            maps[key], bases[key] = frozen, base
        else:
            maps.pop(key, None)
            bases.pop(key, None)
        starts = frozenset(start for labels in maps.values() for start in labels)
        self._maps, self._bases, self._starts = MappingProxyType(maps), MappingProxyType(bases), starts

    def set(self, key: Hashable, render: Mapping[int, Mapping[Tuple[int, int], str]],
            base: Optional[int] = None) -> None:
        frozen = self.freeze(render)
        with self._lock:
            self._swap(key, frozen, base)

    def setdefault(self, key: Hashable, render: Mapping[int, Mapping[Tuple[int, int], str]],
                   base: Optional[int] = None) -> bool:
        """Publish ``render`` unless labels made for the same image base are published already."""
        frozen = self.freeze(render)
        with self._lock:
            if not frozen or (key in self._maps and self._bases.get(key) == base):
                return False
            self._swap(key, frozen, base)
            return True

    def discard(self, key: Hashable) -> None:
        self.set(key, {})

    def clear(self) -> None:
        with self._lock:
            self._maps, self._bases, self._starts = MappingProxyType({}), MappingProxyType({}), frozenset()


RENDER = _Registry()
_RENDER_ERRORS = [0]


def _render_error(where: str, exc: BaseException) -> None:
    _RENDER_ERRORS[0] += 1
    if _RENDER_ERRORS[0] <= MAX_RENDER_ERRORS:
        log("warn", f"{where} failed: {type(exc).__name__}: {exc}")


def _integer_like(type_obj) -> bool:
    """A 4- or 8-byte integer, or a typedef of one (``DWORD``, ``ULONG``, ``UINT64`` from a type library)."""
    if type_obj.width not in (4, 8):
        return False
    type_class = type_obj.type_class
    if type_class == bn.TypeClass.IntegerTypeClass:
        return True
    return type_class == bn.TypeClass.NamedTypeReferenceClass and \
        getattr(type_obj, "named_type_class", None) == bn.NamedTypeReferenceClass.TypedefNamedTypeClass


def accepts_type(type_obj) -> bool:
    """4- and 8-byte integers (and typedefs of them), and only while some view has labels."""
    try:
        if not RENDER.any():
            return False
        return _integer_like(type_obj)
    except Exception as exc:
        _render_error("checking a constant type", exc)
        return False


def accepts(func, type_obj) -> bool:
    """``is_valid_for_type``: only functions that have labels, and only integer types.

    The renderer is asked about every constant of every function on screen,
    on analysis threads that wait for the Python lock, so a function without
    labels is turned away by one set lookup before any other Binary Ninja call.
    """
    try:
        if not RENDER.any():
            return False
        function = func.source_function
        start = function.start
        if not RENDER.has_start(start):
            return False
        maps = RENDER.get(view_key(function.view))
        if not maps or start not in maps:
            return False
        return _integer_like(type_obj)
    except Exception as exc:
        _render_error("checking a constant type", exc)
        return False


def render_constant(instr, type_obj, value: int, tokens) -> bool:
    """``render_constant``: ``0x5a827999 /* SHA1_K0 */`` for a labelled constant of this function."""
    try:
        if not RENDER.any():
            return False
        width = type_obj.width
        if width not in (4, 8):
            return False
        function = instr.function.source_function
        maps = RENDER.get(view_key(function.view))
        if not maps:
            return False
        labels = maps.get(function.start)
        if not labels:
            return False
        masked = value & ((1 << (8 * width)) - 1)
        label = labels.get((width, masked))
        if label is None:
            return False
        number = bn.InstructionTextToken(bn.InstructionTextTokenType.IntegerToken, f"{masked:#x}", value=value,
                                         size=width)
        comment = bn.InstructionTextToken(bn.InstructionTextTokenType.CommentToken, f" /* {label} */")
        tokens.append(number)
        tokens.append(comment)
        return True
    except Exception as exc:
        _render_error("rendering a constant", exc)
        return False


_RendererBase = getattr(bn, "ConstantRenderer", None)

if _RendererBase is not None:

    class CryptoConstantRenderer(_RendererBase):  # type: ignore[misc, valid-type]
        """Labels recognized cryptographic constants in HLIL and pseudo-C."""

        renderer_name = RENDERER_NAME

        def is_valid_for_type(self, func, type):  # noqa: A002 - Binary Ninja's signature
            return accepts(func, type)

        def render_constant(self, instr, type, val, tokens, settings, precedence):  # noqa: A002
            return render_constant(instr, type, val, tokens)

else:  # pragma: no cover - Binary Ninja builds without constant renderers
    CryptoConstantRenderer = None  # type: ignore[assignment, misc]

_RENDERER: List[object] = []
_RENDERER_FAILED: List[str] = []
_RENDERER_LOCK = threading.Lock()


def register_renderer() -> bool:
    """Register the constant renderer once; False when this Binary Ninja has no renderer API."""
    if _RENDERER:
        return True
    if CryptoConstantRenderer is None:  # pragma: no cover - see above
        log("warn", "this Binary Ninja build has no ConstantRenderer API; constants are not labelled")
        return False
    renderer = CryptoConstantRenderer()
    renderer.register()
    _RENDERER.append(renderer)
    return True


def ensure_renderer() -> bool:
    """Register the renderer the first time labels are published (never before: an unused renderer would still be
    asked about every constant of every binary); a failure is logged once and not retried."""
    with _RENDERER_LOCK:
        if _RENDERER:
            return True
        if _RENDERER_FAILED:
            return False
        try:
            return register_renderer()
        except Exception as exc:
            _RENDERER_FAILED.append(str(exc))
            log("warn", f"constant labels are unavailable: {exc}")
            return False


def _publish(key: Hashable, render: Mapping[int, Mapping[Tuple[int, int], str]], base: Optional[int]) -> None:
    RENDER.set(key, render, base)
    if RENDER.get(key):
        ensure_renderer()


def render_setting(bv=None) -> bool:
    """``renderConstants`` for ``bv``, read like the commands read it (resource scope first); True when unknown."""
    try:
        settings = bn.Settings()
        if not settings.contains(RENDER_SETTING):
            return True
        if bv is not None:
            try:
                return bool(settings.get_bool(RENDER_SETTING, bv))
            except TypeError:  # not a view the settings API accepts as a resource
                pass
        return bool(settings.get_bool(RENDER_SETTING))
    except Exception:
        return True


def on_view_ready(bv) -> None:
    """View event: make the labels stored in a reopened (or rebased) database visible to the renderer.

    Labels already published for the view's current image base are never
    replaced, so the event cannot undo what a command published meanwhile; no
    lock is held while it calls into Binary Ninja.
    """
    try:
        if not render_setting(bv):
            return
        key = view_key(bv)
        base = image_base(bv)
        if RENDER.get(key) is not None and RENDER.base_of(key) == base:
            return
        state = load_state(bv, warn=False)  # moved to the current image base
        if state is not None and state.render and RENDER.setdefault(key, state.render_map(), base):
            ensure_renderer()
    except Exception as exc:
        log("warn", f"could not load the stored constant labels: {exc}")


def sync_labels(bv) -> int:
    """Make the published labels of ``bv`` follow its stored state; returns the number of functions refreshed.

    Undo and Redo change the names, types and (where Binary Ninja records it)
    the stored state, but not the labels this module publishes; every command
    calls this first, so after an Undo the labels follow at the next command.
    """
    try:
        key = view_key(bv)
        state = load_state(bv, warn=False) if render_setting(bv) else None
        render = state.render_map() if state is not None else {}
        old = RENDER.get(key) or {}
        if {start: dict(labels) for start, labels in old.items()} == {s: l for s, l in render.items() if l}:
            return 0
        _publish(key, render, image_base(bv))
        changed = [start for start in set(old) | set(render) if dict(old.get(start, {})) != render.get(start, {})]
        return refresh_functions(bv, changed)
    except Exception as exc:
        log("warn", f"could not update the constant labels: {exc}")
        return 0


def _has_function(bv, start: int) -> bool:
    try:
        return bv.get_function_at(start) is not None
    except Exception:
        return True


def refresh_functions(bv, starts: Sequence[int], limit: int = 256) -> int:
    """Re-analyze up to ``limit`` functions so open views pick up changed labels."""
    return refresh_functions_counted(bv, starts, limit)[0]


def refresh_functions_counted(bv, starts: Sequence[int], limit: int = 256) -> Tuple[int, int]:
    """``(re-analyzed, left)``: like :func:`refresh_functions`, and how many functions the ``limit`` left out.

    The functions left out show their changed labels after their next
    analysis; a warning says how many there are.
    """
    count = 0
    ordered = sorted(set(starts))
    left = 0
    for position, start in enumerate(ordered):
        if count >= limit:
            # Only starts that still hold a function are left out; a start whose lookup fails is counted.
            left = sum(1 for rest in ordered[position:] if _has_function(bv, rest))
            if left:
                log("warn", f"{count_noun(left, 'function was', 'functions were')} not re-rendered (at most "
                            f"{limit} are); they show the changed constant labels after their next analysis")
            break
        try:
            function = bv.get_function_at(start)
            if function is None:
                continue
            function.reanalyze()
            count += 1
        except Exception as exc:
            log("debug", f"could not refresh the function at {start:#x}: {exc}")
    return count, left


# --------------------------------------------------------------------------- applying


@dataclass
class ApplySummary:
    symbols: int = 0
    names_kept: int = 0
    types: int = 0
    types_kept: int = 0
    data_tags: int = 0
    function_tags: int = 0
    tags_capped: int = 0
    tables_capped: int = 0
    functions_capped: int = 0
    labels_capped: int = 0
    comments: int = 0
    render_functions: int = 0
    refreshed: int = 0
    #: Functions with changed labels that were not re-rendered (refresh cap reached).
    refresh_left: int = 0
    errors: int = 0
    report_trimmed: bool = False
    cancelled: bool = False
    reverted: bool = False

    def rows(self) -> List[Tuple[str, str]]:
        rows = [("Tables named", str(self.symbols)), ("Existing names kept", str(self.names_kept)),
                ("Tables typed", str(self.types)), ("User-typed data kept", str(self.types_kept)),
                ("Tables tagged", str(self.data_tags)), ("Functions tagged", str(self.function_tags)),
                ("Tags not added (cap reached)", str(self.tags_capped)),
                ("Tables not annotated (cap reached)", str(self.tables_capped)),
                ("Functions not annotated (cap reached)", str(self.functions_capped)),
                ("Functions without constant labels (label cap reached)", str(self.labels_capped)),
                ("Comments added or updated", str(self.comments)),
                ("Functions with labelled constants", str(self.render_functions)),
                ("Functions re-rendered", str(self.refreshed)),
                ("Functions that show their labels after their next analysis (re-render cap reached)",
                 str(self.refresh_left)),
                (f"Errors (see the log; the first {MAX_LOGGED_ERRORS} are listed)", str(self.errors))]
        if self.report_trimmed:
            rows.append(("Stored report", "shortened to fit the view metadata (export the JSON report for all of it)"))
        return rows


class _UndoState:
    reverted = False


@contextmanager
def _undo_group(bv) -> Iterator[_UndoState]:
    """One undo step; an exception inside reverts every change made in it (where the API allows)."""
    state = _UndoState()
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        try:
            with transaction():
                yield state
        except Exception:
            state.reverted = True
            raise
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield state
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
            state.reverted = True
        else:
            _commit(bv, token)
        raise
    _commit(bv, token)


def _commit(bv, token) -> None:
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


def _union(new: Sequence, old: Sequence, still: Callable[[Any], bool], check: Callable[[], None]) -> Tuple:
    """``new`` (first occurrences, in order), then every distinct ``old`` item that is not in it and ``still`` holds.

    Set lookups keep this linear in the stored lists (up to State's
    MAX_ENTRIES each), ``still`` is asked once per distinct old item, and
    ``check`` (the cancel check) runs every few hundred old items.
    """
    out = list(dict.fromkeys(new))
    seen = set(out)
    for index, item in enumerate(old):
        if index % _POLL == 0:
            check()
        if item not in seen:
            seen.add(item)  # a duplicate in old is neither asked about nor kept twice
            if still(item):
                out.append(item)
    return tuple(out)


@dataclass
class _Applier:
    bv: Any
    summary: ApplySummary
    prior: Applied
    cancelled: Cancelled
    max_tags: int
    max_tables: int = 20_000
    max_functions: int = 20_000
    symbols: List[Tuple[int, str]] = field(default_factory=list)
    data_vars: List[Tuple[int, str]] = field(default_factory=list)
    data_tags: List[int] = field(default_factory=list)
    function_tags: List[int] = field(default_factory=list)
    comments: Dict[int, List[str]] = field(default_factory=dict)
    render: Dict[int, Dict[Tuple[int, int], str]] = field(default_factory=dict)
    tags_used: int = 0
    tables: Set[int] = field(default_factory=set)
    tables_left: Set[int] = field(default_factory=set)
    functions: Set[int] = field(default_factory=set)
    functions_left: Set[int] = field(default_factory=set)
    prior_symbols: frozenset = field(init=False, repr=False)
    prior_data_vars: frozenset = field(init=False, repr=False)

    def __post_init__(self) -> None:
        # Membership tests of every edit: the stored lists may hold up to State's MAX_ENTRIES entries each.
        self.prior_symbols = frozenset(self.prior.symbols)
        self.prior_data_vars = frozenset(self.prior.data_vars)

    def check(self) -> None:
        if self.cancelled is not None and self.cancelled():
            raise ScanCancelled("cancelled while annotating")

    @staticmethod
    def _allow(address: int, taken: Set[int], left: Set[int], cap: int) -> bool:
        if address in taken:
            return True
        if address in left or len(taken) >= cap:
            left.add(address)
            return False
        taken.add(address)
        return True

    def allow_table(self, address: int) -> bool:
        """At most ``max_tables`` tables are named, typed, tagged and commented in one run."""
        return self._allow(address, self.tables, self.tables_left, self.max_tables)

    def allow_function(self, start: int) -> bool:
        """At most ``max_functions`` functions are tagged and get labels in one run."""
        return self._allow(start, self.functions, self.functions_left, self.max_functions)

    def error(self, text: str) -> None:
        self.summary.errors += 1
        if self.summary.errors <= MAX_LOGGED_ERRORS:
            log("warn", text)
        elif self.summary.errors == MAX_LOGGED_ERRORS + 1:
            log("warn", f"more errors follow; only the first {MAX_LOGGED_ERRORS} are logged")

    def name(self, edit: NameTable) -> None:
        name = plain(edit.name, 120).replace(" ", "_")
        try:
            existing = self.bv.get_symbol_at(edit.address)
            if existing is not None:
                if (edit.address, existing.name) not in self.prior_symbols:
                    if existing.name != name:
                        self.summary.names_kept += 1  # the user's (or the loader's) name stays
                    return
                if existing.name in (name, f"{name}_{edit.address:x}"):
                    self.symbols.append((edit.address, existing.name))  # ours from an earlier run, still right
                    return
                # Ours from an earlier run, but the evidence now names the table differently (an ambiguity group
                # that other evidence resolved): rename it like a fresh name.
                self.bv.undefine_user_symbol(existing)
            if self.bv.get_symbols_by_name(name):
                name = f"{name}_{edit.address:x}"  # another copy of the same table
            self.bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, edit.address, name))
            self.symbols.append((edit.address, name))
            self.summary.symbols += 1
        except Exception as exc:
            self.error(f"could not name {edit.address:#x} {name!r}: {exc}")

    def type(self, edit: TypeTable) -> None:
        try:
            type_obj = bn.Type.array(bn.Type.int(edit.width, edit.signed), edit.count)
            text = str(type_obj)
            existing = self.bv.get_data_var_at(edit.address)
            if existing is not None and not getattr(existing, "auto_discovered", True) and \
                    str(existing.type) != text and (edit.address, str(existing.type)) not in self.prior_data_vars:
                self.summary.types_kept += 1  # the user typed this data differently
                return
            self.bv.define_user_data_var(edit.address, type_obj)
            self.data_vars.append((edit.address, text))
            self.summary.types += 1
        except Exception as exc:
            self.error(f"could not type the table at {edit.address:#x}: {exc}")

    def _take_tag(self) -> bool:
        if self.tags_used >= self.max_tags:
            self.summary.tags_capped += 1
            return False
        self.tags_used += 1
        return True

    def tag_data(self, edit: TagData) -> None:
        text = plain(edit.text, 400)
        try:
            ours = [t for t in self.bv.get_tags_at(edit.address, auto=False) if t.type.name == TAG_TYPE]
            if len(ours) == 1 and ours[0].data == text:
                self.data_tags.append(edit.address)
                return
            if not self._take_tag():
                return
            if ours:
                self.bv.remove_user_data_tags_of_type(edit.address, TAG_TYPE)
            self.bv.add_tag(edit.address, TAG_TYPE, text, user=True)
            self.data_tags.append(edit.address)
            self.summary.data_tags += 1
        except Exception as exc:
            self.error(f"could not tag {edit.address:#x}: {exc}")

    def tag_function(self, edit: TagFunction) -> None:
        text = plain(edit.text, 400)
        try:
            function = self.bv.get_function_at(edit.start)
            if function is None:
                return
            ours = list(function.get_function_tags(auto=False, tag_type=TAG_TYPE))
            if len(ours) == 1 and ours[0].data == text:
                self.function_tags.append(edit.start)
                return
            if not self._take_tag():
                return
            if ours:
                function.remove_user_function_tags_of_type(TAG_TYPE)
            function.add_tag(TAG_TYPE, text, None, False)
            self.function_tags.append(edit.start)
            self.summary.function_tags += 1
        except Exception as exc:
            self.error(f"could not tag the function at {edit.start:#x}: {exc}")

    def flush_comments(self) -> None:
        for index, (address, lines) in enumerate(self.comments.items()):
            if index % _POLL == 0:
                self.check()
            try:
                existing = self.bv.get_comment_at(address) or ""
                merged = merge_comment(existing, lines)
                if merged != existing:
                    self.bv.set_comment_at(address, merged)
                    self.summary.comments += 1
            except Exception as exc:
                self.error(f"could not comment {address:#x}: {exc}")

    def applied(self) -> Applied:
        def union(new: Sequence, old: Sequence, still: Callable[[Any], bool]) -> Tuple:
            return _union(new, old, still, self.check)

        def symbol_alive(item: Tuple[int, str]) -> bool:
            symbol = self.bv.get_symbol_at(item[0])
            return symbol is not None and symbol.name == item[1]

        def var_alive(item: Tuple[int, str]) -> bool:
            var = self.bv.get_data_var_at(item[0])
            return var is not None and str(var.type) == item[1]

        return Applied(union(self.symbols, self.prior.symbols, symbol_alive),
                       union(self.data_vars, self.prior.data_vars, var_alive),
                       union(self.data_tags, self.prior.data_tags, lambda _a: True),
                       union(self.function_tags, self.prior.function_tags, lambda _a: True),
                       union(list(self.comments), self.prior.comments, lambda _a: True))


def _ensure_tag_type(bv) -> None:
    if bv.get_tag_type(TAG_TYPE) is None:
        bv.create_tag_type(TAG_TYPE, TAG_ICON)


def _storable(state: State) -> Dict[str, Any]:
    """The JSON of ``state`` after checking that it loads again; a report that would not load is left out, so that
    the names, types and labels (what Remove Annotations needs) are always stored readably."""
    document = state.to_json()
    try:
        State.from_json(document)
        return document
    except ParseError as exc:
        log("warn", f"the report was not stored in the view because it would not load again ({exc})")
    document = State(state.image_base, state.applied, state.render, {}).to_json()
    State.from_json(document)
    return document


def apply_plan(bv, edits: Sequence[Edit], report: Dict[str, Any], *, render: bool = True, budget: Budget = Budget(),
               progress: Progress = None, cancelled: Cancelled = None) -> ApplySummary:
    """Apply ``edits`` and store the state, all in one undo step; publish the constant labels afterwards.

    Existing user symbols and user-typed data are kept, earlier
    ``[crypto-finder]`` comment lines are replaced, tags are not duplicated.
    Cancelling, or an error, reverts every change of the run.
    """
    summary = ApplySummary()
    previous = load_state(bv)
    applier = _Applier(bv, summary, previous.applied if previous is not None else Applied(), cancelled, budget.tags,
                       budget.annotated_tables, budget.annotated_functions)
    undo = _UndoState()
    labels = 0
    try:
        with _undo_group(bv) as undo:
            try:
                _ensure_tag_type(bv)
                for index, edit in enumerate(edits):
                    if index % _POLL == 0:
                        applier.check()
                        if progress is not None:
                            progress(f"Annotating ({index}/{len(edits)})")
                    if isinstance(edit, (NameTable, TypeTable, TagData, Comment)):
                        if not applier.allow_table(edit.address):
                            continue
                    elif isinstance(edit, (TagFunction, RenderMap)):
                        if not applier.allow_function(edit.start):
                            continue
                    if isinstance(edit, NameTable):
                        applier.name(edit)
                    elif isinstance(edit, TypeTable):
                        applier.type(edit)
                    elif isinstance(edit, TagData):
                        applier.tag_data(edit)
                    elif isinstance(edit, TagFunction):
                        applier.tag_function(edit)
                    elif isinstance(edit, Comment):
                        applier.comments.setdefault(edit.address, []).append(edit.text)
                    elif isinstance(edit, RenderMap):
                        if labels + len(edit.entries) > budget.labels:
                            summary.labels_capped += 1
                            continue
                        labels += len(edit.entries)
                        applier.render[edit.start] = {(w, v): label for v, w, label in edit.entries}
                summary.tables_capped = len(applier.tables_left)
                summary.functions_capped = len(applier.functions_left)
                applier.flush_comments()
                applier.check()
                render_entries = tuple(sorted(
                    (start, tuple(sorted((v, w, label) for (w, v), label in labels.items())))
                    for start, labels in applier.render.items())) if render else ()
                state = State(image_base(bv), applier.applied(), render_entries, report).bounded()
                summary.report_trimmed = "truncated" in state.report
                bv.store_metadata(METADATA_KEY, _storable(state))
            except ScanCancelled:
                summary.cancelled = True
                raise
    except ScanCancelled:
        summary.reverted = undo.reverted
        log("warn", "cancelled while annotating; every change of this run was undone" if summary.reverted else
            "cancelled while annotating; the changes made so far are kept (use Undo to revert them)")
        return summary
    key = view_key(bv)
    old = RENDER.get(key) or {}
    new = applier.render if render else {}
    _publish(key, new, image_base(bv))
    summary.render_functions = len([s for s, labels in new.items() if labels])
    changed = [start for start in set(old) | set(new) if dict(old.get(start, {})) != dict(new.get(start, {}))]
    summary.refreshed, summary.refresh_left = refresh_functions_counted(bv, changed, budget.refresh)
    return summary


@dataclass
class RemoveSummary:
    symbols: int = 0
    types: int = 0
    data_tags: int = 0
    function_tags: int = 0
    comments: int = 0
    state_unreadable: bool = False

    @property
    def total(self) -> int:
        return self.symbols + self.types + self.data_tags + self.function_tags + self.comments


def remove_annotations(bv, *, progress: Progress = None, cancelled: Cancelled = None) -> RemoveSummary:
    """Undo what the plugin added (one undo step): the stored state's names and types, every tag of the
    plugin's tag type, every ``[crypto-finder]`` comment line, the stored state and the constant labels.

    Names and types are removed only where they are still what the plugin set;
    with no readable state, the tag type and the comment prefix are enough.
    """
    state, unreadable = read_state(bv)
    summary = RemoveSummary(state_unreadable=unreadable)

    def check(index: int) -> None:
        if index % _POLL == 0 and cancelled is not None and cancelled():
            raise ScanCancelled("cancelled while removing annotations")

    with _undo_group(bv):
        if state is not None:
            for index, (address, name) in enumerate(state.applied.symbols):
                check(index)
                symbol = bv.get_symbol_at(address)
                if symbol is not None and symbol.name == name:
                    bv.undefine_user_symbol(symbol)
                    summary.symbols += 1
            for index, (address, text) in enumerate(state.applied.data_vars):
                check(index)
                var = bv.get_data_var_at(address)
                if var is not None and str(var.type) == text:
                    bv.undefine_user_data_var(address)
                    summary.types += 1
        tagged: Set[int] = set(state.applied.data_tags) if state is not None else set()
        try:
            tagged |= {address for address, tag in bv.get_tags(auto=False) if tag.type.name == TAG_TYPE}
        except Exception as exc:
            log("debug", f"could not list the tags: {exc}")
        for index, address in enumerate(sorted(tagged)):
            check(index)
            if any(t.type.name == TAG_TYPE for t in bv.get_tags_at(address, auto=False)):
                bv.remove_user_data_tags_of_type(address, TAG_TYPE)
                summary.data_tags += 1
        functions = list(getattr(bv, "functions", None) or [])
        for index, function in enumerate(functions):
            check(index)
            if progress is not None and index % 2048 == 0 and index:
                progress(f"Removing tags ({index}/{len(functions)} functions)")
            if list(function.get_function_tags(auto=False, tag_type=TAG_TYPE)):
                function.remove_user_function_tags_of_type(TAG_TYPE)
                summary.function_tags += 1
        addresses = set(state.applied.comments) if state is not None else set()
        addresses |= {a for a, text in dict(getattr(bv, "address_comments", None) or {}).items()
                      if COMMENT_PREFIX in (text or "")}
        for index, address in enumerate(sorted(addresses)):
            check(index)
            text = bv.get_comment_at(address) or ""
            stripped = strip_comment(text)
            if stripped != text:
                bv.set_comment_at(address, stripped)
                summary.comments += 1
        try:
            bv.remove_metadata(METADATA_KEY)
        except KeyError:
            pass
    key = view_key(bv)
    old = RENDER.get(key) or {}
    RENDER.discard(key)
    refresh_functions(bv, list(old))
    return summary
