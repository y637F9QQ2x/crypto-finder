"""Offline stand-in for the parts of the Binary Ninja Python API used by this plugin (tests only).

Signatures follow the real API (checked against Binary Ninja 6.0's Python
sources by ``tests/test_api_conformance.py`` when an installation is present)
so that wrong argument lists fail here as they would in the product.
Module-level lists record what the plugin did; ``reset()`` clears every piece
of shared state between tests.

The binary view keeps its bytes in a bytearray (the virtual image) and can
carry a separate file image, served by ``get_view_of_type("Raw")``.  Undo
transactions snapshot and restore every piece of state the plugin changes, and
``MediumLevelILInstruction.traverse`` yields only the non-``None`` results of
its callback, depth first, like the real one.
"""

from __future__ import annotations

import enum
import json
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

FAKE = True

# --------------------------------------------------------------------------- enums (names and values of the public API)


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8
    VarArgsTypeClass = 9
    ValueTypeClass = 10
    NamedTypeReferenceClass = 11
    WideCharTypeClass = 12
    FragmentTypeClass = 13


class NamedTypeReferenceClass(enum.IntEnum):
    UnknownNamedTypeClass = 0
    TypedefNamedTypeClass = 1
    ClassNamedTypeClass = 2
    StructNamedTypeClass = 3
    UnionNamedTypeClass = 4
    EnumNamedTypeClass = 5


class AnalysisState(enum.IntEnum):
    InitialState = 0
    HoldState = 1
    IdleState = 2
    DiscoveryState = 3
    DisassembleState = 4
    AnalyzeState = 5
    ExtendedAnalyzeState = 6


class InstructionTextTokenType(enum.IntEnum):
    TextToken = 0
    InstructionToken = 1
    OperandSeparatorToken = 2
    RegisterToken = 3
    IntegerToken = 4
    PossibleAddressToken = 5
    StringToken = 17
    KeywordToken = 19
    TypeNameToken = 20
    CommentToken = 29
    BraceToken = 39


class FunctionUpdateType(enum.IntEnum):
    UserFunctionUpdate = 0
    FullAutoFunctionUpdate = 1
    IncrementalAutoFunctionUpdate = 2


class MediumLevelILOperation(enum.IntEnum):
    MLIL_NOP = 0
    MLIL_SET_VAR = 1
    MLIL_LOAD = 6
    MLIL_STORE = 8
    MLIL_VAR = 10
    MLIL_CONST = 17
    MLIL_CONST_DATA = 18
    MLIL_CONST_PTR = 19
    MLIL_ADD = 23
    MLIL_SUB = 25
    MLIL_AND = 27
    MLIL_OR = 28
    MLIL_XOR = 29
    MLIL_LSL = 30
    MLIL_LSR = 31
    MLIL_ASR = 32
    MLIL_ROL = 33
    MLIL_RLC = 34
    MLIL_ROR = 35
    MLIL_RRC = 36
    MLIL_MUL = 37


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}
TASKS: List["BackgroundTask"] = []  # every task created: the real constructor shows it in the status bar at once


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def set_ui(enabled: bool) -> None:
    """Test helper: whether the fake runs with a user interface."""
    STATE["ui"] = bool(enabled)


def reset() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    STATE["ui"] = False
    TASKS.clear()
    PluginCommand.reset()
    Settings.reset()
    ConstantRenderer._registered_renderers = []
    BinaryViewType.finalized_callbacks = []


# --------------------------------------------------------------------------- logging


def _write(level: str, text: Any, logger: str) -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _write("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _write("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _write("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _write("error", text, logger)


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue", "precision",
    "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden", "requiresRestart",
    "uiSelectionAction",
}
_SCOPES = {"SettingsDefaultScope", "SettingsUserScope", "SettingsProjectScope", "SettingsResourceScope"}


def schema_problems(properties: Dict[str, Any]) -> List[str]:
    """Test helper (not part of the real API): everything questionable in a setting schema, unknown properties
    included (the core accepts those silently), so tests can hold the plugin to a stricter standard."""
    problems = [f"unknown property {name!r}" for name in sorted(set(properties) - _ALLOWED_PROPERTIES)]
    for required in ("title", "type", "description"):
        if required not in properties:
            problems.append(f"lacks {required!r}")
    kind = properties.get("type")
    if kind not in _SETTING_TYPES:
        return problems + ["invalid type"]
    default = properties.get("default")
    expected = _SETTING_TYPES[kind]
    if default is not None and (not isinstance(default, expected) or (kind == "number" and isinstance(default, bool))):
        problems.append("default of the wrong type")
    if "enum" in properties and (kind != "string" or default not in properties["enum"]):
        problems.append("invalid enum")
    if "enumDescriptions" in properties and len(properties["enumDescriptions"]) != len(properties.get("enum", ())):
        problems.append("enum descriptions that do not match")
    if not set(properties.get("ignore", ())) <= _SCOPES:
        problems.append("ignores an unknown scope")
    if kind == "number" and isinstance(default, (int, float)) and \
            not properties.get("minValue", default) <= default <= properties.get("maxValue", default):
        problems.append("default out of range")
    return problems


class Settings:
    """Dict-backed settings with the core's return values: a schema the core rejects gives ``False`` (unknown
    properties are accepted, as the core does), and a getter of the wrong type returns a falsy value."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key or key in self._schema:
            return False
        if [p for p in schema_problems(props) if not p.startswith("unknown property")]:
            return False
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        if resource is None:
            return None
        if not isinstance(resource, (BinaryView, Function)):  # as the real getters and setters check
            raise TypeError("Expected resource to be either a BinaryView or a Function.")
        return id(resource)

    _FALSY = {"boolean": False, "number": 0, "string": ""}

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema.get(key)
        if props is None or props["type"] != expected:
            return self._FALSY[expected]  # the core returns a falsy value, it does not raise
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource, "number")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")

    def set_raw(self, key: str, value: Any, resource: Any = None) -> None:
        """Test helper (not part of the real API): store any value, as a corrupted settings file would."""
        self._values[(key, self._resource_id(resource))] = value


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    """Like the real one, constructing a task begins it (it shows in the status bar) until ``finish()``."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]
        TASKS.append(self)

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


def running_tasks() -> List["BackgroundTask"]:
    """Test helper: tasks that were created and not finished (status-bar entries)."""
    return [task for task in TASKS if not task.finished]


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input", (prompt, ext, default_name))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    ok = buttons == MessageBoxButtonSet.OKButtonSet
    default = MessageBoxButtonResult.OKButton if ok else MessageBoxButtonResult.YesButton
    return _answer("show_message_box", (title, text), default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


# --------------------------------------------------------------------------- tokens and constant renderers


@dataclass
class InstructionTextToken:
    type: Any
    text: str
    value: int = 0
    size: int = 0
    operand: int = 0xFFFFFFFF
    context: int = 0
    address: int = 0
    confidence: int = 255
    typeNames: List[str] = field(default_factory=list)
    width: int = 0
    il_expr_index: int = 0xFFFFFFFFFFFFFFFF


class HighLevelILTokenEmitter:
    def __init__(self, handle: Any = None) -> None:
        self.tokens: List[InstructionTextToken] = []

    def append(self, tokens: Union[InstructionTextToken, List[InstructionTextToken]]) -> None:
        if not isinstance(tokens, list):
            tokens = [tokens]
        for token in tokens:
            if not isinstance(token, InstructionTextToken):
                raise TypeError("expected InstructionTextToken")
        self.tokens.extend(tokens)

    @property
    def text(self) -> str:
        return "".join(token.text for token in self.tokens)


class ConstantRenderer:
    _registered_renderers: List["ConstantRenderer"] = []
    renderer_name: Optional[str] = None

    def __init__(self, handle: Any = None) -> None:
        pass

    def register(self) -> None:
        if self.__class__.renderer_name is None:
            raise ValueError("Renderer name is missing")
        ConstantRenderer._registered_renderers.append(self)

    def is_valid_for_type(self, func: Any, type: Any) -> bool:  # noqa: A002 - real signature
        return True

    def render_constant(self, instr: Any, type: Any, val: int, tokens: Any, settings: Any,  # noqa: A002
                        precedence: Any) -> bool:
        return False

    def render_constant_pointer(self, instr: Any, type: Any, val: int, tokens: Any, settings: Any,  # noqa: A002
                                symbol_display: Any, precedence: Any) -> bool:
        return False


# --------------------------------------------------------------------------- core objects


class Architecture:
    def __init__(self, name: str = "x86_64", address_size: int = 8,
                 endianness: Endianness = Endianness.LittleEndian) -> None:
        self.name = name
        self.address_size = address_size
        self.endianness = endianness

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class Type:
    """A type with ``type_class``, ``width`` and the text ``str()`` gives in Binary Ninja."""

    def __init__(self, type_class: TypeClass, width: int, text: str, element: Optional["Type"] = None,
                 count: int = 0, signed: bool = False) -> None:
        self._type_class = type_class
        self._width = width
        self._text = text
        self._element = element
        self._count = count
        self.signed = signed

    @property
    def type_class(self) -> TypeClass:
        return self._type_class

    @property
    def width(self) -> int:
        return self._width

    @property
    def element_type(self) -> Optional["Type"]:
        return self._element

    @property
    def count(self) -> int:
        return self._count

    def immutable_copy(self) -> "Type":
        return self

    @staticmethod
    def array(type: "Type", count: int) -> "Type":  # noqa: A002 - real signature
        if not isinstance(type, Type) or not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise TypeError("Type.array needs a Type and a count")
        return Type(TypeClass.ArrayTypeClass, type.width * count, f"{type._text}[{count:#x}]", type, count)

    @staticmethod
    def char(alternate_name: str = "") -> "Type":
        return IntegerType(1, True, alternate_name or "char")

    @staticmethod
    def int(width: int, sign: bool = True, alternate_name: str = "") -> "Type":
        if width not in (1, 2, 4, 8, 16):
            raise ValueError("unsupported integer width")
        default = "char" if width == 1 and sign else f"{'' if sign else 'u'}int{8 * width}_t"  # as the core names them
        return IntegerType(width, sign, alternate_name or default)

    def __str__(self) -> str:
        return self._text

    def __repr__(self) -> str:
        return f"<type: {self._text}>"


class IntegerType(Type):
    def __init__(self, width: int = 4, signed: bool = False, text: str = "") -> None:
        super().__init__(TypeClass.IntegerTypeClass, width, text or f"{'' if signed else 'u'}int{8 * width}_t",
                         signed=signed)


class EnumerationType(Type):
    def __init__(self, width: int = 4, text: str = "enum") -> None:
        super().__init__(TypeClass.EnumerationTypeClass, width, text)


class NamedTypeReferenceType(Type):
    """A reference to a named type (``DWORD`` from a type library is a typedef reference of width 4)."""

    def __init__(self, named_type_class: NamedTypeReferenceClass, name: str, width: int) -> None:
        super().__init__(TypeClass.NamedTypeReferenceClass, width, name)
        self._named_type_class = named_type_class
        self._name = name

    @classmethod
    def create(cls, named_type_class: NamedTypeReferenceClass, guid: Optional[str], name: Any, alignment: int = 0,
               width: int = 0, platform: Any = None, confidence: int = 255, const: Any = False,
               volatile: Any = False) -> "NamedTypeReferenceType":
        if not isinstance(named_type_class, NamedTypeReferenceClass):
            raise ValueError("named_type_class must be a NamedTypeReferenceClass")
        return cls(named_type_class, str(name), width)

    @property
    def named_type_class(self) -> NamedTypeReferenceClass:
        return self._named_type_class

    @property
    def name(self) -> str:
        return self._name


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Optional[SymbolBinding] = None, namespace: Any = None,
                 ordinal: int = 0, auto: bool = False) -> None:
        self.type = SymbolType(sym_type)
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name if full_name is not None else short_name
        self.raw_name = raw_name if raw_name is not None else self.full_name
        self.binding = binding if binding is not None else SymbolBinding.NoBinding
        self.namespace = namespace
        self.ordinal = ordinal
        self.auto = auto

    @property
    def name(self) -> str:
        return self.raw_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.name!r} @ {self.address:#x}{' (auto)' if self.auto else ''}>"


class Symbol(CoreSymbol):
    def __init__(self, sym_type, addr, short_name, full_name=None, raw_name=None, binding=None, namespace=None,
                 ordinal=0):
        if not isinstance(short_name, str):
            raise TypeError("symbol names are strings")
        super().__init__(sym_type, addr, short_name, full_name, raw_name, binding, namespace, ordinal, auto=False)


def auto_symbol(sym_type: SymbolType, addr: int, name: str) -> CoreSymbol:
    """Test helper: a symbol as analysis or a loader would create it."""
    return CoreSymbol(sym_type, addr, name, auto=True)


class Segment:
    def __init__(self, start: int, length: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable,
                 data_length: Optional[int] = None, data_offset: int = 0) -> None:
        self._start = start
        self._length = length
        self._data_length = length if data_length is None else data_length  # test setup: the file-backed part
        self._data_offset = data_offset
        self.flags = int(flags)

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def data_length(self) -> int:
        return self._data_length

    @property
    def data_offset(self) -> int:
        return self._data_offset

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)

    def __repr__(self) -> str:
        return f"<segment: {self.start:#x}-{self.end:#x}>"


class FileMetadata:
    _next_session = [1]

    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self._session_id = FileMetadata._next_session[0]
        FileMetadata._next_session[0] += 1

    @property
    def session_id(self) -> int:
        return self._session_id


class DataVariable:
    def __init__(self, address: int, type_obj: Type, auto_discovered: bool = False) -> None:
        self.address = address
        self.type = type_obj
        self.auto_discovered = auto_discovered


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self._type = tag_type
        self._data = data

    @property
    def type(self) -> TagType:
        return self._type

    @property
    def data(self) -> str:
        return self._data

    def __repr__(self) -> str:
        return f"<tag {self._type.name}: {self._data}>"


@dataclass
class ReferenceSource:
    function: Optional["Function"]
    arch: Optional[Architecture]
    address: int


# --------------------------------------------------------------------------- IL


class MediumLevelILInstruction:
    """An MLIL expression: ``operands`` are ``(name, value)`` pairs like ``detailed_operands`` without types."""

    def __init__(self, operation: MediumLevelILOperation, operands: Sequence[Tuple[str, Any]] = (), size: int = 4,
                 address: int = 0) -> None:
        self._operation = operation
        self._operands = list(operands)
        self._size = size
        self._address = address
        for name, value in self._operands:
            if name in ("constant", "left", "right", "src", "dest"):
                setattr(self, "_" + name, value)

    @property
    def operation(self) -> MediumLevelILOperation:
        return self._operation

    @property
    def size(self) -> int:
        return self._size

    @property
    def address(self) -> int:
        return self._address

    @property
    def constant(self) -> int:
        if not hasattr(self, "_constant"):
            raise AttributeError("not a constant")
        return self._constant

    @property
    def left(self) -> "MediumLevelILInstruction":
        if not hasattr(self, "_left"):
            raise AttributeError("not a binary operation")
        return self._left

    @property
    def right(self) -> "MediumLevelILInstruction":
        if not hasattr(self, "_right"):
            raise AttributeError("not a binary operation")
        return self._right

    @property
    def src(self) -> Any:
        if not hasattr(self, "_src"):
            raise AttributeError("no source operand")
        return self._src

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [(name, value, type(value).__name__) for name, value in self._operands]

    def traverse(self, cb: Callable[..., Any], *args: Any, **kwargs: Any) -> Iterator[Any]:
        result = cb(self, *args, **kwargs)
        if result is not None:
            yield result
        for _name, op, _kind in self.detailed_operands:
            if isinstance(op, MediumLevelILInstruction):
                yield from op.traverse(cb, *args, **kwargs)
            elif isinstance(op, list) and all(isinstance(i, MediumLevelILInstruction) for i in op):
                for item in op:
                    yield from item.traverse(cb, *args, **kwargs)


class MediumLevelILFunction:
    def __init__(self, instructions: Sequence[MediumLevelILInstruction] = (), source_function: Any = None) -> None:
        self._instructions = list(instructions)
        self.source_function = source_function

    def __len__(self) -> int:
        """The number of instructions (one core call in Binary Ninja: ``BNGetMediumLevelILInstructionCount``)."""
        return len(self._instructions)

    @property
    def instructions(self) -> Iterator[MediumLevelILInstruction]:
        yield from self._instructions

    def traverse(self, cb: Callable[..., Any], *args: Any, **kwargs: Any) -> Iterator[Any]:
        for instr in self.instructions:
            yield from instr.traverse(cb, *args, **kwargs)


def mlil_const(value: int, size: int = 4, address: int = 0, pointer: bool = False) -> MediumLevelILInstruction:
    """Test helper: an ``MLIL_CONST`` (or ``MLIL_CONST_PTR``) expression."""
    op = MediumLevelILOperation.MLIL_CONST_PTR if pointer else MediumLevelILOperation.MLIL_CONST
    return MediumLevelILInstruction(op, [("constant", value)], size, address)


def mlil_binary(op: MediumLevelILOperation, left: MediumLevelILInstruction, right: MediumLevelILInstruction,
                size: int = 4, address: int = 0) -> MediumLevelILInstruction:
    """Test helper: a binary operation."""
    return MediumLevelILInstruction(op, [("left", left), ("right", right)], size, address)


def mlil_var(size: int = 4, name: str = "var") -> MediumLevelILInstruction:
    """Test helper: an ``MLIL_VAR`` reading the variable ``name`` (its ``src``)."""
    return MediumLevelILInstruction(MediumLevelILOperation.MLIL_VAR, [("src", name)], size)


def mlil_set(src: MediumLevelILInstruction, address: int = 0) -> MediumLevelILInstruction:
    """Test helper: ``var = src``."""
    return MediumLevelILInstruction(MediumLevelILOperation.MLIL_SET_VAR, [("dest", "var"), ("src", src)], src.size,
                                    address)


class HighLevelILFunction:
    def __init__(self, source_function: Any = None) -> None:
        self._source_function = source_function

    @property
    def source_function(self) -> Any:
        return self._source_function


class HighLevelILInstruction:
    def __init__(self, function: HighLevelILFunction, address: int = 0) -> None:
        self.function = function
        self.address = address


# --------------------------------------------------------------------------- functions


class Function:
    def __init__(self, view: "BinaryView", start: int, name: Optional[str] = None,
                 mlil: Optional[MediumLevelILFunction] = None, mlil_error: Optional[Exception] = None) -> None:
        self._view = view
        self._start = start
        self._name = name
        self._mlil = mlil
        self.mlil_error = mlil_error
        self.tags: List[Tag] = []
        self.reanalyze_count = 0
        self.comments: Dict[int, str] = {}

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        symbol = self._view.get_symbol_at(self._start)
        if symbol is not None:
            return symbol.name
        return self._name if self._name is not None else f"sub_{self._start:x}"

    @property
    def arch(self) -> Architecture:
        return self._view.arch

    @property
    def mlil(self) -> Optional[MediumLevelILFunction]:
        if self.mlil_error is not None:
            raise self.mlil_error
        return self._mlil

    def get_function_tags(self, auto: Optional[bool] = None, tag_type: Optional[str] = None) -> List[Tag]:
        if auto:
            return []
        return [t for t in self.tags if tag_type is None or t.type.name == tag_type]

    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Optional[Architecture] = None) -> None:
        found = self._view.get_tag_type(tag_type)
        if found is None:
            return
        if addr is not None:
            raise NotImplementedError("address tags are not modelled")
        self.tags.append(Tag(found, data))
        self._view.mutations.append(("function_tag", self._start))

    def remove_user_function_tags_of_type(self, tag_type: str) -> None:
        self.tags = [t for t in self.tags if t.type.name != tag_type]

    def reanalyze(self, update_type: FunctionUpdateType = FunctionUpdateType.UserFunctionUpdate) -> None:
        self.reanalyze_count += 1

    def __repr__(self) -> str:
        return f"<func: {self._start:#x}>"


_METADATA_TYPES = (str, bytes, int, float, bool, list, tuple, dict)


def _to_metadata(value: Any, depth: int = 0) -> Any:
    """What ``Metadata(value).value`` gives back: integers as unsigned 64-bit numbers (``Metadata(-5).value`` is
    2**64 - 5), dictionary keys as strings, tuples as lists; ``None`` and other objects cannot be stored."""
    if depth > 64:
        raise ValueError("metadata nests too deeply")
    if value is None or not isinstance(value, _METADATA_TYPES):
        raise ValueError(f"{type(value).__name__} cannot be stored as metadata")
    if isinstance(value, bool) or isinstance(value, (str, bytes, float)):
        return value
    if isinstance(value, int):
        if not -(1 << 63) <= value < (1 << 64):
            raise ValueError("integer metadata must fit in 64 bits")
        return value & ((1 << 64) - 1)
    if isinstance(value, (list, tuple)):
        return [_to_metadata(item, depth + 1) for item in value]
    return {str(key): _to_metadata(item, depth + 1) for key, item in value.items()}


# --------------------------------------------------------------------------- binary views


class BinaryView:
    """Bytearray-backed view with the subset of ``BinaryView`` used by the plugin.

    ``data`` is the virtual image from ``start``; ``raw`` (optional) is the file,
    which ``get_view_of_type("Raw")`` serves as a view of type ``Raw``.
    """

    def __init__(self, data: bytes = b"", *, start: int = 0, arch: Optional[Architecture] = None,
                 segments: Optional[Sequence[Segment]] = None, view_type: str = "ELF", filename: str = "sample.bin",
                 raw: Optional[bytes] = None, image_base: Optional[int] = None,
                 file: Optional[FileMetadata] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self.arch = arch if arch is not None else Architecture()
        self._view_type = view_type
        self.file = file if file is not None else FileMetadata(filename)
        self._segments = list(segments) if segments is not None else [Segment(start, len(data))]
        self._image_base = start if image_base is None else image_base
        self._raw = None if raw is None else BinaryView(raw, start=0, arch=self.arch, segments=[], view_type="Raw",
                                                       file=self.file)
        self.raw_error: Optional[Exception] = None
        self.read_error: Optional[Exception] = None
        self.comments: Dict[int, str] = {}
        self._functions: Dict[int, Function] = {}
        self._user_symbols: Dict[int, CoreSymbol] = {}
        self._auto_symbols: Dict[int, CoreSymbol] = {}
        self._metadata: Dict[str, Any] = {}
        self.data_vars: Dict[int, DataVariable] = {}
        self.tag_types: Dict[str, TagType] = {}
        self.data_tags: Dict[int, List[Tag]] = {}
        self.code_refs: List[Tuple[int, int]] = []  # (address in a function, target): test setup
        self.undo_groups = 0
        self.mutations: List[tuple] = []
        self.reads: List[tuple] = []
        self.reverted = 0
        self.metadata_error: Optional[Exception] = None
        self._session: Dict[str, Any] = {}
        self._snapshots: List[tuple] = []
        self.analysis = AnalysisState.IdleState  # test setup: the auto-analysis state

    # -- state snapshots for revert
    def _snapshot(self) -> tuple:
        return (dict(self._user_symbols), dict(self.comments), dict(self.data_vars), dict(self._metadata),
                dict(self.tag_types), {a: list(t) for a, t in self.data_tags.items()},
                {a: list(f.tags) for a, f in self._functions.items()})

    def _restore(self, snap: tuple) -> None:
        (self._user_symbols, self.comments, self.data_vars, self._metadata, self.tag_types, self.data_tags,
         function_tags) = snap
        for addr, func in self._functions.items():
            func.tags = list(function_tags.get(addr, []))
        self.reverted += 1

    @property
    def session_data(self) -> Dict[str, Any]:
        return self._session

    @property
    def view_type(self) -> str:
        return self._view_type

    @property
    def image_base(self) -> int:
        return self._image_base

    @property
    def analysis_state(self) -> AnalysisState:
        return self.analysis

    def rebase_to(self, new_base: int) -> None:
        """Test helper: move the view (and its segments) to another image base."""
        delta = new_base - self._image_base
        self._image_base = new_base
        self._start += delta
        self._segments = [Segment(s.start + delta, s.length, s.flags, s.data_length, s.data_offset)
                          for s in self._segments]

    @property
    def address_comments(self) -> Dict[int, str]:
        return dict(self.comments)

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def address_size(self) -> int:
        return self.arch.address_size

    @property
    def endianness(self) -> Endianness:
        return self.arch.endianness

    def read(self, addr: int, length: int) -> bytes:
        self.reads.append((addr, length))
        if self.read_error is not None:
            raise self.read_error
        lo = max(addr, self._start) - self._start
        hi = min(addr + length, self.end) - self._start
        return bytes(self._data[lo:hi]) if hi > lo and addr >= self._start else b""

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    def get_view_of_type(self, name: str) -> Optional["BinaryView"]:
        if self.raw_error is not None:
            raise self.raw_error
        if name == "Raw":
            return self if self._view_type == "Raw" else self._raw
        return self if name == self._view_type else None

    # -- functions
    @property
    def functions(self) -> List[Function]:
        return [self._functions[a] for a in sorted(self._functions)]

    def add_fake_function(self, start: int, name: Optional[str] = None,
                          mlil: Optional[Sequence[MediumLevelILInstruction]] = None,
                          mlil_error: Optional[Exception] = None) -> Function:
        """Test helper (not part of the real API): a function found by analysis."""
        func = Function(self, start, name, None, mlil_error)
        if mlil is not None:
            func._mlil = MediumLevelILFunction(mlil, func)
        self._functions[start] = func
        return func

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        return self._functions.get(addr)

    def get_code_refs(self, addr: int, length: Optional[int] = None,
                      max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        end = addr + (length or 1)
        found = []
        for source, target in self.code_refs:
            if addr <= target < end:
                function = max((f for a, f in self._functions.items() if a <= source), key=lambda f: f.start,
                               default=None)
                found.append(ReferenceSource(function, self.arch, source))
        yield from found[:max_items] if max_items is not None else found

    # -- symbols
    def define_user_symbol(self, sym: CoreSymbol) -> None:
        if not isinstance(sym, CoreSymbol):
            raise TypeError("define_user_symbol needs a Symbol")
        self._user_symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address))

    def define_auto_symbol(self, sym: CoreSymbol) -> None:
        sym.auto = True
        self._auto_symbols[sym.address] = sym

    def undefine_user_symbol(self, sym: CoreSymbol) -> None:
        self._user_symbols.pop(sym.address, None)
        self.mutations.append(("unsymbol", sym.address))

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        return self._user_symbols.get(addr) or self._auto_symbols.get(addr)

    def get_symbols_by_name(self, name: str, namespace: Any = None,
                            ordered_filter: Optional[List[SymbolType]] = None) -> List[CoreSymbol]:
        found = list(self._user_symbols.values()) + [s for a, s in self._auto_symbols.items()
                                                     if a not in self._user_symbols]
        return [s for s in found if s.name == name]

    # -- data variables
    def define_user_data_var(self, addr: int, var_type: Any, name: Any = None) -> Optional[DataVariable]:
        if not isinstance(var_type, Type):
            raise TypeError("define_user_data_var needs a Type here")
        self.data_vars[addr] = DataVariable(addr, var_type, False)
        self.mutations.append(("data_var", addr))
        return self.data_vars[addr]

    def define_auto_data_var(self, addr: int, var_type: Type) -> None:
        """Test helper: a data variable analysis created."""
        self.data_vars[addr] = DataVariable(addr, var_type, True)

    def undefine_user_data_var(self, addr: int) -> None:
        self.data_vars.pop(addr, None)
        self.mutations.append(("undata_var", addr))

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    # -- tags
    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self.tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self.tag_types.get(name)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:
            return
        self.data_tags.setdefault(addr, []).append(Tag(tag_type, data))
        self.mutations.append(("data_tag", addr))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        return [] if auto else list(self.data_tags.get(addr, []))

    def get_tags(self, auto: Optional[bool] = None) -> List[Tuple[int, Tag]]:
        if auto:
            return []
        return [(addr, tag) for addr in sorted(self.data_tags) for tag in self.data_tags[addr]]

    def remove_user_data_tags_of_type(self, addr: int, tag_type: str) -> None:
        kept = [t for t in self.data_tags.get(addr, []) if t.type.name != tag_type]
        if kept:
            self.data_tags[addr] = kept
        else:
            self.data_tags.pop(addr, None)

    # -- metadata
    def store_metadata(self, key: str, md: Any,
                       flags: Any = MetadataStoreFlag.MetadataStorePersistent
                       | MetadataStoreFlag.MetadataStoreMarksAnalysisChanged,
                       isAuto: Optional[bool] = None) -> None:
        self._metadata[key] = _to_metadata(md)

    def query_metadata(self, key: str) -> Any:
        if self.metadata_error is not None:
            raise self.metadata_error
        if key not in self._metadata:
            raise KeyError(key)
        return self._metadata[key]

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("comment", addr))
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    # -- undo (an exception inside a transaction reverts it, as in Binary Ninja)
    @contextmanager
    def undoable_transaction(self):
        self.undo_groups += 1
        snap = self._snapshot()
        try:
            yield
        except Exception:
            self._restore(snap)
            raise

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self._snapshots.append(self._snapshot())
        return f"undo-{len(self._snapshots)}"

    def commit_undo_actions(self, id: Optional[str] = None) -> None:  # noqa: A002 - real signature
        self.undo_groups += 1
        if self._snapshots:
            self._snapshots.pop()

    def revert_undo_actions(self, id: Optional[str] = None) -> None:  # noqa: A002 - real signature
        if self._snapshots:
            self._restore(self._snapshots.pop())

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))


class BinaryViewType:
    finalized_callbacks: List[Callable[[BinaryView], None]] = []

    @staticmethod
    def add_binaryview_finalized_event(callback: Callable[[BinaryView], None]) -> None:
        BinaryViewType.finalized_callbacks.append(callback)
