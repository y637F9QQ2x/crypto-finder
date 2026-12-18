"""Settings schema, validated scan options and the work caps of one run.

Values read from Binary Ninja's settings are validated here: a value of the
wrong type, an unknown choice or a number out of range is replaced by the
default and reported as a warning (the adapter logs each distinct set of
warnings once).
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Tuple

from .families import Level
from .pqc import MAX_HITS, MAX_RUN_ELEMENTS, MAX_WORK, PqcBudget
from .scan import ScanBudget

__all__ = ("DEFAULTS", "SETTINGS", "Budget", "ScanOptions", "options_from_values")

MAX_FUNCTIONS = 10_000_000

#: (name, properties) of every setting; registered as ``crypto_finder.<name>`` by the plugin.
SETTINGS: Tuple[Tuple[str, Mapping[str, Any]], ...] = (
    ("scanData", MappingProxyType({
        "title": "Scan data for tables",
        "type": "boolean",
        "default": True,
        "description": ("Search the file-backed bytes of every segment for S-boxes, T-tables, round constants, "
                        "initial values, CRC tables, curve and group parameters (zero fill is never read)."),
    })),
    ("scanUnmapped", MappingProxyType({
        "title": "Scan unmapped file bytes",
        "type": "boolean",
        "default": True,
        "description": ("Also search the file bytes outside every readable segment (headers, unloaded sections, "
                        "segments that are not readable, overlays) through the Raw view; they are reported with file "
                        "offsets."),
    })),
    ("scanCode", MappingProxyType({
        "title": "Scan function constants",
        "type": "boolean",
        "default": True,
        "description": ("Score every function on its own from the constants and the rotation and shift amounts in "
                        "its MLIL."),
    })),
    ("scanPqc", MappingProxyType({
        "title": "Find ML-KEM and ML-DSA tables",
        "type": "boolean",
        "default": True,
        "description": ("Search for the NTT root tables of ML-KEM (FIPS 203) and ML-DSA (FIPS 204), also when an "
                        "optimized build stores them in another order."),
    })),
    ("minConfidence", MappingProxyType({
        "title": "Minimum confidence to annotate",
        "type": "string",
        "default": "medium",
        "enum": ("low", "medium", "high"),
        "enumDescriptions": (
            "Also annotate single shared constants (more false positives).",
            "Annotate complete or partial tables and functions with several constants of one algorithm.",
            "Annotate only complete tables and functions with many constants or IL fingerprints.",
        ),
        "description": "Evidence below this confidence is only listed in the report.",
    })),
    ("maxFunctions", MappingProxyType({
        "title": "Most functions to scan",
        "type": "number",
        "default": 0,
        "minValue": 0,
        "maxValue": MAX_FUNCTIONS,
        "description": "Score at most this many functions (in address order); 0 scores every function.",
    })),
    ("renderConstants", MappingProxyType({
        "title": "Label constants in pseudo-code",
        "type": "boolean",
        "default": True,
        "description": "Show recognized constants with their names in HLIL and pseudo-C, e.g. 0x5a827999 /* SHA1_K0 */.",
    })),
    ("showReport", MappingProxyType({
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after a scan (headless: write it to the log).",
        "ignore": ("SettingsProjectScope", "SettingsResourceScope"),
    })),
)

DEFAULTS: Mapping[str, Any] = MappingProxyType({name: props["default"] for name, props in SETTINGS})


@dataclass(frozen=True, slots=True)
class ScanOptions:
    scan_data: bool = True
    scan_unmapped: bool = True
    scan_code: bool = True
    scan_pqc: bool = True
    min_confidence: Level = Level.MEDIUM
    max_functions: int = 0
    render_constants: bool = True
    show_report: bool = True

    def analysis_key(self) -> Tuple[bool, bool, bool, bool, int]:
        """The options that change what a scan finds (the report and annotation options do not)."""
        return self.scan_data, self.scan_unmapped, self.scan_code, self.scan_pqc, self.max_functions

    def as_dict(self) -> Dict[str, Any]:
        return {"scanData": self.scan_data, "scanUnmapped": self.scan_unmapped, "scanCode": self.scan_code,
                "scanPqc": self.scan_pqc, "minConfidence": self.min_confidence.label,
                "maxFunctions": self.max_functions, "renderConstants": self.render_constants,
                "showReport": self.show_report}


_FIELDS = (("scanData", "scan_data"), ("scanUnmapped", "scan_unmapped"), ("scanCode", "scan_code"),
           ("scanPqc", "scan_pqc"), ("renderConstants", "render_constants"), ("showReport", "show_report"))


def options_from_values(values: Mapping[str, Any]) -> Tuple[ScanOptions, Tuple[str, ...]]:
    """Options from raw setting values (missing keys take their defaults) and warnings for rejected values."""
    warnings: List[str] = []
    kwargs: Dict[str, Any] = {}
    for key, attribute in _FIELDS:
        if key in values:
            value = values[key]
            if isinstance(value, bool):
                kwargs[attribute] = value
            else:
                warnings.append(f"crypto_finder.{key} must be true or false, not {str(value)[:40]!r}; "
                                f"using {DEFAULTS[key]}")
    if "minConfidence" in values:
        value = values["minConfidence"]
        if isinstance(value, str) and value.strip().lower() in ("low", "medium", "high"):
            kwargs["min_confidence"] = Level.parse(value)
        else:
            warnings.append(f"crypto_finder.minConfidence must be low, medium or high, not {str(value)[:40]!r}; "
                            "using medium")
    if "maxFunctions" in values:
        value = values["maxFunctions"]
        number = value if isinstance(value, int) and not isinstance(value, bool) else None
        if isinstance(value, float) and value.is_integer():
            number = int(value)
        if number is None or not 0 <= number <= MAX_FUNCTIONS:
            warnings.append(f"crypto_finder.maxFunctions must be a whole number from 0 to {MAX_FUNCTIONS}, not "
                            f"{str(value)[:40]!r}; using 0 (every function)")
        else:
            kwargs["max_functions"] = number
    return ScanOptions(**kwargs), tuple(warnings)


@dataclass(frozen=True, slots=True)
class Budget:
    """Every work cap of a run; each one reached is reported as a limit, never as a failure.

    The scan caps hold for the whole run (one ``ScanTally`` is shared by every
    region), and so do the annotation caps.
    """

    window: int = 1 << 20
    sub_block: int = 1 << 16
    hits_per_pattern: int = 256
    total_hits: int = 4096
    finds_per_sub_block: int = 1 << 16
    pqc_runs: int = 1024
    pqc_run_elements: int = MAX_RUN_ELEMENTS
    total_scan_bytes: int = 2 << 30
    mlil_instructions: int = 200_000
    constants_per_function: int = 4096
    ops_per_function: int = 256
    code_refs: int = 256
    refresh: int = 256
    tags: int = 10_000
    finds_per_pattern: int = 256
    pqc_work: int = MAX_WORK
    pqc_hits: int = MAX_HITS
    #: Tables named, typed and commented by one run.
    annotated_tables: int = 20_000
    #: Functions tagged and labelled by one run.
    annotated_functions: int = 20_000
    #: Constant labels of one run, all functions together.
    labels: int = 200_000

    def scan(self) -> ScanBudget:
        return ScanBudget(self.window, self.sub_block, self.hits_per_pattern, self.total_hits,
                          self.finds_per_sub_block, self.finds_per_pattern,
                          PqcBudget(self.pqc_runs, self.pqc_run_elements, self.pqc_work, self.pqc_hits))
