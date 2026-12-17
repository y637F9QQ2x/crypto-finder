from __future__ import annotations

import json

import pytest

from crypto_finder.core.families import Level
from crypto_finder.core.options import DEFAULTS, SETTINGS, Budget, ScanOptions, options_from_values
from crypto_finder.core.scan import ScanBudget


def test_schema():
    names = [name for name, _props in SETTINGS]
    assert names == ["scanData", "scanUnmapped", "scanCode", "scanPqc", "minConfidence", "maxFunctions",
                     "renderConstants", "showReport"]
    for name, props in SETTINGS:
        assert {"title", "type", "default", "description"} <= set(props) and json.dumps(dict(props))
        assert DEFAULTS[name] == props["default"]
        with pytest.raises(TypeError):
            props["title"] = "x"  # type: ignore[index]
    assert dict(SETTINGS)["minConfidence"]["enum"] == ("low", "medium", "high")
    assert dict(SETTINGS)["maxFunctions"]["maxValue"] == 10_000_000


def test_defaults():
    options, warnings = options_from_values({})
    assert options == ScanOptions() and warnings == ()
    assert options.min_confidence == Level.MEDIUM and options.max_functions == 0
    assert options.as_dict()["minConfidence"] == "medium" and options.analysis_key() == (True, True, True, True, 0)


def test_valid_values():
    options, warnings = options_from_values({"scanData": False, "minConfidence": " HIGH ", "maxFunctions": 50.0,
                                             "renderConstants": False, "showReport": False})
    assert not warnings and not options.scan_data and options.min_confidence == Level.HIGH
    assert options.max_functions == 50 and not options.render_constants and not options.show_report


@pytest.mark.parametrize("values, fragment", [
    ({"scanData": "yes"}, "scanData must be true or false"),
    ({"scanPqc": 1}, "scanPqc must be true or false"),
    ({"minConfidence": "critical"}, "minConfidence must be low"),
    ({"minConfidence": 3}, "minConfidence must be low"),
    ({"maxFunctions": -1}, "maxFunctions must be a whole number"),
    ({"maxFunctions": 10_000_001}, "maxFunctions must be a whole number"),
    ({"maxFunctions": 1.5}, "maxFunctions must be a whole number"),
    ({"maxFunctions": True}, "maxFunctions must be a whole number"),
    ({"maxFunctions": "10"}, "maxFunctions must be a whole number"),
])
def test_invalid_values_fall_back_with_a_warning(values, fragment):
    options, warnings = options_from_values(values)
    assert options == ScanOptions() and len(warnings) == 1 and fragment in warnings[0]


def test_budget():
    budget = Budget()
    scan = budget.scan()
    assert isinstance(scan, ScanBudget) and scan.window == 1 << 20 and scan.sub_block == 1 << 16
    assert scan.pqc.max_runs == 1024 and budget.total_scan_bytes == 2 << 30 and budget.tags == 10_000
    assert budget.mlil_instructions == 200_000 and budget.refresh == 256 and budget.code_refs == 256
