"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
MENU = "Crypto Finder"
EXPECTED_COMMANDS = {
    f"{MENU}\\Scan and Annotate": "view",
    f"{MENU}\\Show Report (No Changes)": "view",
    f"{MENU}\\Export JSON Report...": "view",
    f"{MENU}\\Export CycloneDX CBOM...": "view",
    f"{MENU}\\Remove Annotations": "view",
}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(c["action"]) and callable(c["is_valid"]) and c["description"]
               for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.crypto_finder.plugin"]
    assert sys.modules[f"{name}.crypto_finder.bn_adapter"] is plugin.adapter
    assert f"{name}.crypto_finder.core.catalog" in sys.modules  # relative imports resolved inside the package
    settings = bn.Settings()
    for key in ("scanData", "scanUnmapped", "scanCode", "scanPqc", "minConfidence", "maxFunctions",
                "renderConstants", "showReport"):
        assert settings.contains(f"crypto_finder.{key}"), key
    # The renderer costs a Python call per constant on screen: it is registered only once labels exist.
    assert bn.ConstantRenderer._registered_renderers == []
    assert bn.BinaryViewType.finalized_callbacks == [plugin.adapter.on_view_ready]
    plugin.adapter._publish(("view",), {0x1000: {(4, 0x5A827999): "SHA1_K0"}}, 0)
    plugin.adapter._publish(("other",), {0x2000: {(4, 0x5A827999): "SHA1_K0"}}, 0)
    assert len(bn.ConstantRenderer._registered_renderers) == 1
    assert bn.ConstantRenderer._registered_renderers[0].renderer_name == "CryptoFinderConstants"


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.crypto_finder.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)
    assert not bn.ConstantRenderer._registered_renderers and len(bn.BinaryViewType.finalized_callbacks) == 1
    assert plugin.adapter.ensure_renderer() and plugin.adapter.ensure_renderer()
    assert len(bn.ConstantRenderer._registered_renderers) == 1


def test_registration_survives_failing_optional_parts(unload, monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_group", lambda self, group, title: 1 / 0)
    monkeypatch.setattr(bn.BinaryViewType, "add_binaryview_finalized_event", staticmethod(lambda cb: 1 / 0))
    monkeypatch.setattr(bn.ConstantRenderer, "register", lambda self: 1 / 0)
    name = load_entry_point()
    unload.append(name)
    assert {c["name"] for c in bn.PluginCommand.registered} == set(EXPECTED_COMMANDS)
    warnings = " ".join(t for level, t, _g in bn.LOG if level == "warn")
    assert "settings could not be registered" in warnings and "reopened databases" in warnings
    adapter = sys.modules[f"{name}.crypto_finder.plugin"].adapter
    adapter._publish(("view",), {0x1000: {(4, 0x5A827999): "SHA1_K0"}}, 0)  # the first labels: registration fails
    assert not adapter.ensure_renderer() and adapter.RENDER.get(("view",))  # the labels stay; nothing raised
    assert sum("constant labels are unavailable" in t for level, t, _g in bn.LOG if level == "warn") == 1


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.crypto_finder.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.crypto_finder.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) may import the repository's __init__.py as a top-level module
    # without a parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    report = commands[f"{MENU}\\Show Report (No Changes)"]
    view = bn.BinaryView(b"\x90" * 64, start=0x1000)
    assert report["is_valid"](view) is True and report["is_valid"](None) is False
    task = report["action"](view)
    assert task.completed and any("No cryptographic constants or tables were found." in t for _l, t, _g in bn.LOG)
    scan = commands[f"{MENU}\\Scan and Annotate"]
    assert scan["action"](None) is None  # a failing action is logged, not raised
    assert any("scan_command failed" in t for level, t, _g in bn.LOG if level == "error")
