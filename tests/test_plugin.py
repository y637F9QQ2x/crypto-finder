from __future__ import annotations

import dataclasses
import json
import random

import binaryninja as bn
import pytest

import synth
from crypto_finder import bn_adapter as adapter
from crypto_finder import plugin
from crypto_finder.core.catalog import sha_constants
from crypto_finder.core.families import Level

C = sha_constants()
R = bn.SegmentFlag.SegmentReadable


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    plugin._RUNNING.clear()
    plugin._LAST_WARNINGS[0] = ()
    adapter.RENDER.clear()
    yield
    plugin._RUNNING.clear()
    adapter.RENDER.clear()


def crypto_view(catalog):
    rng = random.Random(3)
    image = bytearray(rng.randbytes(0x6000))
    for offset, (name, layout) in ((0x100, ("AES_TE0", "le")), (0x1000, ("SHA256_K", "be")),
                                   (0x2000, ("SHA256_IV", "le"))):
        item = synth.pattern(catalog, name, layout)
        image[offset:offset + item.length] = item.data
    overlay = synth.pattern(catalog, "CRC32_TABLE", "le").data
    raw = bytes(0x200) + bytes(image) + overlay
    view = synth.view(bytes(image), segments=[bn.Segment(0x400000, len(image), R, len(image), 0x200)], raw=raw)
    synth.add_function(view, 0x403000, "sha1_block", [(v, 4) for v in C["SHA1_K"]], [("rol", 5, 4), ("rol", 30, 4)])
    synth.add_function(view, 0x404000, "hash_combine", [(0x9E3779B9, 4)])
    view.add_fake_function(0x405000, "aes_encrypt")
    view.code_refs.append((0x405010, 0x400100))
    return view


def test_options_from_settings_and_invalid_values():
    assert plugin.Options.from_settings() == plugin.ScanOptions()
    settings = bn.Settings()
    settings.set_string("crypto_finder.minConfidence", "high")
    settings.set_integer("crypto_finder.maxFunctions", 10)
    settings.set_bool("crypto_finder.scanPqc", False)
    options = plugin.Options.from_settings()
    assert options.min_confidence == Level.HIGH and options.max_functions == 10 and not options.scan_pqc
    settings.set_raw("crypto_finder.minConfidence", "extreme")
    settings.set_raw("crypto_finder.maxFunctions", -4)
    options = plugin.Options.from_settings()
    assert options.min_confidence == Level.MEDIUM and options.max_functions == 0
    plugin.Options.from_settings()
    warnings = [t for level, t, _g in bn.LOG if level == "warn"]
    assert len(warnings) == 2  # logged once per change, not on every read
    view = synth.view(b"")
    settings.set_bool("crypto_finder.showReport", False, view)
    assert not plugin.Options.from_settings(view).show_report and plugin.Options.from_settings().show_report


def test_options_survive_settings_api_failures(monkeypatch):
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, key, resource=None: 1 / 0)
    assert plugin.Options.from_settings() == plugin.ScanOptions()


def test_settings_registration_failure_is_logged(monkeypatch):
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert sum("could not be registered" in t for _l, t, _g in bn.LOG) == len(plugin.SETTINGS)


def test_scan_and_annotate_headless(catalog):
    view = crypto_view(catalog)
    task = plugin.scan_command(view)
    assert task.completed and task.summary.symbols == 3 and task.summary.errors == 0
    assert view.get_symbol_at(0x400100).name == "AES_TE0" and view.get_symbol_at(0x402000).name == "SHA256_IV"
    assert not bn.REPORTS and any("Crypto Finder: sample.bin" in t for _l, t, _g in bn.LOG)
    assert [t.data for t in view.get_function_at(0x405000).tags] == ["AES (high: uses AES_TE0)"]
    assert not view.get_function_at(0x404000).tags  # the golden-ratio constant alone stays low
    state = view.query_metadata(adapter.METADATA_KEY)
    assert state["report"]["file"]["sha256"] and state["report"]["settings"]["minConfidence"] == "medium"
    assert any(t["region"] == "unmapped" for t in state["report"]["tables"])
    assert task.progress_history[-1].startswith("Crypto Finder")


def test_scan_with_ui_shows_the_markdown_report(catalog):
    bn.set_ui(True)
    view = crypto_view(catalog)
    assert plugin.scan_command(view).completed
    (report,) = bn.REPORTS
    assert report[0] is view and report[1] == "Crypto Finder: sample.bin" and "## Tables" in report[2]
    assert "## Changes" in report[2] and "TEA/XTEA/XXTEA/RC5/RC6" in report[2]


def test_show_report_changes_nothing_and_reuses_the_analysis(catalog):
    view = crypto_view(catalog)
    bn.Settings().set_bool("crypto_finder.showReport", False)
    task = plugin.report_command(view)
    assert task.completed and not view._user_symbols and not view.data_tags and not view.comments
    assert any("Algorithms:" in t for _l, t, _g in bn.LOG)  # forced on for this command
    reads = len(view.reads)
    assert plugin.report_command(view).completed and len(view.reads) == reads  # cached: nothing read again
    assert plugin.scan_command(view).completed and len(view.reads) > reads  # annotations always use a fresh scan
    reads = len(view.reads)
    assert plugin.export_json_command(view) is None and len(view.reads) == reads
    assert plugin.report_command(view).completed and len(view.reads) == reads  # the fresh scan is cached
    bn.Settings().set_bool("crypto_finder.scanPqc", False)
    assert plugin.report_command(view).completed and len(view.reads) > reads  # a scan option changed


def test_the_cache_follows_analysis_state_and_function_count(catalog):
    view = crypto_view(catalog)
    view.analysis = bn.AnalysisState.AnalyzeState
    task = plugin.report_command(view)
    assert "analysis-running" in [limit.name for limit in task.analysis.inventory.limits]
    reads = len(view.reads)
    view.analysis = bn.AnalysisState.IdleState  # analysis finished: the partial result is not reused
    task = plugin.report_command(view)
    assert len(view.reads) > reads and "analysis-running" not in [l.name for l in task.analysis.inventory.limits]
    reads = len(view.reads)
    synth.add_function(view, 0x406000, "late", [(0x5A827999, 4)])  # a function was defined
    assert plugin.report_command(view).completed and len(view.reads) > reads


def test_scan_options_change_what_is_scanned(catalog):
    view = crypto_view(catalog)
    settings = bn.Settings()
    for key in ("scanData", "scanUnmapped", "scanCode"):
        settings.set_bool(f"crypto_finder.{key}", False)
    task = plugin.report_command(view)
    assert task.completed and task.analysis.inventory.empty
    settings.set_bool("crypto_finder.scanUnmapped", True)
    task = plugin.report_command(view)
    assert [t.name for t in task.analysis.inventory.tables] == ["CRC32_TABLE"]
    settings.set_bool("crypto_finder.renderConstants", False)
    settings.set_bool("crypto_finder.scanCode", True)
    settings.set_bool("crypto_finder.scanData", True)
    settings.set_string("crypto_finder.minConfidence", "low")
    assert plugin.scan_command(view).completed and adapter.RENDER.get(adapter.view_key(view)) is None
    assert view.get_function_at(0x404000).tags  # low confidence is annotated too


def test_views_without_a_raw_view_note_it():
    view = bn.BinaryView(bytes(0x100), start=0x1000)
    task = plugin.report_command(view)
    assert task.completed and "unmapped" in [limit.name for limit in task.analysis.inventory.limits]


def test_raw_views_are_annotated(catalog):
    item = synth.pattern(catalog, "BLOWFISH_P", "be")
    view = bn.BinaryView(bytes(64) + item.data + bytes(64), view_type="Raw", segments=[])
    task = plugin.scan_command(view)
    assert task.completed and view.get_symbol_at(64).name == "BLOWFISH_P"


def test_exports_write_the_chosen_file(catalog, tmp_path):
    view = crypto_view(catalog)
    target = tmp_path / "report.json"
    bn.queue_response("get_save_filename_input", str(target))
    assert plugin.export_json_command(view).completed
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["format"] == "crypto-finder-report" and document["file"]["name"] == "sample.bin"
    assert target.read_bytes().endswith(b"}\n") and b"\r" not in target.read_bytes()
    target = tmp_path / "app.cdx.json"
    bn.queue_response("get_save_filename_input", str(target))
    assert plugin.export_cbom_command(view).completed
    bom = json.loads(target.read_text(encoding="utf-8"))
    assert bom["specVersion"] == "1.6" and {c["name"] for c in bom["components"]} >= {"AES", "SHA-1", "SHA-256"}
    prompts = [p for p in bn.PROMPTS if p[0] == "get_save_filename_input"]
    assert prompts[0][1][2] == "sample.bin.crypto-finder.json" and prompts[1][1][2] == "sample.bin.cbom.cdx.json"


def test_exports_refuse_without_a_file_and_report_write_errors(catalog, tmp_path):
    view = crypto_view(catalog)
    assert plugin.export_json_command(view) is None
    assert any("nothing was written" in t for _l, t, _g in bn.LOG)
    bn.queue_response("get_save_filename_input", str(tmp_path))  # a directory cannot be written as a file
    task = plugin.export_cbom_command(view)
    assert task is not None and not task.completed
    assert any("Could not write" in t for level, t, _g in bn.LOG if level == "error")
    with pytest.raises(ValueError):
        plugin.ExportTask(view, "xml", "x")


def test_remove_annotations_command(catalog):
    view = crypto_view(catalog)
    plugin.scan_command(view)
    task = plugin.remove_command(view)
    assert task.completed and task.summary.total and not view._user_symbols and not view.data_tags
    assert any("Removed from sample.bin" in t for _l, t, _g in bn.LOG)
    again = plugin.remove_command(view)
    assert again.completed and any("nothing was removed" in t for _l, t, _g in bn.LOG)
    view.store_metadata(adapter.METADATA_KEY, {"format": "broken"})
    plugin.remove_command(view)
    assert any("could not be read" in t for _l, t, _g in bn.LOG)


def test_remove_asks_first_in_the_ui(catalog):
    bn.set_ui(True)
    view = crypto_view(catalog)
    plugin.scan_command(view)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.remove_command(view) is None and view._user_symbols
    assert plugin.remove_command(view).completed and not view._user_symbols


def test_one_task_per_view(catalog):
    view = crypto_view(catalog)
    plugin._RUNNING.add(plugin._view_key(view))
    assert plugin.scan_command(view) is None
    assert any("already running" in t for level, t, _g in bn.LOG if level == "warn")
    plugin._RUNNING.clear()
    other = crypto_view(catalog)
    assert plugin.scan_command(other).completed and not plugin._RUNNING


def test_cancelled_tasks_change_nothing(catalog):
    view = crypto_view(catalog)
    task = plugin.ScanTask(view, apply=True)
    task.cancel()
    plugin._launch(view, task)
    assert not task.completed and not view._user_symbols and not plugin._RUNNING
    assert any("cancelled" in t for level, t, _g in bn.LOG if level == "warn")


def test_cancel_while_annotating_reverts(catalog, monkeypatch):
    view = crypto_view(catalog)
    task = plugin.ScanTask(view, apply=True)
    analysis = task._analyze()
    monkeypatch.setattr(plugin.ScanTask, "_analyze", lambda self: analysis)
    calls = []
    monkeypatch.setattr(plugin.ScanTask, "_cancelled", lambda self: calls.append(1) or len(calls) > 2)
    task = plugin.ScanTask(view, apply=True)
    task.start()
    assert task.summary.cancelled and task.summary.reverted and not view._user_symbols and not task.completed


def test_failing_tasks_are_logged_and_shown(catalog, monkeypatch):
    bn.set_ui(True)
    view = crypto_view(catalog)
    monkeypatch.setattr(adapter, "mapped_regions", lambda bv: 1 / 0)
    task = plugin.scan_command(view)
    assert not task.completed and not plugin._RUNNING
    assert any("ScanTask failed" in t for level, t, _g in bn.LOG if level == "error")
    assert bn.MESSAGES[-1][1] == "The command failed; the details are in the log."


def test_launch_releases_the_guard_when_start_fails(catalog, monkeypatch):
    view = crypto_view(catalog)
    task = plugin.ScanTask(view, apply=False)
    monkeypatch.setattr(task, "start", lambda: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin._launch(view, task)
    assert not plugin._RUNNING


def test_safe_wrappers():
    bn.set_ui(True)
    assert plugin._safe(plugin.scan_command)(None) is None
    assert any("scan_command failed" in t for level, t, _g in bn.LOG if level == "error")
    assert bn.MESSAGES and plugin._safe_check(lambda bv: 1 / 0)(None) is False
    assert plugin._safe_check(plugin._has_view)(object()) is True


def test_cache_tolerates_views_without_session_data(catalog):
    view = crypto_view(catalog)
    view._session = None  # type: ignore[assignment]
    assert plugin.report_command(view).completed and plugin.cached_analysis(view, plugin.ScanOptions()) is None


def test_cache_write_failures_are_ignored(catalog):
    class Frozen(dict):
        def __setitem__(self, key, value):
            raise RuntimeError("read-only")

    view = crypto_view(catalog)
    view._session = Frozen()
    assert plugin.report_command(view).completed
    assert any("could not cache" in t for _l, t, _g in bn.LOG)


def test_view_key_without_a_session():
    assert plugin._view_key(object())[0] == "object" and plugin._file_name(object()) == "view"


# ---------------------------------------------------------------------------
# Busy views, task lifecycle, caps and labels


def test_a_busy_view_leaves_no_status_bar_task(catalog):
    """Creating a background task shows it in the status bar, so a refused command must not create one."""
    view = crypto_view(catalog)
    plugin._RUNNING.add(plugin._view_key(view))
    for command in (plugin.scan_command, plugin.report_command, plugin.remove_command):
        assert command(view) is None
    bn.queue_response("get_save_filename_input", "out.json")
    assert plugin.export_json_command(view) is None
    assert not bn.TASKS  # nothing was even created
    task = plugin.ScanTask(view, apply=False)
    assert plugin._launch(view, task) is None and task.finished  # an already created task is finished
    plugin._RUNNING.clear()
    assert plugin.scan_command(view).completed and plugin.report_command(view).completed
    assert not bn.running_tasks()


def test_a_task_that_fails_to_start_is_finished(catalog, monkeypatch):
    view = crypto_view(catalog)
    monkeypatch.setattr(plugin.ScanTask, "start", lambda self: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin.scan_command(view)
    assert not plugin._RUNNING and bn.TASKS and not bn.running_tasks()


def test_an_invalid_export_creates_no_task(catalog):
    view = crypto_view(catalog)
    with pytest.raises(ValueError):
        plugin.ExportTask(view, "xml", "x")
    assert not bn.TASKS
    with pytest.raises(ValueError):
        plugin._launch(view, lambda: plugin.ExportTask(view, "xml", "x"))
    assert not plugin._RUNNING and not bn.running_tasks()


def test_the_caps_hold_for_the_whole_run_across_segments(catalog):
    """Many segments with tables: the table cap counts all of them, and its limit is reported once."""
    item = synth.pattern(catalog, "MD5_T", "le")
    chunk = bytes(16) + item.data + bytes(16)
    image = bytearray(0xC000)
    for i in range(12):
        image[i * 0x1000:i * 0x1000 + len(chunk)] = chunk
    segments = [bn.Segment(0x400000 + i * 0x1000, len(chunk), R, len(chunk), 0x10000 + i * 0x2000)
                for i in range(12)]  # gaps between the segments: twelve regions
    view = bn.BinaryView(bytes(image), start=0x400000, segments=segments)
    task = plugin.ScanTask(view, apply=False)
    task.budget = plugin.Budget(total_hits=5)
    plugin._launch(view, task)
    inventory = task.analysis.inventory
    assert len(inventory.tables) == 5 and [l.name for l in inventory.limits].count("table-hits") == 1
    assert inventory.stats["regions"] == 12



def test_the_per_function_caps_are_reported_and_logged(catalog):
    """A function with more constants than the cap gets a limit in the report and a warning in the log."""
    view = synth.view(bytes(64))
    synth.add_function(view, 0x401000, "unrolled", [(0x100000 + i, 4) for i in range(6)])
    task = plugin.ScanTask(view, apply=False)
    task.budget = plugin.Budget(constants_per_function=4)
    plugin._launch(view, task)
    limits = [l for l in task.analysis.inventory.limits if l.name == "constants-per-function"]
    assert len(limits) == 1 and "at least 2 constants were not scored" in limits[0].detail
    assert ("warn", limits[0].detail, "Crypto Finder") in bn.LOG

def test_the_settings_pass_the_strict_schema_check():
    for name, props in plugin.SETTINGS:
        assert bn.schema_problems(dict(props)) == [], name
    assert bn.schema_problems({"title": "t", "type": "boolean", "default": 1, "description": "d", "x": 1}) == [
        "unknown property 'x'", "default of the wrong type"]
    settings = bn.Settings()
    assert settings.register_setting("crypto_finder.extra", '{"title": "t", "type": "boolean", "default": true, '
                                                            '"description": "d", "futureProperty": 1}')
    assert settings.register_setting("crypto_finder.bad", '{"title": "t", "type": "boolean", "default": true, '
                                                          '"description": "d", "ignore": ["Nope"]}') is False
    assert settings.get_integer("crypto_finder.extra") == 0 and settings.get_string("crypto_finder.missing") == ""


def test_commands_bring_the_labels_back_in_step_with_the_stored_state(catalog):
    view = crypto_view(catalog)
    assert plugin.scan_command(view).completed and adapter.RENDER.get(adapter.view_key(view))
    view.remove_metadata(adapter.METADATA_KEY)  # an Undo that took the stored state back
    assert plugin.report_command(view).completed and adapter.RENDER.get(adapter.view_key(view)) is None


def test_labels_switched_on_for_one_view_survive_the_read_only_commands(catalog):
    """renderConstants is off for the user and on for this view: every reader sees it on, so Show Report keeps the
    labels Scan and Annotate published, and a reopened database shows them."""
    view = crypto_view(catalog)
    settings = bn.Settings()
    settings.set_bool("crypto_finder.renderConstants", False)
    settings.set_bool("crypto_finder.renderConstants", True, view)
    key = adapter.view_key(view)
    assert plugin.scan_command(view).completed and adapter.RENDER.get(key)
    labels = {start: dict(entries) for start, entries in adapter.RENDER.get(key).items()}
    assert plugin.report_command(view).completed
    assert {start: dict(entries) for start, entries in adapter.RENDER.get(key).items()} == labels
    adapter.RENDER.clear()  # the database is opened again
    adapter.on_view_ready(view)
    assert {start: dict(entries) for start, entries in adapter.RENDER.get(key).items()} == labels
    other = crypto_view(catalog)  # no value for this view: the user's false applies
    assert plugin.scan_command(other).completed and adapter.RENDER.get(adapter.view_key(other)) is None


def test_tables_in_unreadable_segments_are_reported_with_file_offsets(catalog):
    raw = bytearray(random.Random(5).randbytes(0x3000))
    sbox = synth.pattern(catalog, "AES_SBOX", "u8").data
    raw[0x1100:0x1100 + len(sbox)] = sbox
    segments = [bn.Segment(0x400000, 0x1000, R, 0x1000, 0), bn.Segment(0x401000, 0x1000, 0, 0x1000, 0x1000),
                bn.Segment(0x402000, 0x1000, R, 0x1000, 0x2000)]
    view = bn.BinaryView(bytes(raw), start=0x400000, segments=segments, raw=bytes(raw))
    task = plugin.report_command(view)
    tables = [(t.name, t.region_kind, t.file_offset) for t in task.analysis.inventory.tables]
    assert ("AES_SBOX", "unmapped", 0x1100) in tables


def test_the_options_comment_matches_the_api(catalog, monkeypatch):
    """A getter of the wrong type returns a falsy value in Binary Ninja; one that raises leaves the default."""
    monkeypatch.setattr(bn.Settings, "get_string", lambda self, key, resource=None: 1 / 0)
    assert plugin.Options.from_settings().min_confidence == Level.MEDIUM


# ---------------------------------------------------------------------------
# Message boxes, logging and reference caps


@pytest.mark.parametrize("command", ["export", "remove", "fail"])
def test_message_boxes_wait_until_the_view_is_released(catalog, monkeypatch, tmp_path, command):
    """A modal box opened by a task must not keep other commands on the view refused."""
    bn.set_ui(True)
    view = crypto_view(catalog)
    key = plugin._view_key(view)
    held = []
    real = adapter.show_message

    def record(title, text, **kwargs):
        held.append((text, key in plugin._RUNNING))
        real(title, text, **kwargs)

    monkeypatch.setattr(adapter, "show_message", record)
    if command == "export":
        bn.queue_response("get_save_filename_input", str(tmp_path / "r.json"))
        assert plugin.export_json_command(view).completed
    elif command == "remove":
        assert plugin.remove_command(view).completed
    else:
        monkeypatch.setattr(adapter, "mapped_regions", lambda bv: 1 / 0)
        assert not plugin.scan_command(view).completed
    assert held and all(not busy for _text, busy in held)
    assert not plugin._RUNNING


def test_task_messages_are_logged_but_not_shown_headless(catalog, tmp_path):
    view = crypto_view(catalog)
    bn.queue_response("get_save_filename_input", str(tmp_path / "r.json"))
    task = plugin.export_json_command(view)
    assert task.completed and task.messages == [] and not bn.MESSAGES
    assert any("Wrote the JSON report" in t for _l, t, _g in bn.LOG)


def test_a_failing_message_box_is_logged(catalog, monkeypatch, tmp_path):
    bn.set_ui(True)
    view = crypto_view(catalog)
    monkeypatch.setattr(adapter, "show_message", lambda *a, **k: 1 / 0)
    bn.queue_response("get_save_filename_input", str(tmp_path / "r.json"))
    assert plugin.export_json_command(view).completed and not plugin._RUNNING
    assert any("could not show a message box" in t for level, t, _g in bn.LOG if level == "warn")


@pytest.mark.parametrize("command", ["export", "fail"])
def test_the_task_is_finished_before_a_message_box_is_shown(catalog, monkeypatch, tmp_path, command):
    """A modal box waits for the user; the task must not stay in the status bar until it is closed."""
    bn.set_ui(True)
    view = crypto_view(catalog)
    events = []
    real_finish = bn.BackgroundTask.finish

    def finish(self):
        events.append("finish")
        real_finish(self)

    def show(title, text, **kwargs):
        events.append("box" if not bn.running_tasks() else "box while running")

    monkeypatch.setattr(bn.BackgroundTask, "finish", finish)
    monkeypatch.setattr(adapter, "show_message", show)
    if command == "export":
        bn.queue_response("get_save_filename_input", str(tmp_path / "r.json"))
        assert plugin.export_json_command(view).completed
    else:
        monkeypatch.setattr(adapter, "mapped_regions", lambda bv: 1 / 0)
        assert not plugin.scan_command(view).completed
    assert "box" in events and "box while running" not in events and events.index("finish") < events.index("box")


def test_tables_with_too_many_code_references_are_a_limit(catalog, monkeypatch):
    view = crypto_view(catalog)
    for index in range(8):
        view.code_refs.append((0x405020 + index, 0x400100))
    default = plugin.Budget
    monkeypatch.setattr(plugin, "Budget", lambda: dataclasses.replace(default(), code_refs=4))
    task = plugin.ScanTask(view, apply=False)
    plugin._launch(view, task)
    limits = [limit for limit in task.analysis.inventory.limits if limit.name == "code-refs"]
    assert len(limits) == 1 and limits[0].detail.startswith("1 table has 4 or more code references")
    assert any("code references" in t for level, t, _g in bn.LOG if level == "warn")


def test_cut_location_lists_are_logged(catalog, monkeypatch):
    view = crypto_view(catalog)
    monkeypatch.setattr("crypto_finder.core.inventory.MAX_LOCATIONS", 1)
    view.add_fake_function(0x406000, "aes_decrypt")
    view.code_refs.append((0x406010, 0x400100))
    task = plugin.ScanTask(view, apply=False)
    plugin._launch(view, task)
    aes = next(a for a in task.analysis.inventory.algorithms if a.name == "AES")
    assert aes.locations_total == 3 and [k for k, _l, _c in aes.locations] == ["table"]
    assert any("list only their first" in t for level, t, _g in bn.LOG if level == "warn")
