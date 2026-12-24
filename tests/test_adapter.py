from __future__ import annotations

import copy
import hashlib
import random

import binaryninja as bn
import pytest

import synth
from crypto_finder import bn_adapter as adapter
from crypto_finder.core.catalog import sha_constants
from crypto_finder.core.errors import ScanCancelled
from crypto_finder.core.inventory import (Comment, NameTable, RenderMap, TagData, TagFunction, TypeTable,
                                          annotation_plan, build_inventory)
from crypto_finder.core.options import Budget
from crypto_finder.core.report import report_json
from crypto_finder.core.scan import TableHit, scan_region
from crypto_finder.core.state import MAX_ENTRIES, Applied, State

C = sha_constants()
R = bn.SegmentFlag.SegmentReadable


@pytest.fixture(autouse=True)
def _clean_registry():
    adapter.RENDER.clear()
    adapter._RENDER_ERRORS[0] = 0
    adapter._RENDERER_FAILED.clear()
    yield
    adapter.RENDER.clear()
    adapter._RENDERER_FAILED.clear()


def facts_of(view, **kwargs):
    report = adapter.FactsReport()
    found = list(adapter.function_facts(view, kwargs.pop("max_functions", 0), kwargs.pop("budget", Budget()), report,
                                        **kwargs))
    return found, report


# --------------------------------------------------------------------------- logging / UI


def test_logging_messages_and_reports():
    adapter.log("warn", "hello")
    assert bn.LOG[-1] == ("warn", "hello", "Crypto Finder")
    adapter.show_message("T", "x", error=True)
    adapter.show_message("T", "y", warning=True)
    adapter.show_message("T", "z")
    assert [m[3] for m in bn.MESSAGES] == [bn.MessageBoxIcon.ErrorIcon, bn.MessageBoxIcon.WarningIcon,
                                           bn.MessageBoxIcon.InformationIcon]
    view = synth.view(b"\x00" * 16)
    adapter.show_report(view, "T", "# md", "plain text")
    assert bn.LOG[-1][1] == "plain text" and not bn.REPORTS  # headless: the log
    bn.set_ui(True)
    adapter.show_report(view, "T", "# md", "plain")
    adapter.show_report(None, "T", "# md2", "plain")
    assert bn.REPORTS[0][0] is view and bn.REPORTS[1][0] is None


def test_ui_probe_never_raises(monkeypatch):
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False


def test_catalog_is_built_once():
    assert adapter.catalog() is adapter.catalog()


# --------------------------------------------------------------------------- view facts


def test_view_facts():
    view = synth.view(b"\x00" * 16, filename="C:\\samples\\app.exe")
    info = adapter.file_info(view, "ab")
    assert info["name"] == "app.exe" and info["sha256"] == "ab" and info["image_base"] == 0x400000
    assert info["endianness"] == "le" and info["address_size"] == 8 and info["arch"] == "x86_64"
    big = synth.view(b"\x00" * 16, arch=bn.Architecture("ppc", 4, bn.Endianness.BigEndian))
    assert adapter.view_order(big) == "be" and adapter.file_info(big, "")["address_size"] == 4
    assert adapter.view_key(view) == ("session", view.file.session_id, "ELF")
    assert adapter.view_key(object())[0] == "object"
    assert adapter.view_order(object()) == "le" and adapter.image_base(object()) == 0
    weird = synth.view(b"")
    weird._image_base = -5
    assert adapter.image_base(weird) == 0


def test_mapped_regions_skip_zero_fill_and_unreadable_segments():
    data = bytes(0x3000)
    segments = [bn.Segment(0x1000, 0x1000, R, 0x1000, 0x400), bn.Segment(0x2000, 0x1000, R, 0x800, 0x1400),
                bn.Segment(0x3000, 0x1000, R, 0, 0), bn.Segment(0x4000, 0x100, 0, 0x100, 0x2000)]
    view = bn.BinaryView(data, start=0x1000, segments=segments)
    regions = adapter.mapped_regions(view)
    assert [(r.start, r.length, r.file_offset, r.kind) for r in regions] == [(0x1000, 0x1800, 0x400, "segment")]
    bare = bn.BinaryView(b"\x01" * 32, start=0x10, segments=[])
    assert [(r.start, r.length, r.file_offset) for r in adapter.mapped_regions(bare)] == [(0x10, 32, None)]
    raw = bn.BinaryView(b"\x01" * 32, view_type="Raw", segments=[])
    assert [(r.kind, r.length, r.file_offset) for r in adapter.mapped_regions(raw)] == [("raw", 32, 0)]


def test_unmapped_regions_cover_headers_gaps_and_overlays():
    raw = bytes(0x3000)
    segments = [bn.Segment(0x400000, 0x1000, R, 0x800, 0x400), bn.Segment(0x401000, 0x1000, R, 0x400, 0x1000)]
    view = bn.BinaryView(bytes(0x2000), start=0x400000, segments=segments, raw=raw)
    regions, note = adapter.unmapped_regions(view)
    assert note is None
    assert [(r.start, r.length, r.kind, r.file_offset) for r in regions] == [
        (0, 0x400, "unmapped", 0), (0xC00, 0x400, "unmapped", 0xC00), (0x1400, 0x1C00, "unmapped", 0x1400)]
    full = bn.BinaryView(bytes(0x100), start=0, segments=[bn.Segment(0, 0x100, R, 0x100, 0)], raw=bytes(0x100))
    assert adapter.unmapped_regions(full) == ([], None)
    assert adapter.unmapped_regions(bn.BinaryView(b"", view_type="Raw")) == ([], None)
    none = bn.BinaryView(bytes(16))
    regions, note = adapter.unmapped_regions(none)
    assert not regions and "no Raw view" in note
    broken = synth.view(bytes(16))
    broken.raw_error = RuntimeError("gone")
    assert "no Raw view" in adapter.unmapped_regions(broken)[1]


def test_unmapped_regions_tolerate_an_unreadable_raw_view(monkeypatch):
    view = synth.view(bytes(16))
    raw = view.get_view_of_type("Raw")
    monkeypatch.setattr(type(raw), "end", property(lambda self: 1 / 0))
    regions, note = adapter.unmapped_regions(view)
    assert not regions and "could not be read" in note


def test_file_bytes_of_unreadable_segments_are_searched_as_unmapped_bytes(catalog):
    """A packer's section without the read flag: the segment scan skips it, so the file scan must not."""
    raw = bytearray(0x3000)
    sbox = synth.pattern(catalog, "AES_SBOX", "u8").data
    raw[0x1100:0x1100 + len(sbox)] = sbox
    segments = [bn.Segment(0x400000, 0x1000, R, 0x1000, 0), bn.Segment(0x401000, 0x1000, 0, 0x1000, 0x1000),
                bn.Segment(0x402000, 0x1000, R, 0x1000, 0x2000)]
    view = bn.BinaryView(bytes(raw), start=0x400000, segments=segments, raw=bytes(raw))
    assert [(r.start, r.length) for r in adapter.mapped_regions(view)] == [(0x400000, 0x1000), (0x402000, 0x1000)]
    regions, note = adapter.unmapped_regions(view)
    assert note is None
    assert [(r.start, r.length, r.kind, r.file_offset) for r in regions] == [(0x1000, 0x1000, "unmapped", 0x1000)]
    read = adapter.reader(view.get_view_of_type("Raw"))
    hits = [h for region in regions for h in scan_region(region, read, catalog, pqc=False).hits]
    assert [(catalog.patterns[h.pid].name, h.file_offset, h.region_kind) for h in hits] == [
        ("AES_SBOX", 0x1100, "unmapped")]
    # A segment whose file range is longer than the segment: only what the segment scan reads counts as covered.
    long = bn.BinaryView(bytes(0x100), start=0x400000, segments=[bn.Segment(0x400000, 0x100, R, 0x200, 0)],
                         raw=bytes(0x300))
    assert [(r.start, r.length) for r in adapter.unmapped_regions(long)[0]] == [(0x100, 0x200)]


def test_reader_and_hash():
    view = synth.view(b"abc" * 100)
    read = adapter.reader(view)
    assert read(0x400000, 3) == b"abc"
    view.read_error = OSError("boom")
    assert read(0x400000, 3) == b""
    view.read_error = None
    assert adapter.sha256_of_file(view) == hashlib.sha256(b"abc" * 100).hexdigest()
    raw = bn.BinaryView(b"xyz", view_type="Raw", segments=[])
    assert adapter.sha256_of_file(raw) == hashlib.sha256(b"xyz").hexdigest()
    assert adapter.sha256_of_file(bn.BinaryView(b"q")) == ""
    with pytest.raises(ScanCancelled):
        adapter.sha256_of_file(view, lambda: True)
    view.get_view_of_type("Raw").read_error = OSError("no")
    assert adapter.sha256_of_file(view) == ""
    empty = synth.view(b"", raw=b"")
    assert adapter.sha256_of_file(empty) == hashlib.sha256(b"").hexdigest()


# --------------------------------------------------------------------------- MLIL facts


def test_function_facts_collect_constants_and_operations():
    view = synth.view(bytes(64))
    synth.add_function(view, 0x401000, "mix", [(0x5A827999, 4), (0x428A2F98D728AE22, 8)],
                       [("rol", 5, 4), ("ror", 2, 4), ("shl", 4, 4), ("shr", 5, 4), ("asr", 3, 4), ("or_rotate", 7, 4),
                        ("or_rotate", 13, 8)])
    view._functions[0x401000]._mlil._instructions.append(
        bn.mlil_set(bn.mlil_const(0x6ED9EBA1, 4, 0x401100, pointer=True)))
    bad_shift = bn.mlil_binary(bn.MediumLevelILOperation.MLIL_ROL, bn.mlil_var(), bn.mlil_var())
    odd_or = bn.mlil_binary(bn.MediumLevelILOperation.MLIL_OR, bn.mlil_binary(
        bn.MediumLevelILOperation.MLIL_LSL, bn.mlil_var(), bn.mlil_const(3, 1)), bn.mlil_binary(
        bn.MediumLevelILOperation.MLIL_LSR, bn.mlil_var(), bn.mlil_const(3, 1)))
    view._functions[0x401000]._mlil._instructions += [bn.mlil_set(bad_shift), bn.mlil_set(odd_or)]
    (facts,), report = facts_of(view)
    values = {(c.value, c.width) for c in facts.constants}
    assert {(0x5A827999, 4), (0x428A2F98D728AE22, 8), (0x6ED9EBA1, 4)} <= values
    ops = {(o.op, o.amount, o.width) for o in facts.ops}
    assert {("rol", 5, 4), ("rol", 30, 4), ("shl", 4, 4), ("shr", 5, 4), ("shr", 3, 4), ("rol", 7, 4),
            ("rol", 13, 8)} <= ops
    assert facts.name == "mix" and report.scanned == 1


def test_function_facts_skip_and_count():
    view = synth.view(bytes(64))
    view.add_fake_function(0x401000, "no_il")  # mlil is None
    view.add_fake_function(0x402000, "raises", mlil_error=RuntimeError("analysis skipped"))
    synth.add_function(view, 0x403000, "huge", [(i + 0x100000, 4) for i in range(30)])
    synth.add_function(view, 0x404000, "ok", [(0x5A827999, 4)])
    bad = view.add_fake_function(0x405000, "broken", [bn.mlil_set(bn.mlil_const(1, 4))])
    bad._mlil._instructions = [object()]  # not an instruction: its traverse fails
    found, report = facts_of(view, budget=Budget(mlil_instructions=10))
    assert [f.name for f in found] == ["ok"]
    assert (report.no_mlil, report.too_large, report.errors) == (2, 1, 1)
    assert report.skipped()["functions without MLIL"] == 2
    found, report = facts_of(view, max_functions=2)
    assert report.not_scanned == 3 and not found
    progress = []
    facts_of(view, progress=progress.append)
    assert progress and progress[0].startswith("Scoring functions")
    with pytest.raises(ScanCancelled):
        facts_of(view, cancelled=lambda: True)



def test_function_facts_count_the_functions_over_the_per_function_caps():
    """Constants and operations over the per-function caps are counted and become limits, never silent."""
    view = synth.view(bytes(64))
    synth.add_function(view, 0x401000, "big", [(0x100000 + i, 4) for i in range(7)] + [(0x100006, 4)] * 3,
                       [("rol", 1, 4), ("rol", 2, 4), ("rol", 3, 4), ("rol", 3, 4)])
    synth.add_function(view, 0x402000, "wide", [(0x200000 + i, 4) for i in range(5)])
    synth.add_function(view, 0x403000, "small", [(0x5A827999, 4)], [("rol", 5, 4)])
    budget = Budget(constants_per_function=4, ops_per_function=1)
    found, report = facts_of(view, budget=budget)
    # "big" holds 7 distinct immediates plus the shift amounts 1, 2 and 3 (also MLIL constants): 10 distinct
    assert [f.dropped for f in found] == [6, 1, 0] and [f.ops_dropped for f in found] == [2, 0, 0]
    assert (report.constants_capped, report.constants_lost, report.ops_capped, report.ops_lost) == (2, 7, 1, 2)
    limits = report.limits(budget)
    assert [l.name for l in limits] == ["constants-per-function", "ops-per-function"]
    assert "2 functions had more than 4 distinct constants; at least 7 constants" in limits[0].detail
    assert "1 functions had more than 1 distinct rotations and shifts; at least 2" in limits[1].detail
    assert not facts_of(view)[1].limits(Budget())  # under the default caps nothing is lost

class _UnreadMlil(bn.MediumLevelILFunction):
    """MLIL whose instructions must not be read: its length alone puts it over the cap."""

    @property
    def instructions(self):
        raise AssertionError("the instructions of a function over the cap were read")


class _NoLengthMlil(bn.MediumLevelILFunction):
    """MLIL whose length cannot be read: the instruction count is the cap."""

    def __len__(self):
        raise RuntimeError("no instruction count")


def test_a_function_over_the_instruction_cap_is_skipped_by_its_length():
    """A flattened or virtualized function is counted as too large without walking its instructions."""
    view = synth.view(bytes(64))
    huge = view.add_fake_function(0x401000, "flattened")
    huge._mlil = _UnreadMlil(synth.mlil_for([(0x100000 + i, 4) for i in range(11)]), huge)
    counted = view.add_fake_function(0x402000, "uncounted")
    counted._mlil = _NoLengthMlil(synth.mlil_for([(0x200000 + i, 4) for i in range(11)]), counted)
    synth.add_function(view, 0x403000, "ok", [(0x5A827999, 4)])
    found, report = facts_of(view, budget=Budget(mlil_instructions=10))
    assert [f.name for f in found] == ["ok"]
    assert (report.too_large, report.errors, report.scanned) == (2, 0, 1)
    assert len(view.get_function_at(0x403000).mlil) == 1  # the fake models the real one-call length


def test_a_cancel_is_seen_inside_one_large_function(monkeypatch):
    """Cancelling is checked while one function's instructions are walked, not only between functions."""
    view = synth.view(bytes(64))
    synth.add_function(view, 0x401000, "big", [(0x100000 + i, 4) for i in range(5000)])
    visited = []
    collect = adapter._collect
    monkeypatch.setattr(adapter, "_collect", lambda instr: visited.append(1) or collect(instr))
    calls = []
    with pytest.raises(ScanCancelled):
        facts_of(view, cancelled=lambda: calls.append(1) or len(calls) > 1)  # the first check is before the function
    assert 0 < len(visited) < 2 * 5000  # stopped inside the function (two nodes an instruction), not after it
    found, report = facts_of(view, cancelled=lambda: False)
    assert [f.name for f in found] == ["big"] and report.scanned == 1 and len(visited) > 2 * 5000


def test_function_facts_survive_a_broken_function_list(monkeypatch):
    view = synth.view(bytes(8))
    monkeypatch.setattr(type(view), "functions", property(lambda self: 1 / 0))
    assert facts_of(view)[0] == []
    assert any("could not list the functions" in t for _l, t, _g in bn.LOG)


def test_table_refs():
    view = synth.view(bytes(0x100))
    view.add_fake_function(0x401000, "user")
    view.add_fake_function(0x402000, "other")
    view.code_refs += [(0x401010, 0x400010), (0x401020, 0x400020), (0x402004, 0x4000F0), (0x300000, 0x400010)]
    refs = adapter.table_refs(view, [(0x400010, 0x20), (0x4000F0, 4), (0x400080, 4)], Budget())
    assert refs == {0x400010: [(0x401000, "user")], 0x4000F0: [(0x402000, "other")]}
    with pytest.raises(ScanCancelled):
        adapter.table_refs(view, [(0x400010, 4)], Budget(), lambda: True)
    view.get_code_refs = lambda *a, **k: 1 / 0  # type: ignore[method-assign]
    assert adapter.table_refs(view, [(0x400010, 4)], Budget()) == {}


# --------------------------------------------------------------------------- applying


def plan():
    return (NameTable(0x400100, "AES_TE0"), TypeTable(0x400100, 4, 256, False, True),
            TagData(0x400100, "AES_TE0: AES"), Comment(0x400100, "AES_TE0: AES, complete"),
            NameTable(0x400800, "SHA256_K"), TypeTable(0x400800, 1, 256, False, False),
            TagFunction(0x401000, "SHA-1 (high)"), RenderMap(0x401000, ((0x5A827999, 4, "SHA1_K0"),)))


def applied_view():
    view = synth.view(bytes(0x2000))
    view.add_fake_function(0x401000, "sha1")
    return view


def test_apply_plan_in_one_transaction():
    view = applied_view()
    summary = adapter.apply_plan(view, plan(), {"format": "crypto-finder-report"})
    assert (summary.symbols, summary.types, summary.data_tags, summary.function_tags, summary.comments) == (2, 2, 1, 1, 1)
    assert view.undo_groups == 1 and summary.render_functions == 1 and summary.refreshed == 1
    assert str(view.get_data_var_at(0x400100).type) == "uint32_t[0x100]"
    assert str(view.get_data_var_at(0x400800).type) == "uint8_t[0x100]"
    assert view.comments[0x400100] == "[crypto-finder] AES_TE0: AES, complete"
    assert view.get_tag_type("Crypto Finder").icon == adapter.TAG_ICON
    state = adapter.load_state(view)
    assert state.applied.symbols == ((0x400100, "AES_TE0"), (0x400800, "SHA256_K"))
    assert state.render == ((0x401000, ((0x5A827999, 4, "SHA1_K0"),)),)
    assert adapter.RENDER.get(adapter.view_key(view))[0x401000][(4, 0x5A827999)] == "SHA1_K0"
    assert view.get_function_at(0x401000).reanalyze_count == 1
    rows = dict(summary.rows())
    assert rows["Tables named"] == "2" and rows["Functions with labelled constants"] == "1"


def test_rerun_is_idempotent_and_keeps_user_work():
    view = applied_view()
    view.comments[0x400100] = "my note"
    adapter.apply_plan(view, plan(), {})
    adapter.apply_plan(view, plan(), {})
    assert view.comments[0x400100] == "my note\n[crypto-finder] AES_TE0: AES, complete"
    assert len(view.data_tags[0x400100]) == 1 and len(view.get_function_at(0x401000).tags) == 1
    summary = adapter.apply_plan(view, (TagData(0x400100, "new text"),), {})
    assert [t.data for t in view.data_tags[0x400100]] == ["new text"] and summary.data_tags == 1
    state = adapter.load_state(view)
    assert (0x400100, "AES_TE0") in state.applied.symbols  # carried over from the earlier run


def test_existing_names_and_types_are_kept():
    view = applied_view()
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400100, "my_table"))
    view.define_user_data_var(0x400100, bn.Type.array(bn.Type.int(1, False), 4))
    view.define_auto_data_var(0x400800, bn.Type.char())
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400F00, "SHA256_K"))
    summary = adapter.apply_plan(view, plan(), {})
    assert summary.names_kept == 1 and summary.types_kept == 1
    assert view.get_symbol_at(0x400100).name == "my_table"
    assert view.get_symbol_at(0x400800).name == "SHA256_K_400800"  # another copy of the same table
    assert str(view.get_data_var_at(0x400800).type) == "uint8_t[0x100]"  # the auto variable was replaced


def test_apply_reverts_everything_on_cancel_and_on_errors(monkeypatch):
    view = applied_view()
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 1

    summary = adapter.apply_plan(view, plan(), {}, cancelled=cancel)
    assert summary.cancelled and summary.reverted and view.reverted == 1
    assert not view._user_symbols and not view.data_vars and not view.comments and not view.data_tags
    assert adapter.RENDER.get(adapter.view_key(view)) is None
    monkeypatch.setattr(view, "store_metadata", lambda *a, **k: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        adapter.apply_plan(view, plan(), {})
    assert not view._user_symbols and view.reverted == 2


def test_apply_counts_failing_edits_and_caps_tags(monkeypatch):
    view = applied_view()
    monkeypatch.setattr(view, "define_user_symbol", lambda sym: 1 / 0)
    monkeypatch.setattr(view, "define_user_data_var", lambda *a: 1 / 0)
    monkeypatch.setattr(view, "add_tag", lambda *a, **k: 1 / 0)
    monkeypatch.setattr(view, "set_comment_at", lambda *a: 1 / 0)
    monkeypatch.setattr(view.get_function_at(0x401000), "add_tag", lambda *a: 1 / 0)
    edits = plan() + tuple(NameTable(0x400000 + 8 * i, f"T{i}") for i in range(20))
    summary = adapter.apply_plan(view, edits, {})
    assert summary.errors == 27 and summary.symbols == 0
    assert sum("more errors follow" in t for _l, t, _g in bn.LOG) == 1
    capped = applied_view()
    summary = adapter.apply_plan(capped, plan(), {}, budget=Budget(tags=1))
    assert summary.tags_capped == 1 and summary.data_tags == 1 and summary.function_tags == 0
    missing = adapter.apply_plan(applied_view(), (TagFunction(0x999999, "x"),), {})
    assert missing.function_tags == 0 and missing.errors == 0


def test_apply_without_render_and_with_the_old_undo_api(monkeypatch):
    view = applied_view()
    adapter.apply_plan(view, plan(), {}, render=False)
    assert adapter.RENDER.get(adapter.view_key(view)) is None and adapter.load_state(view).render == ()
    old = applied_view()
    monkeypatch.setattr(type(old), "undoable_transaction", None)
    summary = adapter.apply_plan(old, plan(), {})
    assert summary.symbols == 2 and old.undo_groups == 1
    calls = []
    summary = adapter.apply_plan(applied_view_without_transaction(monkeypatch), plan(), {},
                                 cancelled=lambda: calls.append(1) or len(calls) > 1)
    assert summary.cancelled and summary.reverted


def applied_view_without_transaction(monkeypatch):
    view = applied_view()
    monkeypatch.setattr(type(view), "undoable_transaction", None)
    return view


def test_undo_group_without_any_undo_api(monkeypatch):
    view = applied_view()
    for name in ("undoable_transaction", "begin_undo_actions", "revert_undo_actions", "commit_undo_actions"):
        monkeypatch.setattr(type(view), name, None)
    calls = []
    summary = adapter.apply_plan(view, plan(), {}, cancelled=lambda: calls.append(1) or len(calls) > 1)
    assert summary.cancelled and not summary.reverted
    assert any("changes made so far are kept" in t for _l, t, _g in bn.LOG)


# --------------------------------------------------------------------------- stored state


def test_state_load_rebase_and_corruption():
    view = applied_view()
    assert adapter.load_state(view) is None
    adapter.apply_plan(view, plan(), {"tables": [{"address": "0x400100"}]})
    view.rebase_to(0x500000)
    state = adapter.load_state(view)
    assert state.image_base == 0x500000 and state.applied.symbols[0] == (0x500100, "AES_TE0")
    assert state.render[0][0] == 0x501000 and state.report["tables"][0]["address"] == "0x500100"
    view.store_metadata(adapter.METADATA_KEY, {"format": "crypto-finder-state", "version": 99})
    assert adapter.load_state(view) is None and adapter.stored_state_unreadable(view)
    assert any("newer version" in t for _l, t, _g in bn.LOG)
    view.metadata_error = RuntimeError("database locked")
    assert adapter.load_state(view) is None and adapter.stored_state_unreadable(view)
    view.metadata_error = None
    view.remove_metadata(adapter.METADATA_KEY)
    assert not adapter.stored_state_unreadable(view)


# --------------------------------------------------------------------------- renderer


def _instr(view, start):
    return bn.HighLevelILInstruction(bn.HighLevelILFunction(view.get_function_at(start)))


def test_renderer_accepts_only_integer_types_while_labels_exist():
    assert not adapter.accepts_type(bn.Type.int(4))
    adapter.RENDER.set(("k",), {1: {(4, 1): "x"}})
    assert adapter.accepts_type(bn.Type.int(4)) and adapter.accepts_type(bn.Type.int(8, False))
    assert not adapter.accepts_type(bn.Type.int(2)) and not adapter.accepts_type(bn.EnumerationType(4))
    assert not adapter.accepts_type(bn.Type.array(bn.Type.int(4), 2)) and not adapter.accepts_type(object())


def test_render_constant_tokens_and_misses():
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    instr = _instr(view, 0x401000)
    tokens = bn.HighLevelILTokenEmitter()
    assert adapter.render_constant(instr, bn.Type.int(4, True), 0x5A827999 - (1 << 32), tokens)
    assert [t.type for t in tokens.tokens] == [bn.InstructionTextTokenType.IntegerToken,
                                               bn.InstructionTextTokenType.CommentToken]
    assert tokens.tokens[0].text == "0x5a827999" and tokens.tokens[0].size == 4 and tokens.text.endswith("/* SHA1_K0 */")
    misses = bn.HighLevelILTokenEmitter()
    assert not adapter.render_constant(instr, bn.Type.int(4), 0x12345678, misses)
    assert not adapter.render_constant(instr, bn.Type.int(2), 0x7999, misses)
    assert not adapter.render_constant(instr, bn.Type.int(8), 0x5A827999, misses)
    other = view.add_fake_function(0x402000, "other")
    assert not adapter.render_constant(_instr(view, 0x402000), bn.Type.int(4), 0x5A827999, misses)
    assert other and not misses.tokens
    stranger = applied_view()
    stranger.add_fake_function(0x401000, "x")
    assert not adapter.render_constant(_instr(stranger, 0x401000), bn.Type.int(4), 0x5A827999, misses)


def test_render_constant_never_raises_and_logs_three_errors():
    adapter.RENDER.set(("k",), {1: {(4, 1): "x"}})
    for _ in range(5):
        assert not adapter.render_constant(object(), bn.Type.int(4), 1, bn.HighLevelILTokenEmitter())
    assert not adapter.accepts_type(None)
    assert sum("failed" in t for _l, t, _g in bn.LOG) == 3
    adapter.RENDER.clear()
    assert not adapter.render_constant(object(), bn.Type.int(4), 1, None)


def test_renderer_class_and_registration(monkeypatch):
    renderer = adapter.CryptoConstantRenderer()
    assert renderer.renderer_name == "CryptoFinderConstants"
    assert not renderer.is_valid_for_type(None, bn.Type.int(4))
    assert not renderer.render_constant(None, bn.Type.int(4), 1, None, None, 0)
    monkeypatch.setattr(adapter, "_RENDERER", [])
    assert adapter.register_renderer() and adapter.register_renderer()
    assert len(bn.ConstantRenderer._registered_renderers) == 1


def test_view_ready_event_preloads_stored_labels():
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    adapter.RENDER.clear()
    adapter.on_view_ready(view)
    assert adapter.RENDER.get(adapter.view_key(view))[0x401000]
    adapter.RENDER.set(adapter.view_key(view), {0x401000: {(4, 7): "kept"}}, adapter.image_base(view))
    adapter.on_view_ready(view)  # never replaces labels published for the current image base
    assert adapter.RENDER.get(adapter.view_key(view))[0x401000] == {(4, 7): "kept"}
    adapter.RENDER.clear()
    bn.Settings().register_group("crypto_finder", "Crypto Finder")
    bn.Settings().register_setting(adapter.RENDER_SETTING, '{"title": "t", "type": "boolean", "default": false, '
                                                           '"description": "d"}')
    adapter.on_view_ready(view)
    assert adapter.RENDER.get(adapter.view_key(view)) is None
    bn.Settings.reset()
    adapter.on_view_ready(object())  # nothing stored, nothing raised
    assert not adapter.RENDER.any()


def test_view_event_moves_labels_after_a_rebase():
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    key = adapter.view_key(view)
    assert adapter.RENDER.base_of(key) == 0x400000
    view.rebase_to(0x600000)
    adapter.on_view_ready(view)
    assert set(adapter.RENDER.get(key)) == {0x601000} and adapter.RENDER.base_of(key) == 0x600000
    adapter.on_view_ready(view)  # already current: nothing changes
    assert set(adapter.RENDER.get(key)) == {0x601000}


def test_registry_and_refresh_helpers(monkeypatch):
    assert not adapter.RENDER.setdefault("v", {})
    assert adapter.RENDER.setdefault("v", {1: {(4, 2): "a"}}) and not adapter.RENDER.setdefault("v", {1: {(4, 3): "b"}})
    adapter.RENDER.discard("v")
    assert adapter.RENDER.get("v") is None
    view = applied_view()
    view.add_fake_function(0x402000, "b")
    monkeypatch.setattr(view.get_function_at(0x402000), "reanalyze", lambda *a: 1 / 0)
    assert adapter.refresh_functions(view, [0x401000, 0x402000, 0x999, 0x401000], limit=5) == 1
    assert adapter.refresh_functions(view, [0x401000, 0x402000], limit=0) == 0
    monkeypatch.setattr(bn, "Settings", lambda: 1 / 0)
    assert adapter.render_setting() is True


# --------------------------------------------------------------------------- removing


def test_remove_annotations_restores_the_view():
    view = applied_view()
    view.comments[0x400100] = "mine"
    view.add_fake_function(0x402000, "user_tagged")
    adapter.apply_plan(view, plan(), {})
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400800, "renamed_by_user"))
    summary = adapter.remove_annotations(view)
    assert (summary.symbols, summary.types, summary.data_tags, summary.function_tags, summary.comments) == (1, 2, 1, 1, 1)
    assert view.get_symbol_at(0x400800).name == "renamed_by_user"  # the user's name stays
    assert view.get_symbol_at(0x400100) is None and not view.data_vars and not view.data_tags
    assert view.comments == {0x400100: "mine"} and adapter.load_state(view) is None
    assert adapter.RENDER.get(adapter.view_key(view)) is None and summary.total == 6
    assert view.get_function_at(0x401000).reanalyze_count == 2


def test_remove_falls_back_to_tags_and_comment_prefix():
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    view.store_metadata(adapter.METADATA_KEY, {"format": "garbage"})
    summary = adapter.remove_annotations(view, progress=lambda text: None)
    assert summary.state_unreadable and summary.symbols == 0 and summary.data_tags == 1 and summary.comments == 1
    assert view.get_symbol_at(0x400100).name == "AES_TE0"  # names are left alone without a readable state
    with pytest.raises(ScanCancelled):
        adapter.remove_annotations(applied_view(), cancelled=lambda: True)


def test_remove_survives_a_broken_tag_list(monkeypatch):
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    monkeypatch.setattr(view, "get_tags", lambda auto=None: 1 / 0)
    summary = adapter.remove_annotations(view)
    assert summary.data_tags == 1  # the stored state still lists the tag


# ---------------------------------------------------------------------------
# Typedef labels, renderer, stored state and caps


def _dword(width=4, named=None):
    named = bn.NamedTypeReferenceClass.TypedefNamedTypeClass if named is None else named
    return bn.NamedTypeReferenceType.create(named, None, "DWORD", width, width)


def test_typedef_integer_constants_are_labelled():
    """Windows type libraries type state words as DWORD/ULONG: typedef references of an integer width."""
    assert not adapter.accepts_type(_dword())
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    assert adapter.accepts_type(_dword()) and adapter.accepts_type(_dword(8))
    assert not adapter.accepts_type(_dword(2))
    assert not adapter.accepts_type(_dword(named=bn.NamedTypeReferenceClass.StructNamedTypeClass))
    tokens = bn.HighLevelILTokenEmitter()
    assert adapter.render_constant(_instr(view, 0x401000), _dword(), 0x5A827999, tokens)
    assert tokens.text == "0x5a827999 /* SHA1_K0 */"


def test_the_renderer_turns_away_functions_without_labels():
    view = applied_view()
    other = view.add_fake_function(0x402000, "other")
    renderer = adapter.CryptoConstantRenderer()
    labelled = bn.HighLevelILFunction(view.get_function_at(0x401000))
    assert not renderer.is_valid_for_type(labelled, bn.Type.int(4))  # nothing published yet
    adapter.apply_plan(view, plan(), {})
    assert renderer.is_valid_for_type(labelled, bn.Type.int(4)) and renderer.is_valid_for_type(labelled, _dword())
    assert not renderer.is_valid_for_type(labelled, bn.Type.int(2))
    assert not renderer.is_valid_for_type(bn.HighLevelILFunction(other), bn.Type.int(4))
    stranger = applied_view()  # same function start, another view without labels
    assert not renderer.is_valid_for_type(bn.HighLevelILFunction(stranger.get_function_at(0x401000)), bn.Type.int(4))
    assert not adapter.accepts(None, bn.Type.int(4))  # a broken argument is logged, never raised


def _store_state_with(view, change):
    adapter.apply_plan(view, plan(), {"tables": [{"address": "0x400100"}]})
    doc = view.query_metadata(adapter.METADATA_KEY)
    change(doc)
    view.store_metadata(adapter.METADATA_KEY, doc)


@pytest.mark.parametrize("width", [1.0, 4.0, 8.0, float("nan"), float("inf")])
def test_a_float_constant_width_makes_the_state_unreadable_but_nothing_fails(width):
    view = applied_view()
    _store_state_with(view, lambda doc: doc["render"][0][1][0].__setitem__(1, width))
    assert adapter.load_state(view) is None and adapter.stored_state_unreadable(view)
    assert adapter.read_state(view, warn=False) == (None, True)
    summary = adapter.apply_plan(view, plan(), {})  # Scan and Annotate still works and writes a good state
    assert summary.symbols == 0 and adapter.load_state(view) is not None
    _store_state_with(view, lambda doc: doc["render"][0][1][0].__setitem__(1, width))
    removed = adapter.remove_annotations(view)
    assert removed.state_unreadable and removed.data_tags == 1 and removed.comments == 1


def test_a_corrupt_report_address_does_not_block_removal_after_a_rebase():
    view = applied_view()
    _store_state_with(view, lambda doc: doc["report"]["tables"][0].__setitem__("address", "0x" + "f" * 20))
    view.rebase_to(0x500000)
    state, unreadable = adapter.read_state(view)
    assert state is not None and not unreadable and state.applied.symbols[0] == (0x500100, "AES_TE0")
    assert state.report["tables"][0]["address"] == "0x" + "f" * 20
    summary = adapter.remove_annotations(view)
    assert not summary.state_unreadable and not any("could not be read" in t for _l, t, _g in bn.LOG)


def test_the_state_of_a_huge_scan_loads_again(catalog):
    """130,000 tables: more report nodes than loading accepts; the stored state is shortened and loads again."""
    te = synth.pattern(catalog, "AES_TE0", "le")
    hits = [TableHit(0x400000 + 0x400 * i, None, "segment", te.pid, te.length, True) for i in range(130_000)]
    inventory = build_inventory(catalog, hits)
    document = report_json(inventory, {"name": "big"}, {})
    view = synth.view(b"", segments=[])
    summary = adapter.apply_plan(view, annotation_plan(inventory), document)
    assert summary.tables_capped == 130_000 - Budget().annotated_tables and summary.report_trimmed
    assert ("Stored report", "shortened to fit the view metadata (export the JSON report for all of it)") in \
        summary.rows()
    state = adapter.load_state(view)
    assert state is not None and len(state.applied.symbols) == Budget().annotated_tables
    assert state.report["truncated"]["tables"] > 0 and state.report["limits"][-1]["name"] == "report-truncated"


def test_annotation_caps():
    view = applied_view()
    view.add_fake_function(0x402000, "two")
    edits = plan() + (TagFunction(0x402000, "x"), RenderMap(0x402000, ((0x6ED9EBA1, 4, "SHA1_K1"),)))
    summary = adapter.apply_plan(view, edits, {}, budget=Budget(annotated_tables=1, annotated_functions=1))
    assert (summary.symbols, summary.tables_capped, summary.functions_capped) == (1, 1, 1)
    assert view.get_symbol_at(0x400800) is None and not view.get_function_at(0x402000).tags
    summary = adapter.apply_plan(applied_view(), plan(), {}, budget=Budget(labels=0))
    assert summary.labels_capped == 1 and summary.render_functions == 0


def test_a_report_that_would_not_load_is_left_out():
    view = applied_view()
    summary = adapter.apply_plan(view, plan(), {"note": "x" * 5000})
    state = adapter.load_state(view)
    assert summary.symbols == 2 and state is not None and state.report == {} and state.applied.symbols
    assert any("would not load again" in t for _l, t, _g in bn.LOG)


def test_labels_follow_the_stored_state():
    """Undo can take the stored state back; the next command's sync takes the labels with it (and Redo back)."""
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    key = adapter.view_key(view)
    stored = view.query_metadata(adapter.METADATA_KEY)
    assert adapter.sync_labels(view) == 0  # already in step
    view.remove_metadata(adapter.METADATA_KEY)  # as an Undo of the scan would
    assert adapter.sync_labels(view) == 1 and adapter.RENDER.get(key) is None
    view.store_metadata(adapter.METADATA_KEY, stored)  # as a Redo would
    assert adapter.sync_labels(view) == 1 and adapter.RENDER.get(key)[0x401000]
    bn.Settings().register_group("crypto_finder", "Crypto Finder")
    bn.Settings().register_setting(adapter.RENDER_SETTING, '{"title": "t", "type": "boolean", "default": false, '
                                                           '"description": "d"}')
    assert adapter.sync_labels(view) == 1 and adapter.RENDER.get(key) is None  # labels switched off
    assert adapter.sync_labels(object()) == 0


def test_sync_labels_never_raises(monkeypatch):
    monkeypatch.setattr(adapter, "load_state", lambda bv, warn=True: 1 / 0)
    assert adapter.sync_labels(applied_view()) == 0
    assert any("could not update the constant labels" in t for _l, t, _g in bn.LOG)


def test_a_rotation_needs_both_shifts_of_the_same_variable():
    view = synth.view(bytes(64))
    shl = bn.mlil_binary(bn.MediumLevelILOperation.MLIL_LSL, bn.mlil_var(4, "hi"), bn.mlil_const(16, 1))
    shr = bn.mlil_binary(bn.MediumLevelILOperation.MLIL_LSR, bn.mlil_var(4, "lo"), bn.mlil_const(16, 1))
    packed = bn.mlil_binary(bn.MediumLevelILOperation.MLIL_OR, shl, shr)  # (hi << 16) | (lo >> 16)
    load = bn.MediumLevelILInstruction(bn.MediumLevelILOperation.MLIL_LOAD, [("src", bn.mlil_var())])
    loaded = bn.mlil_binary(bn.MediumLevelILOperation.MLIL_OR,
                            bn.mlil_binary(bn.MediumLevelILOperation.MLIL_LSL, load, bn.mlil_const(16, 1)),
                            bn.mlil_binary(bn.MediumLevelILOperation.MLIL_LSR, load, bn.mlil_const(16, 1)))
    view.add_fake_function(0x401000, "pack", [bn.mlil_set(packed), bn.mlil_set(loaded)] +
                           synth.mlil_for((), [("or_rotate", 7, 4)]))
    (facts,), _report = facts_of(view)
    assert [(o.op, o.amount, o.width) for o in facts.ops if o.op == "rol"] == [("rol", 7, 4)]  # shifts stay shifts


def test_renderer_registration_failure_is_logged_once(monkeypatch):
    monkeypatch.setattr(adapter, "_RENDERER", [])
    monkeypatch.setattr(adapter, "_RENDERER_FAILED", [])
    monkeypatch.setattr(bn.ConstantRenderer, "register", lambda self: 1 / 0)
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    adapter.apply_plan(view, plan(), {})
    assert adapter.RENDER.get(adapter.view_key(view)) and not adapter.ensure_renderer()
    assert sum("constant labels are unavailable" in t for _l, t, _g in bn.LOG) == 1


def test_analysis_helpers_tolerate_broken_views():
    view = applied_view()
    assert not adapter.analysis_busy(view) and adapter.function_count(view) == 1
    view.analysis = bn.AnalysisState.AnalyzeState
    assert adapter.analysis_busy(view)
    assert not adapter.analysis_busy(object()) and adapter.function_count(object()) == -1


def test_fuzz_stored_state_loading_never_raises():
    """2,000 mutated stored states: loading, the unreadable check and removal never raise."""
    from test_core_fuzz import _mutate_tree

    rng = random.Random(0x5747)
    view = applied_view()
    adapter.apply_plan(view, plan(), {"tables": [{"address": "0x400100", "name": "AES_TE0"}],
                                      "algorithms": [{"locations": [{"kind": "table", "location": "0x400100"}]}]})
    base = view.query_metadata(adapter.METADATA_KEY)
    for index in range(2000):
        doc = copy.deepcopy(base)
        for _round in range(rng.randint(1, 4)):
            _mutate_tree(rng, doc)
        target = applied_view()
        try:
            target.store_metadata(adapter.METADATA_KEY, doc)
        except ValueError:
            continue  # None and integers over 64 bits cannot be metadata at all
        if index % 3 == 0:
            target.rebase_to(rng.choice((0x500000, 0x1000, 0x400000)))
        state, unreadable = adapter.read_state(target, warn=False)
        assert (state is None) == unreadable and adapter.stored_state_unreadable(target) == unreadable
        if index % 50 == 0:
            adapter.remove_annotations(target)


# ---------------------------------------------------------------------------
# Label setting per view, state merging and renames


def _register_render_setting(default="true"):
    settings = bn.Settings()
    settings.register_group("crypto_finder", "Crypto Finder")
    settings.register_setting(adapter.RENDER_SETTING, '{"title": "t", "type": "boolean", "default": %s, '
                                                      '"description": "d"}' % default)
    return settings


def test_the_label_setting_is_read_for_the_view_like_the_commands_read_it():
    """Resource scope first, as Options.from_settings(bv) reads it; a non-view falls back to the global value."""
    view = applied_view()
    adapter.apply_plan(view, plan(), {})
    adapter.RENDER.clear()
    settings = _register_render_setting()
    settings.set_bool(adapter.RENDER_SETTING, False)
    settings.set_bool(adapter.RENDER_SETTING, True, view)
    assert adapter.render_setting(view) and not adapter.render_setting() and not adapter.render_setting(object())
    adapter.on_view_ready(view)  # a reopened database of a view with labels switched on for it
    key = adapter.view_key(view)
    assert adapter.RENDER.get(key)[0x401000] == {(4, 0x5A827999): "SHA1_K0"}
    assert adapter.sync_labels(view) == 0 and adapter.RENDER.get(key)  # the per-command sync keeps them
    settings.set_bool(adapter.RENDER_SETTING, False, view)
    assert adapter.sync_labels(view) == 1 and adapter.RENDER.get(key) is None


class _Counted:
    """A hashable item that counts its equality tests: a list lookup compares it with every element."""

    compared = [0]

    def __init__(self, value):
        self.value = value

    def __hash__(self):
        return hash(self.value)

    def __eq__(self, other):
        _Counted.compared[0] += 1
        return isinstance(other, _Counted) and other.value == self.value


def test_the_stored_lists_merge_in_linear_work():
    _Counted.compared[0] = 0
    new = [_Counted(i) for i in range(1000)] + [_Counted(5)]  # a duplicate in the new list
    old = [_Counted(i) for i in range(500, 6000)] + [_Counted(5999)]  # overlaps the new list, and a duplicate
    asked, checks = [], []
    merged = adapter._union(new, old, lambda item: asked.append(item.value) or item.value % 2 == 0,
                            lambda: checks.append(1))
    assert [item.value for item in merged] == list(range(1000)) + list(range(1000, 6000, 2))
    assert asked == list(range(1000, 6000))  # once for every distinct old item that is not new, in order
    assert _Counted.compared[0] <= len(new) + len(old)  # hashed lookups, not one test per element of a list
    assert len(checks) == -(-len(old) // adapter._POLL)  # the cancel check runs while the old list is merged

    def stop():
        raise ScanCancelled("cancelled")

    with pytest.raises(ScanCancelled):
        adapter._union(new, old, lambda item: True, stop)


def test_a_long_lived_state_merges_with_a_full_run(monkeypatch):
    """200,000 stored function tags (what loading accepts) and 10,000 new ones (the tag cap) merge in one pass."""
    view = synth.view(b"", segments=[])
    starts = [0x500000 + 16 * i for i in range(10_000)]
    for start in starts:
        view.add_fake_function(start, None)
    others = [0x10000000 + 4 * i for i in range(MAX_ENTRIES - 5_000)]
    stored = tuple(others[:100_000] + starts[::2] + others[100_000:])  # half of the new starts were tagged before
    assert len(stored) == MAX_ENTRIES
    view.store_metadata(adapter.METADATA_KEY,
                        State(adapter.image_base(view), Applied(function_tags=stored)).to_json())
    asked = []
    union = adapter._union

    def counting(new, old, still, check):
        return union(new, old, lambda item: asked.append(item) or still(item), check)

    monkeypatch.setattr(adapter, "_union", counting)
    summary = adapter.apply_plan(view, tuple(TagFunction(start, "x") for start in starts), {})
    assert summary.function_tags == 10_000 and summary.tags_capped == 0
    tags = adapter.load_state(view).applied.function_tags
    assert tags == tuple(starts + others)[:MAX_ENTRIES]  # the new run first, then the stored ones not in it
    assert len(asked) == len(others)  # still() once for each stored tag that the run did not add again


def test_a_table_the_plugin_named_is_renamed_when_the_evidence_changes():
    """Run 1 names an ambiguity group; run 2, with the group resolved, renames the plugin's own symbol."""
    view = applied_view()
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400F00, "SHA256_K"))  # the user's own
    adapter.apply_plan(view, (NameTable(0x400100, "SHA256_BLAKE2S_IV"), NameTable(0x400800, "SHA256_K")), {})
    assert view.get_symbol_at(0x400800).name == "SHA256_K_400800"
    summary = adapter.apply_plan(view, (NameTable(0x400100, "SHA256_IV"), NameTable(0x400800, "SHA256_K")), {})
    assert view.get_symbol_at(0x400100).name == "SHA256_IV" and (summary.symbols, summary.names_kept) == (1, 0)
    assert view.get_symbol_at(0x400800).name == "SHA256_K_400800"  # its suffixed name is still the right one
    assert adapter.load_state(view).applied.symbols == ((0x400100, "SHA256_IV"), (0x400800, "SHA256_K_400800"))
    again = adapter.apply_plan(view, (NameTable(0x400100, "SHA256_IV"), NameTable(0x400800, "SHA256_K")), {})
    assert (again.symbols, again.names_kept) == (0, 0)  # a rerun changes nothing
    removed = adapter.remove_annotations(view)
    assert removed.symbols == 2 and view.get_symbol_at(0x400100) is None and view.get_symbol_at(0x400800) is None
    assert view.get_symbol_at(0x400F00).name == "SHA256_K"
    user = applied_view()
    adapter.apply_plan(user, (NameTable(0x400100, "SHA256_BLAKE2S_IV"),), {})
    user.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400100, "my_iv"))  # the user renamed it
    summary = adapter.apply_plan(user, (NameTable(0x400100, "SHA256_IV"),), {})
    assert user.get_symbol_at(0x400100).name == "my_iv" and (summary.symbols, summary.names_kept) == (0, 1)
    collide = applied_view()
    adapter.apply_plan(collide, (NameTable(0x400100, "SHA256_BLAKE2S_IV"),), {})
    collide.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400200, "SHA256_IV"))  # another copy's name
    adapter.apply_plan(collide, (NameTable(0x400100, "SHA256_IV"),), {})
    assert collide.get_symbol_at(0x400100).name == "SHA256_IV_400100"


# ---------------------------------------------------------------------------
# Reference and re-render caps, counted nouns


def test_table_refs_reports_tables_at_the_reference_cap():
    view = synth.view(bytes(0x100))
    view.add_fake_function(0x401000, "user")
    view.code_refs += [(0x401010 + i, 0x400010) for i in range(4)] + [(0x401000, 0x4000F0)]
    capped = []
    budget = Budget(code_refs=4)
    refs = adapter.table_refs(view, [(0x400010, 4), (0x4000F0, 4)], budget, None, capped)
    assert refs == {0x400010: [(0x401000, "user")], 0x4000F0: [(0x401000, "user")]} and capped == [0x400010]
    assert adapter.table_refs(view, [(0x400010, 4)], budget) == {0x400010: [(0x401000, "user")]}  # no list given


def test_refresh_reports_the_functions_past_the_cap():
    view = applied_view()
    view.add_fake_function(0x402000, "b")
    view.add_fake_function(0x403000, "c")
    assert adapter.refresh_functions_counted(view, [0x403000, 0x401000, 0x402000], limit=2) == (2, 1)
    assert view.get_function_at(0x403000).reanalyze_count == 0
    assert any("1 function was not re-rendered" in t for level, t, _g in bn.LOG if level == "warn")
    assert adapter.refresh_functions_counted(view, [0x401000], limit=2) == (1, 0)


def test_refresh_counts_only_left_out_starts_that_hold_a_function(monkeypatch):
    view = applied_view()
    for start, name in ((0x402000, "b"), (0x403000, "c"), (0x405000, "e")):
        view.add_fake_function(start, name)
    starts = [0x401000, 0x402000, 0x403000, 0x404000, 0x404800, 0x405000]  # 0x404000 / 0x404800: no function
    assert adapter.refresh_functions_counted(view, starts, limit=2) == (2, 2)
    assert any("2 functions were not re-rendered" in t for level, t, _g in bn.LOG if level == "warn")
    bn.LOG.clear()
    assert adapter.refresh_functions_counted(view, [0x401000, 0x404000, 0x404800], limit=1) == (1, 0)
    assert not any("re-rendered" in t for level, t, _g in bn.LOG if level == "warn")
    real = type(view).get_function_at

    def flaky(self, start):
        if start == 0x404000:
            raise RuntimeError("lookup failed")
        return real(self, start)

    monkeypatch.setattr(type(view), "get_function_at", flaky)
    assert adapter.refresh_functions_counted(view, [0x401000, 0x404000, 0x404800], limit=1) == (1, 1)


def test_count_noun():
    assert adapter.count_noun(1, "table has", "tables have") == "1 table has"
    assert adapter.count_noun(0, "table has", "tables have") == "0 tables have"
    assert adapter.count_noun(3, "function was", "functions were") == "3 functions were"


def test_apply_summary_lists_the_functions_left_to_re_render():
    view = applied_view()
    summary = adapter.apply_plan(view, plan(), {}, budget=Budget(refresh=0))
    rows = dict(summary.rows())
    assert summary.refreshed == 0 and summary.refresh_left == 1
    assert rows["Functions re-rendered"] == "0"
    assert rows["Functions that show their labels after their next analysis (re-render cap reached)"] == "1"
