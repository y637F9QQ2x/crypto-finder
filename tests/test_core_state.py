from __future__ import annotations

import copy

import pytest

from crypto_finder.core.errors import ParseError
from crypto_finder.core.state import (MAX_DEPTH, MAX_ENTRIES, MAX_RENDER_ENTRIES, MAX_RENDER_FUNCTIONS,
                                      MAX_RENDER_TOTAL, MAX_REPORT_NODES, STATE_FORMAT, STATE_VERSION, Applied, State,
                                      fit_report, parse_hex)


def sample() -> State:
    report = {"format": "crypto-finder-report", "file": {"image_base": "0x400000", "arch": None},
              "tables": [{"address": "0x400100", "file_offset": "0x100", "name": "AES_TE0"},
                         {"address": None, "file_offset": "0x9000"}],
              "functions": [{"start": "0x401000", "claims": [{"labels": [["0x5a827999", 4, "SHA1_K0"]]}]}],
              "algorithms": [{"locations": [{"kind": "function", "location": "0x401000"},
                                            {"kind": "file-offset", "location": "0x9000"}]}]}
    applied = Applied(((0x400100, "AES_TE0"),), ((0x400100, "uint32_t[0x100]"),), (0x400100,), (0x401000,),
                      (0x400100,))
    return State(0x400000, applied, ((0x401000, ((0x5A827999, 4, "SHA1_K0"),)),), report)


def test_round_trip_drops_nulls_for_metadata():
    doc = sample().to_json()
    assert doc["format"] == STATE_FORMAT and doc["version"] == STATE_VERSION and doc["image_base"] == "0x400000"
    assert "arch" not in doc["report"]["file"] and doc["report"]["tables"][1] == {"file_offset": "0x9000"}
    loaded = State.from_json(doc)
    assert loaded.applied == sample().applied and loaded.render == sample().render
    assert loaded.render_map() == {0x401000: {(4, 0x5A827999): "SHA1_K0"}}
    assert State.from_json(dict(doc, report={})).report == {}


def test_rebase_moves_every_address():
    moved = sample().rebased(0x1000)
    assert moved.image_base == 0x401000 and moved.applied.symbols == ((0x401100, "AES_TE0"),)
    assert moved.applied.function_tags == (0x402000,) and moved.render[0][0] == 0x402000
    assert moved.render[0][1] == sample().render[0][1]  # constant values are not addresses
    report = moved.report
    assert report["file"]["image_base"] == "0x401000" and report["tables"][0]["address"] == "0x401100"
    assert report["tables"][0]["file_offset"] == "0x100"
    assert report["functions"][0]["start"] == "0x402000"
    assert report["functions"][0]["claims"][0]["labels"][0][0] == "0x5a827999"
    locations = report["algorithms"][0]["locations"]
    assert locations[0]["location"] == "0x402000" and locations[1]["location"] == "0x9000"
    assert sample().rebased(0) is not None and sample().rebased(0).applied == sample().applied
    assert sample().rebased(-0x400000).image_base == 0


def _broken(change):
    doc = copy.deepcopy(sample().to_json())
    change(doc)
    return doc


@pytest.mark.parametrize("change", [
    lambda d: d.update(format="other"),
    lambda d: d.update(version="1"),
    lambda d: d.update(version=True),
    lambda d: d.update(version=0),
    lambda d: d.update(image_base=1),
    lambda d: d.update(image_base="0x" + "f" * 17),
    lambda d: d.update(image_base="0xzz"),
    lambda d: d.update(image_base="12"),
    lambda d: d.pop("applied"),
    lambda d: d["applied"].update(symbols="x"),
    lambda d: d["applied"].update(symbols=[["0x1"]]),
    lambda d: d["applied"].update(symbols=[["0x1", ""]]),
    lambda d: d["applied"].update(symbols=[["0x1", "a\nb"]]),
    lambda d: d["applied"].update(symbols=[["0x1", "x" * 129]]),
    lambda d: d["applied"].update(data_tags=[1]),
    lambda d: d["applied"].update(comments=["0x1"] * 200_001),
    lambda d: d.update(render=[["0x1"]]),
    lambda d: d.update(render=[["0x1", [["0x1", 4]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", 3, "x"]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", True, "x"]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", 1.0, "x"]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", 4.0, "x"]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", 8.0, "x"]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", float("nan"), "x"]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", float("inf"), "x"]]]]),
    lambda d: d.update(version=1.0),
    lambda d: d.update(render=[["0x1", [["0x100", 1, "x"]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", 4, 5]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", 4, "x"]] * 4097]]),
    lambda d: d.update(report=[]),
    lambda d: d.update(report={"a": object()}),
    lambda d: d.update(report={"a": "x" * 5000}),
    lambda d: d.update(report={"a": 1 << 70}),
    lambda d: d.update(report={1: "x"}),
    lambda d: d.update(report={"k" * 200: "x"}),
])
def test_every_validation_error(change):
    with pytest.raises(ParseError):
        State.from_json(_broken(change))


def _nested(depth: int) -> list:
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


HUGE = 10 ** 5000  # str() of it raises ValueError (Python limits integer string conversion to 4300 digits)
DEEP = 100_000  # str() of a list nested this deep raises RecursionError on every supported Python


@pytest.mark.parametrize("change", [
    lambda d: d.update(version=HUGE),
    lambda d: d.update(version=-HUGE),
    lambda d: d.update(image_base=HUGE),
    lambda d: d.update(format=HUGE),
    lambda d: d.update(render=[["0x1", [["0x1", HUGE, "x"]]]]),
    lambda d: d.update(render=[["0x1", [["0x1", -HUGE, "x"]]]]),
    lambda d: d.update(render=[[HUGE, []]]),
    lambda d: d["applied"].update(symbols=[[HUGE, "x"]]),
    lambda d: d["applied"].update(data_tags=[-HUGE]),
    lambda d: d.update(format=_nested(DEEP)),
    lambda d: d.update(version=_nested(DEEP)),
    lambda d: d.update(image_base=_nested(DEEP)),
    lambda d: d.update(render=[["0x1", [["0x1", _nested(DEEP), "x"]]]]),
    lambda d: d["applied"].update(symbols=[[_nested(DEEP), "x"]]),
    lambda d: d.update(report={"tables": _nested(DEEP)}),
])
def test_huge_and_deeply_nested_values_raise_only_parse_error(change):
    """Error messages never format a value that was not validated: str() of a huge integer raises ValueError and
    of a deeply nested list RecursionError."""
    with pytest.raises(ParseError):
        State.from_json(_broken(change))


def test_error_messages_show_small_values_and_only_the_type_of_others():
    with pytest.raises(ParseError, match=r"invalid version -3$"):
        State.from_json(_broken(lambda d: d.update(version=-3)))
    with pytest.raises(ParseError, match=r"format version 2;"):
        State.from_json(_broken(lambda d: d.update(version=2)))
    with pytest.raises(ParseError, match=r"format version an out-of-range integer;"):
        State.from_json(_broken(lambda d: d.update(version=HUGE)))
    with pytest.raises(ParseError, match=r"not 'xyz'$"):
        parse_hex("xyz", "x")
    with pytest.raises(ParseError, match=r"not a list$"):
        parse_hex(_nested(DEEP), "x")
    with pytest.raises(ParseError, match=r"not None$"):
        parse_hex(None, "x")
    with pytest.raises(ParseError, match=r"invalid constant width 3$"):
        State.from_json(_broken(lambda d: d.update(render=[["0x1", [["0x1", 3, "x"]]]])))


def test_non_mappings_deep_nesting_and_newer_versions():
    with pytest.raises(ParseError):
        State.from_json(["not", "a", "dict"])
    deep: dict = {}
    node = deep
    for _ in range(MAX_DEPTH + 5):
        node["x"] = {}
        node = node["x"]
    with pytest.raises(ParseError, match="nests too deeply"):
        State.from_json(_broken(lambda d: d.update(report=deep)))
    with pytest.raises(ParseError, match="newer version"):
        State.from_json(_broken(lambda d: d.update(version=STATE_VERSION + 1)))
    with pytest.raises(ParseError, match="nests too deeply"):
        State(0, Applied(), (), deep).to_json()
    wide = {"items": [0] * 2_000_001}
    with pytest.raises(ParseError, match="too large"):
        State.from_json(_broken(lambda d: d.update(report=wide)))


def test_bounded_states_always_load_again():
    """The caps that loading enforces are enforced when writing: lists are cut, an oversized report is shortened."""
    many = tuple((0x400000 + 4 * i, f"T{i}") for i in range(MAX_ENTRIES + 10))
    applied = Applied(many, many, tuple(range(MAX_ENTRIES + 5)), (), tuple(range(3)))
    label = (0x5A827999, 4, "SHA1_K0")
    wide = tuple((i, (label,) * (MAX_RENDER_ENTRIES + 2)) for i in range(MAX_RENDER_TOTAL // MAX_RENDER_ENTRIES + 3))
    loaded = State.from_json(State(0x400000, applied, wide, {}).bounded().to_json())
    assert len(loaded.applied.symbols) == MAX_ENTRIES and loaded.applied.symbols[0] == many[0]
    assert len(loaded.render[0][1]) == MAX_RENDER_ENTRIES
    assert sum(len(entries) for _start, entries in loaded.render) == MAX_RENDER_TOTAL
    many_functions = tuple((i, (label,)) for i in range(MAX_RENDER_FUNCTIONS + 1))
    loaded = State.from_json(State(0, Applied(), many_functions, {}).bounded().to_json())
    assert len(loaded.render) == MAX_RENDER_FUNCTIONS
    full = tuple((start, entries[:MAX_RENDER_ENTRIES]) for start, entries in wide)
    with pytest.raises(ParseError, match="constant labels"):
        State.from_json(State(0, Applied(), full, {}).to_json())  # what loading rejects, writing never produces


def test_fit_report_shortens_the_entry_lists_with_a_note():
    tables = [{"address": hex(0x400000 + 64 * i), "name": "AES_TE0", "families": ["aes"], "count": 256}
              for i in range(300)]
    report = {"format": "crypto-finder-report", "tables": tables, "functions": [{"start": "0x1"}] * 10,
              "limits": [{"name": "x", "detail": "y"}]}
    fitted = fit_report(report, max_nodes=1000)
    assert 0 < len(fitted["tables"]) < len(tables) and fitted["functions"] == []
    assert fitted["truncated"] == {"tables": len(tables) - len(fitted["tables"]), "functions": 10}
    assert fitted["limits"][-1]["name"] == "report-truncated" and fitted["limits"][0]["name"] == "x"
    assert report["tables"] is tables and len(report["tables"]) == 300  # the input is not changed
    small = State(0, Applied(), (), {"tables": [1, 2]}).bounded()
    assert small.report == {"tables": [1, 2]} and "truncated" not in small.report
    odd = fit_report({"tables": "not a list", "limits": "x", "x": list(range(50))}, max_nodes=10)
    assert odd["truncated"] == {} and odd["limits"][0]["name"] == "report-truncated"
    huge = {"format": "f", "tables": [{"a": "0x1"}] * (MAX_REPORT_NODES // 2 + 10)}
    assert State.from_json(State(0, Applied(), (), huge).bounded().to_json()).report["truncated"]["tables"] > 0


def test_a_corrupt_report_address_does_not_lose_the_state():
    """An address string that does not parse stays as it is when the view is rebased; names and labels survive."""
    doc = sample().to_json()
    doc["report"]["tables"][0]["address"] = "0x" + "f" * 20
    state = State.from_json(doc)
    moved = state.rebased(0x1000)
    assert moved.report["tables"][0]["address"] == "0x" + "f" * 20 and moved.applied.symbols == ((0x401100, "AES_TE0"),)


def test_parse_hex():
    assert parse_hex("0x1F", "x") == 31 and parse_hex("0xffffffffffffffff", "x") == (1 << 64) - 1
    for bad in ("0x", "1f", "0x-1", None, "0x" + "1" * 17):
        with pytest.raises(ParseError):
            parse_hex(bad, "x")
