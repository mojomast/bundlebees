"""RED (brief-arg-truncation; card t_2b802eca): an unparseable brief string says where and how long.

The coordinator's four brief_invalid refusals (rizzstack#90, OR-0144 reply) were a
brief passed to bundlebees_dispatch as a JSON string whose last character had been
cut off in the tool argument. The tool answered "brief is not valid JSON" with a fix
about "a JSON-encoded string of an array", which pointed nowhere near the cause.

An unparseable string now names the decode position and the length received. It is
called a likely truncation only when what is left from the decode position is an
unfinished token that runs exactly to the end of the input, in a place where that token
can stand: nothing but whitespace; a string that never closes (the decoder then reports
the opening quote); a \\u escape with fewer than four hex digits; a lone minus sign or a
proper prefix of true, false or null where a value is expected; or a "." or an exponent
marker right after a digit. Every non-blank proper prefix of a whole brief that fails to
parse is such a cut; blank prefixes are refused as empty. Malformed input is never
called a truncation, even when trimming trailing whitespace would make it look like one.
The fix points to passing the brief as an object and resending it unchanged.
"""

from __future__ import annotations

import json

import pytest

from bundlebees_plugin import tools

REV = "a" * 40


def brief() -> dict:
    return {
        "objective": "change the parser",
        "source_rev": REV,
        "assigned_files": ["pkg/x.py"],
        "acceptance": {"criteria": ["the parser test passes"]},
    }


def gate(raw) -> dict:
    out = tools._gate({"brief": raw}, None)
    assert isinstance(out, str), "the gate accepted the brief"
    return json.loads(out)


def test_a_string_cut_at_the_end_is_named_a_likely_truncation():
    text = json.dumps(brief())
    out = gate(text[:-1])
    assert out["code"] == "brief_invalid"
    assert "truncat" in out["error"].lower()
    assert str(len(text) - 1) in out["error"]


def test_a_string_cut_inside_a_quoted_value_is_named_a_likely_truncation():
    text = json.dumps(brief())
    cut = text[: text.index("parser") + 3]
    out = gate(cut)
    assert out["code"] == "brief_invalid"
    assert "truncat" in out["error"].lower()
    assert str(len(cut)) in out["error"]


def test_a_string_cut_inside_a_literal_is_named_a_likely_truncation():
    text = json.dumps({**brief(), "draft": True})
    cut = text[: text.index("true") + 2]
    out = gate(cut)
    assert out["code"] == "brief_invalid"
    assert "truncat" in out["error"].lower()


@pytest.mark.parametrize("cut", ['"a\\u00', '-', '12.', '12.5e', '12.5e-'])
def test_a_string_cut_inside_an_escape_or_a_number_is_named_a_likely_truncation(cut):
    raw = '{"objective": "x", "v": ' + cut
    out = gate(raw)
    assert out["code"] == "brief_invalid"
    assert "truncat" in out["error"].lower(), (cut, out["error"])


def test_every_proper_prefix_of_a_whole_brief_is_named_a_likely_truncation():
    text = json.dumps({**brief(), "n": -12.5e3, "note": "caf\u00e9", "draft": True, "parent": None, "done": False})
    for end in range(1, len(text)):
        raw = text[:end]
        if not raw.strip():
            continue
        out = gate(raw)
        assert out["code"] == "brief_invalid", raw
        assert "truncat" in out["error"].lower(), (end, raw[-12:], out["error"])


@pytest.mark.parametrize(
    "raw",
    ['{"x": e', '{"x": e ', '{"x": - ', '{"x": tr ', '{"x": 12. ', '{"x": "\\u00 ', '{"x": E5', '{"x": .5'],
)
def test_malformed_input_is_not_called_a_truncation(raw):
    out = gate(raw)
    assert out["code"] == "brief_invalid"
    assert "truncat" not in out["error"].lower(), (raw, out["error"])


def test_a_blank_prefix_is_refused_as_empty_not_as_a_truncation():
    out = gate("   ")
    assert out["code"] == "brief_invalid"
    assert "empty" in out["error"].lower()
    assert "truncat" not in out["error"].lower()


def test_a_string_broken_in_the_middle_names_the_position_and_length():
    text = json.dumps(brief())
    colon = text.index(":")
    broken = text[:colon] + "#" + text[colon + 1:]
    out = gate(broken)
    assert out["code"] == "brief_invalid"
    assert "truncat" not in out["error"].lower()
    assert f"char {colon}" in out["error"]
    assert str(len(broken)) in out["error"]


def test_the_fix_for_an_unparseable_string_points_to_the_object_form():
    out = gate(json.dumps(brief())[:-1])
    fix = out["fix"].lower()
    assert "array" not in fix
    assert "object" in fix
    assert "unchanged" in fix


def test_an_empty_string_is_refused_by_name():
    out = gate("")
    assert out["code"] == "brief_invalid"
    assert "empty" in out["error"].lower()


def test_a_whole_brief_string_and_object_still_pass_the_gate():
    for raw in (brief(), json.dumps(brief())):
        gated = tools._gate({"brief": raw}, None)
        assert not isinstance(gated, str), gated
        assert gated[0]["objective"] == "change the parser"


def test_a_string_that_is_not_an_object_is_still_refused_as_not_an_object():
    out = gate("[1, 2]")
    assert out["code"] == "brief_invalid"
    assert "must be an object" in out["error"]
