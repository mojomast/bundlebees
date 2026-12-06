"""RED (brief-limit-truncation): a cut that ends inside an over-limit integer is a truncation.

Follow-up to the host review on bundlebees#379 (accepted out of scope there by the
owner's own merge line). With Python's integer-digit limit in force, json.loads
raises ValueError (not JSONDecodeError) on an integer with more digits than the
limit. A brief holding a long number such as 9...9.0 that is cut just before its
decimal point therefore hits that limit, and the gate called it "a decoder limit"
although the string is a proper prefix of text json.loads accepts: resending it
whole would parse.

The rule this RED pins: a decoder-limit failure is called a likely truncation
exactly when the string is a proper prefix of some text json.loads accepts under
the same limits, which here means the only over-limit integer is the number that
runs to the end of the string. An over-limit integer already followed by a
delimiter, or a nesting-depth overflow, stays a decoder limit. A limit failure
never reports a decode position. Tests that already pass at the RED are the
contract's regression ACs.
"""

from __future__ import annotations

import json
import sys

import pytest

from bundlebees_plugin import tools

LIMIT = 4300
LONG = "9" * 5000
HEAD = '{"objective": "x", "v": '


@pytest.fixture(autouse=True)
def default_int_limit():
    before = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(LIMIT)
    try:
        yield
    finally:
        sys.set_int_max_str_digits(before)


def gate(raw: str) -> dict:
    out = tools._gate({"brief": raw}, None)
    assert isinstance(out, str), "the gate accepted the brief"
    return json.loads(out)


def assert_truncation(raw: str) -> None:
    out = gate(raw)
    assert out["code"] == "brief_invalid"
    assert "truncat" in out["error"].lower()
    assert "limit" not in out["error"].lower()
    assert "char " not in out["error"], "a limit failure has no decode position to report"
    assert str(len(raw)) in out["error"]
    assert "object" in out["fix"].lower()


def assert_limit(raw: str) -> None:
    out = gate(raw)
    assert out["code"] == "brief_invalid"
    assert "limit" in out["error"].lower()
    assert "truncat" not in out["error"].lower()
    assert "char " not in out["error"]
    assert str(len(raw)) in out["error"]


# ------------------------------------------------------------------ AC-001


@pytest.mark.parametrize(
    ("tail", "rest"),
    [
        (LONG, ".0}"),
        ("-" + LONG, ".0}"),
        (LONG + ".", "0}"),
        (LONG + "e", "0}"),
        (LONG + "E+", "0}"),
        ("[1, " + LONG, ".0]}"),
        ('{"w": ' + LONG, "e0}}"),
    ],
    ids=["digits", "negative", "point", "exponent", "signed-exponent", "in-array", "in-object"],
)
def test_a_cut_inside_an_over_limit_number_at_the_end_is_a_truncation(tail, rest):
    raw = HEAD + tail
    with pytest.raises(ValueError):
        json.loads(raw)
    json.loads(raw + rest)  # a witness: the string is a proper prefix of accepted JSON
    assert_truncation(raw)


def test_the_whole_brief_with_a_long_float_parses_and_its_cuts_before_the_point_are_truncations():
    whole = HEAD + LONG + ".0}"
    assert json.loads(whole)["v"] > 0
    for end in range(len(HEAD) + LIMIT + 1, len(HEAD) + len(LONG) + 1, 97):
        assert_truncation(whole[:end])


# ------------------------------------------------------------------ AC-002 (regression)


@pytest.mark.parametrize(
    "tail",
    [LONG + "}", LONG + ", ", "[" + LONG + ", 1", "[" + LONG + ", " + LONG],
    ids=["complete", "followed-by-comma", "earlier-in-array", "two-long-numbers"],
)
def test_an_over_limit_integer_already_ended_by_a_delimiter_is_a_decoder_limit(tail):
    assert_limit(HEAD + tail)


# ------------------------------------------------------------------ AC-003 (regression)


@pytest.mark.parametrize(
    "raw",
    ["[" * 100_000, HEAD + "[" * 100_000 + "1"],
    ids=["bare", "inside-a-brief"],
)
def test_a_nesting_depth_overflow_is_a_decoder_limit(raw):
    assert_limit(raw)


# ------------------------------------------------------------------ AC-004 (regression)


def test_with_the_digit_limit_off_a_cut_long_number_keeps_its_decode_position():
    sys.set_int_max_str_digits(0)
    raw = HEAD + LONG + ".0"
    out = gate(raw)
    assert out["code"] == "brief_invalid"
    assert "truncat" in out["error"].lower()
    assert "char " in out["error"]
    assert str(len(raw)) in out["error"]
