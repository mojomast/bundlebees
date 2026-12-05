"""PERF-P7: ingest source-failure and emptiness semantics (RED first).

A scheduled ingest run must never report success for a run that stopped
because it hit ``--max-pages``. "Every source imported" and "a source was
still paging" are different outcomes: the first exits 0, the second is
partial and must exit non-zero with a code, keeping the pages it did commit.

The three statuses below are distinguished on purpose:

* exit 0 -- every named source reached the end of its data;
* exit 3 -- a source could not be read (missing, unreadable, unsafe, or a
  transport/ledger failure);
* exit 4 -- bounded run: at least one source still had pages pending when the
  page cap was reached.

Only a source that was read to its end may report ``has_more: false`` with
``imported: 0``; an unreadable or missing source is an error, never an empty
queue.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "contrib") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "contrib"))

from bundlebees_plugin import bee_events, rails_ingest  # noqa: E402
from rizzstack_rails import ledger as rails_ledger  # noqa: E402


def _land(state: Path, attempt_id: str, transition: str) -> None:
    event = bee_events.build_event(
        {"attempt_id": attempt_id, "state": "succeeded", "transition_id": transition},
        feature_id="BEE-1", job_id=None, task_id="wa-1",
        coordinator={"identity": "coordinator-1", "session": "run-1"},
        backend={"harness": "hermes", "model": "deepseek-v4.1-flash"},
        source_rev="a" * 40, lease={"sha256": "b" * 64, "assigned_files": ["src/a.py"]},
        result={"available": False}, now=1_800_000_000.0,
    )
    bee_events.record_landing(state, event)


def _state(tmp_path: Path) -> Path:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    return state


def _run(argv, capsys):
    code = rails_ingest.main(argv)
    return code, json.loads(capsys.readouterr().out)


def _ledger(tmp_path: Path) -> Path:
    db = tmp_path / "rails" / "ledger.sqlite3"
    db.parent.mkdir(mode=0o700)
    return db


def _head(db: Path) -> dict:
    led = rails_ledger.RailsLedger(str(db), read_only=True)
    try:
        return led.head()
    finally:
        led.close()


def test_page_cap_is_partial_and_never_reports_success(tmp_path: Path, capsys):
    """A capped run exits 4, names the cap, and keeps the pages it committed."""
    state = _state(tmp_path)
    for n in range(3):
        _land(state, f"att-{n}", f"tr-{n}")
    db = _ledger(tmp_path)

    code, first = _run(["--ledger", str(db), "--state-dir", str(state),
                        "--source", "outbox", "--page-limit", "1", "--max-pages", "1"], capsys)
    assert code == 4
    assert first["ok"] is False
    outbox = first["sources"]["outbox"]
    assert outbox["ok"] is False
    assert outbox["has_more"] is True
    assert outbox["error"]["code"] == "page_cap"
    assert outbox["imported"] == 1
    assert _head(db)["seq"] >= 1, "the page that was imported stays committed"


def test_a_capped_run_is_completed_by_the_next_run(tmp_path: Path, capsys):
    """The cap defers work; it never drops it, and the runner resumes cleanly."""
    state = _state(tmp_path)
    for n in range(3):
        _land(state, f"att-{n}", f"tr-{n}")
    db = _ledger(tmp_path)
    argv = ["--ledger", str(db), "--state-dir", str(state), "--source", "outbox",
            "--page-limit", "1"]

    code, _ = _run(argv + ["--max-pages", "1"], capsys)
    assert code == 4

    code, out = _run(argv, capsys)
    assert code == 0
    assert out["ok"] is True
    assert out["sources"]["outbox"] == {"ok": True, "imported": 2, "has_more": False}
    assert _head(db)["seq"] >= 3


def test_genuinely_empty_source_is_the_only_complete_zero(tmp_path: Path, capsys):
    """A source read to its end with nothing pending is the only silent zero."""
    state = _state(tmp_path)
    db = _ledger(tmp_path)

    code, out = _run(["--ledger", str(db), "--state-dir", str(state), "--source", "outbox"], capsys)
    assert code == 0
    assert out["ok"] is True
    assert out["sources"]["outbox"] == {"ok": True, "imported": 0, "has_more": False}


def test_missing_state_path_is_refused_before_the_ledger(tmp_path: Path, capsys):
    """A state path that does not exist is configuration refused, not an empty queue."""
    db = tmp_path / "ledger.sqlite3"

    code, out = _run(["--ledger", str(db), "--state-dir", str(tmp_path / "absent"),
                      "--source", "outbox"], capsys)
    assert code == 2
    assert out == {"ok": False, "error": {"code": "not_configured"}}
    assert not db.exists()


def test_unreadable_state_path_fails_without_advancing(tmp_path: Path, capsys):
    """An unreadable source is a failure with a code, never '0 imported, complete'."""
    state = _state(tmp_path)
    for n in range(3):
        _land(state, f"att-{n}", f"tr-{n}")
    db = _ledger(tmp_path)
    os.chmod(state, 0o000)
    try:
        code, out = _run(["--ledger", str(db), "--state-dir", str(state),
                          "--source", "outbox"], capsys)
    finally:
        os.chmod(state, 0o700)

    assert code == 3
    assert out["ok"] is False
    assert out["sources"]["outbox"] == {"ok": False, "error": {"code": "source_unsafe"}}
    assert str(tmp_path) not in json.dumps(out), "no path leaks into the report"


_SECTION = re.compile(r"^[ \t]*\[(?P<name>[^\]]+)\][ \t]*$")

# Printable ASCII, the only text a unit may carry besides tab, newline and the
# CR of a CRLF pair.
_ASCII = frozenset(chr(code) for code in range(0x20, 0x7F))


def canonical_success_exit_status(unit: str) -> list[str] | None:
    """Return the tokens of the one acceptable ``SuccessExitStatus=`` line.

    The check is deliberately stricter than systemd: it accepts only a shape
    whose meaning is unambiguous -- exactly one plain ``SuccessExitStatus=``
    assignment, inside ``[Service]``, whose value is exactly ``4`` -- and
    refuses everything else rather than modelling systemd's parser. In
    particular a line continuation is refused, so a setting swallowed by
    another line's value cannot be counted; more than one assignment is
    refused, so no accumulate/reset rule has to be emulated; any section
    header, including an extension such as ``[X-Local]``, ends ``[Service]``
    for the purposes of this check, so an assignment under it does not
    configure the service; and a value carrying another status code (``4 3``)
    is refused, because it would also turn a real source failure into
    success. A key that is ``SuccessExitStatus`` when case is ignored but is
    spelled any other way (``successexitstatus``) refuses the unit wherever it
    appears, even beside a valid assignment: systemd treats it as a different,
    unknown key and ignores it, and the check refuses it rather than ignore
    it. The value is compared as text, not tokenised: systemd splits a list
    value on ASCII whitespace only, while ``str.split`` also splits on
    non-ASCII whitespace, so a value such as ``"4"`` followed by U+00A0 would
    pass a ``split``-based check and mean nothing to systemd.

    Before any line is read, the unit must be ASCII text. A carriage return is
    allowed only as the CR of a CRLF pair, so a bare CR anywhere -- at end of
    file after the last value, before a key, left on a comment line -- refuses
    the unit. Every other character must be printable ASCII, a tab or a
    newline, so a BOM, a no-break space, an em space, an em dash, a line or
    paragraph separator, a NEL, a vertical tab, a form feed, a unit separator,
    a NUL byte or undecodable text anywhere -- in a key, in a value, in a
    comment -- refuses the unit instead of being trimmed, split away or
    ignored. Those two rules are why the reader needs no per-character guard:
    once they hold, the only whitespace left is the space, tab and newline it
    already handles. ``None`` means refused.
    """

    if "\r" in unit.replace("\r\n", "\n"):
        return None
    if any(ch not in _ASCII and ch not in "\t\n\r" for ch in unit):
        return None
    section = None
    assignments: list[tuple[str | None, str]] = []
    for raw in unit.split("\n"):
        line = raw[:-1] if raw.endswith("\r") else raw
        line = line.strip(" \t")
        if not line or line[0] in "#;":
            continue
        if line.endswith("\\"):
            return None
        header = _SECTION.match(line)
        if header is not None:
            section = header.group("name")
            continue
        if "=" not in line:
            continue
        name, _, rest = line.partition("=")
        key = name.strip(" \t")
        if key.lower() != "successexitstatus":
            continue
        if key != "SuccessExitStatus":
            return None
        assignments.append((section, rest.strip(" \t")))
    if len(assignments) != 1:
        return None
    section, value = assignments[0]
    if section != "Service" or value != "4":
        return None
    return ["4"]
def test_the_shipped_systemd_unit_treats_a_capped_run_as_success():
    """Exit 4 is a bounded run, so the unit that runs ingest must not fail on it.

    ``contrib/systemd/bundlebees-rails-ingest.service`` runs ``rails_ingest``
    directly under a timer. Without an effective ``SuccessExitStatus=`` that
    includes 4, every capped run marks the unit failed, which is the same
    "capped looks like a failure" bug P7 removes at the runner; the unit is in
    this slice's scope for that reason.

    The assertion reads the unit through the strict check below, so a mention
    in a comment, in ``[Unit]`` or in an extension section, a doubled
    assignment, a value swallowed by a continuation, or a value carrying
    another status code cannot satisfy it.
    """

    unit = (REPO_ROOT / "contrib" / "systemd" / "bundlebees-rails-ingest.service").read_text()

    assert "[Service]" in unit
    tokens = canonical_success_exit_status(unit)
    assert tokens is not None, (
        "the unit must declare exactly one SuccessExitStatus= in [Service], with a non-empty value")
    assert "4" in tokens, "a capped run is not a failed unit"


def test_a_success_exit_status_hidden_in_a_comment_or_another_section_does_not_count():
    """One row per shape the strict check must refuse, plus the accepted form.

    The check accepts only the canonical single assignment; the shapes a
    systemd-emulating parser would have to interpret are refused instead.
    """

    accepted = "[Service]\nExecStart=/bin/true\nSuccessExitStatus=4\n"
    assert canonical_success_exit_status(accepted) == ["4"], "one plain non-empty assignment is accepted"

    refusals = {
        "continuation-swallowed setting": (
            "[Service]\nExecStart=/bin/true \\\nSuccessExitStatus=4\n"
        ),
        "success exit status in [Unit]": (
            "[Unit]\nSuccessExitStatus=4\n[Service]\nExecStart=/bin/true\n"
        ),
        "success exit status only in a comment": (
            "[Service]\n# SuccessExitStatus=4\nExecStart=/bin/true\n"
        ),
        "duplicate assignments (accumulate)": (
            "[Service]\nSuccessExitStatus=4\nSuccessExitStatus=0\n"
        ),
        "duplicate assignments (reset)": (
            "[Service]\nSuccessExitStatus=4\nSuccessExitStatus=\nSuccessExitStatus=0\n"
        ),
        "duplicate assignments (last is 4)": (
            "[Service]\nSuccessExitStatus=0\nSuccessExitStatus=4\n"
        ),
        "empty value": "[Service]\nSuccessExitStatus=\n",
        "success exit status in an extension section": (
            "[Service]\nExecStart=/bin/true\n[X-Local]\nSuccessExitStatus=4\n"
        ),
        "extra status codes": "[Service]\nExecStart=/bin/true\nSuccessExitStatus=4 3\n",
        "missing": "[Service]\nExecStart=/bin/true\n",
    }
    for name, unit in refusals.items():
        assert canonical_success_exit_status(unit) is None, f"the check must refuse: {name}"


def test_the_unit_check_decides_padding_line_endings_and_a_repeated_section():
    """One row per shape the adversarial pass was asked to decide.

    Probed against a user-manager unit on systemd 255: the effective
    ``SuccessExitStatus`` is ``4`` for a plain line, for ``=`` padded with
    spaces or tabs, for CRLF line endings and for a repeated ``[Service]``
    header; it is empty for a lowercase ``successexitstatus=`` (keys are
    case-sensitive), and systemd also applies the setting of a BOM-prefixed
    file. The check accepts the four shapes it reads without modelling
    systemd and refuses the two it does not: being deliberately stricter, it
    refuses a BOM rather than rely on that leniency. The BOM row repeats the
    ``[Service]`` header so the refusal cannot come from the BOM breaking the
    first header, and the duplicate row ends in ``4`` so a last-assignment-wins
    parser cannot satisfy it. A case variant of the key is refused, not
    ignored: the mixed-case rows each carry a valid ``SuccessExitStatus=4`` in
    ``[Service]`` beside the variant, so a check that merely skips the variant
    accepts them and the row fails.
    """

    accepted = {
        "spaces and tabs around =": "[Service]\n\tSuccessExitStatus\t=\t4\n",
        "padded value": "[Service]\nSuccessExitStatus= 4 \n",
        "crlf line endings": "[Service]\r\nExecStart=/bin/true\r\nSuccessExitStatus=4\r\n",
        "repeated [Service] header": (
            "[Service]\nExecStart=/bin/true\n[Service]\nSuccessExitStatus=4\n"
        ),
    }
    for name, unit in accepted.items():
        assert canonical_success_exit_status(unit) == ["4"], f"the check must accept: {name}"

    refused = {
        "lowercase key": "[Service]\nsuccessexitstatus=4\n",
        "lowercase key after a valid assignment": (
            "[Service]\nSuccessExitStatus=4\nsuccessexitstatus=4\n"
        ),
        "mixed-case key before a valid assignment": (
            "[Service]\nSuccessExitstatus=0\nSuccessExitStatus=4\n"
        ),
        "upper-case key in another section beside a valid assignment": (
            "[Unit]\nSUCCESSEXITSTATUS=0\n[Service]\nSuccessExitStatus=4\n"
        ),
        "utf-8 bom at the start of the file": (
            "\ufeff[Service]\n[Service]\nSuccessExitStatus=4\n"
        ),
    }
    for name, unit in refused.items():
        assert canonical_success_exit_status(unit) is None, f"the check must refuse: {name}"


def test_the_unit_check_accepts_ascii_text_only_and_refuses_every_breach():
    """One refusal row per breach shape, each with a valid assignment beside it.

    A unit is ASCII text: printable ASCII, tab and LF, with a CR allowed only
    as the CR of a CRLF pair. Every row below carries one *valid*
    ``SuccessExitStatus=4`` line and puts the breach on another line, or in a
    comment, so a check that drops either rule accepts the unit and the row
    fails: the row discriminates instead of being refused for want of an
    assignment. Rule 1 is the CR rule: a bare CR at end of file, before a key,
    inside another line or left on a comment line refuses the unit, while CRLF
    line endings are accepted. Rule 2 is the character rule: a BOM, a no-break
    space, an em space, an em dash, U+2028, U+2029, U+0085, a vertical tab, a
    form feed, a unit separator, a NUL byte, an unpaired surrogate or a
    replacement character anywhere refuses the unit -- one rule in place of one
    guard per character. The BOM row repeats the ``[Service]`` header so its
    refusal cannot come from the BOM breaking the first header.

    The same-line rows that need no second line stay below: an internal tab in
    the key, an ``=`` inside the value, and a second status code are refused by
    the assignment and value rules. CRLF and padded keys and values are the
    accepted controls: after both rules the only whitespace left is the space
    and tab the reader trims.
    """

    accepted = {
        "plain": "[Service]\nSuccessExitStatus=4\n",
        "crlf line endings": "[Service]\r\nExecStart=/bin/true\r\nSuccessExitStatus=4\r\n",
        "padded key and value": "[Service]\n\tSuccessExitStatus\t=\t4 \n",
    }
    for name, unit in accepted.items():
        assert canonical_success_exit_status(unit) == ["4"], f"the check must accept: {name}"

    refused = {
        # rule 1: a CR is only ever the CR of a CRLF pair
        "bare carriage return at end of file": "[Service]\nSuccessExitStatus=4\r",
        "carriage return before the key": "[Service]\n\rSuccessExitStatus=4\n",
        "carriage return left after the value": "[Service]\nSuccessExitStatus=4\r\r\n",
        "carriage return inside another line": (
            "[Service]\nExecStart=/bin/true\rx\nSuccessExitStatus=4\n"
        ),
        "carriage return left on a comment line": (
            "[Service]\nSuccessExitStatus=4\n# note\r\r\n"
        ),
        # rule 2: printable ASCII, tab and LF only
        "utf-8 bom at the start of the file": (
            "\ufeff[Service]\n[Service]\nSuccessExitStatus=4\n"
        ),
        "no-break space before the key": (
            "[Service]\nSuccessExitStatus=4\n\u00a0SuccessExitStatus=4\n"
        ),
        "em space before the key": (
            "[Service]\nSuccessExitStatus=4\n\u2003SuccessExitStatus=4\n"
        ),
        "unit separator before the key": (
            "[Service]\nSuccessExitStatus=4\n\x1fSuccessExitStatus=4\n"
        ),
        "no-break space alone on a line": "[Service]\nSuccessExitStatus=4\n\u00a0\n",
        "em space alone on a line": "[Service]\nSuccessExitStatus=4\n\u2003\n",
        "em dash in a comment": "[Service]\nSuccessExitStatus=4\n# note \u2014 x\n",
        "line separator in a comment": "[Service]\nSuccessExitStatus=4\n# note\u2028x\n",
        "paragraph separator in a comment": "[Service]\nSuccessExitStatus=4\n# note\u2029x\n",
        "next line in a comment": "[Service]\nSuccessExitStatus=4\n# note\u0085x\n",
        "vertical tab in a comment": "[Service]\nSuccessExitStatus=4\n# note\vx\n",
        "form feed in a comment": "[Service]\nSuccessExitStatus=4\n# note\fx\n",
        "nul byte in a comment": "[Service]\nSuccessExitStatus=4\n# a\x00b\n",
        "unpaired surrogate in a comment": "[Service]\nSuccessExitStatus=4\n# \ud800\n",
        "replacement character in a comment": "[Service]\nSuccessExitStatus=4\n# \ufffd\n",
        # same-line refusals owned by the assignment and value rules
        "tab inside the key": "[Service]\nSuccess\tExitStatus=4\n",
        "equals inside the value": "[Service]\nSuccessExitStatus=4=5\n",
        "extra status codes": "[Service]\nExecStart=/bin/true\nSuccessExitStatus=4 3\n",
    }
    for name, unit in refused.items():
        assert canonical_success_exit_status(unit) is None, f"the check must refuse: {name}"
