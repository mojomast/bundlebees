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


_SECTION = re.compile(r"^\s*\[(?P<name>[A-Za-z]+)\]\s*$")


def effective_service_setting(unit: str, key: str) -> list[str] | None:
    """Return the tokens of the *effective* ``key=`` value in ``[Service]``.

    This mirrors systemd: only the ``[Service]`` section counts; a non-empty
    assignment appends its tokens to the list and an assignment with an empty
    value clears the list. So ``SuccessExitStatus=4`` followed by
    ``SuccessExitStatus=0`` leaves both 4 and 0 as success -- an earlier value
    is only dropped by an explicit empty assignment, never by a later one.
    Lines whose first non-space character is ``#`` or ``;`` are ignored, and a
    value is split on whitespace (``SuccessExitStatus=4 SIGTERM`` is two
    tokens). ``None`` means the key was never set in the section.
    """

    section = None
    value: list[str] | None = None
    for raw in unit.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        header = _SECTION.match(line)
        if header is not None:
            section = header.group("name")
            continue
        if section != "Service" or "=" not in line:
            continue
        name, _, rest = line.partition("=")
        if name.strip() != key:
            continue
        rest = rest.split(" #", 1)[0].split(" ;", 1)[0].strip()
        value = (value or []) + rest.split() if rest else []
    return value


def test_the_shipped_systemd_unit_treats_a_capped_run_as_success():
    """Exit 4 is a bounded run, so the unit that runs ingest must not fail on it.

    ``contrib/systemd/bundlebees-rails-ingest.service`` runs ``rails_ingest``
    directly under a timer. Without an effective ``SuccessExitStatus=`` that
    includes 4, every capped run marks the unit failed, which is the same
    "capped looks like a failure" bug P7 removes at the runner; the unit is in
    this slice's scope for that reason.

    The assertion parses the effective ``[Service]`` setting rather than
    searching the file for the character ``4``: a comment, a mention in
    ``[Unit]``, or a list that is reset before 4 is added must not satisfy it.
    """

    unit = (REPO_ROOT / "contrib" / "systemd" / "bundlebees-rails-ingest.service").read_text()

    assert "[Service]" in unit
    tokens = effective_service_setting(unit, "SuccessExitStatus")
    assert tokens is not None, "the unit must declare which non-zero exits are success"
    assert "4" in tokens, "a capped run is not a failed unit"


def test_a_success_exit_status_hidden_in_a_comment_or_another_section_does_not_count():
    """The parse is of the effective setting, not of any occurrence of the text."""

    decoy = """[Unit]
Description=x
SuccessExitStatus=4

[Service]
ExecStart=/bin/true
# SuccessExitStatus=4
SuccessExitStatus=0
SuccessExitStatus=
SuccessExitStatus=3 SIGTERM
"""
    tokens = effective_service_setting(decoy, "SuccessExitStatus")
    assert tokens == ["3", "SIGTERM"], "non-empty assignments accumulate, empty resets"

    accumulated = """[Service]
ExecStart=/bin/true
SuccessExitStatus=4
SuccessExitStatus=0
"""
    assert effective_service_setting(accumulated, "SuccessExitStatus") == ["4", "0"], (
        "systemd accumulates SuccessExitStatus: a later 0 does not drop an earlier 4")

    reset = """[Service]
ExecStart=/bin/true
SuccessExitStatus=4
SuccessExitStatus=
SuccessExitStatus=0
"""
    assert effective_service_setting(reset, "SuccessExitStatus") == ["0"], (
        "an explicit empty assignment clears the list, so 4 is gone")

    re_added = """[Service]
ExecStart=/bin/true
SuccessExitStatus=
SuccessExitStatus=4
"""
    assert effective_service_setting(re_added, "SuccessExitStatus") == ["4"], (
        "a reset before 4 is added leaves 4 effective: order matters, clearing first is not a failure")

