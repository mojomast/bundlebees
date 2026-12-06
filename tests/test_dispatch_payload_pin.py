"""RED (dispatch-payload-pin; card t_6d758286): an unusable payload pin refuses dispatch by name, before the launcher.

Reproduced on main 8d1320e8: with WORKFLOW_SRC naming a missing directory, a file
or a relative path, the bundlebees_dispatch tool calls the launcher first, then
recording the coordinator lease runs dispatch.collect_payload(), which raises
dispatch.PayloadError. _record_dispatch catches only LeaseError, so the error
reaches the tool boundary's catch-all and the envelope reads internal_error,
while the attempt it just started has no lease. Card text (2026-12-01):
{"ok": false, "error": "WORKFLOW_SRC does not name an existing directory: <path>",
"code": "internal_error"}.

The fix validates the configured payload pins before any side effect and returns
the PayloadError's own code, error and fix. A pin that breaks after the launcher
was called is reported as an unrecorded lease with its code, never internal_error.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from bundlebees_plugin import flags, tools

REV = "a" * 40
BAD_PINS = {
    "a missing directory": ("/nonexistent/bundlebees-workflow", "payload_source_missing"),
    "a regular file": (__file__, "payload_source_missing"),
    "a relative path": ("relative/workflow", "payload_source_invalid"),
}


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def projects(self):
        return []

    def attempts(self):
        return []

    def create(self, brief, **kwargs):
        self.calls.append(dict(brief))
        return {"attempt_id": "att_0123456789abcdef", "state": "queued"}


def brief() -> dict:
    return {
        "objective": "change the parser",
        "source_rev": REV,
        "assigned_files": ["pkg/x.py"],
        "acceptance": {"criteria": ["the parser test passes"]},
    }


@pytest.fixture()
def quiet_flags(monkeypatch, tmp_path):
    for name in flags.FLAGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(flags.FLAGS_FILE_ENV, str(tmp_path / "absent.env"))


def dispatch(client: FakeClient, state_dir: Path) -> dict:
    return json.loads(tools._dispatch(client, {"brief": brief()}, state_dir))


def state_files(state_dir: Path) -> list[str]:
    return sorted(str(p.relative_to(state_dir)) for p in state_dir.rglob("*") if p.is_file())


@pytest.mark.parametrize("case", sorted(BAD_PINS))
def test_an_unusable_pin_is_refused_by_name(case, quiet_flags, monkeypatch, tmp_path):
    value, code = BAD_PINS[case]
    monkeypatch.setenv("WORKFLOW_SRC", value)
    out = dispatch(FakeClient(), tmp_path / "state")
    assert out["ok"] is False
    assert out["code"] == code
    assert "WORKFLOW_SRC" in out["error"]
    assert out["fix"].strip()


@pytest.mark.parametrize("case", sorted(BAD_PINS))
def test_an_unusable_pin_never_reaches_the_launcher(case, quiet_flags, monkeypatch, tmp_path):
    monkeypatch.setenv("WORKFLOW_SRC", BAD_PINS[case][0])
    client = FakeClient()
    state = tmp_path / "state"
    state.mkdir()
    dispatch(client, state)
    assert client.calls == []
    assert state_files(state) == []


def test_the_tool_handler_returns_the_named_code(quiet_flags, monkeypatch, tmp_path):
    monkeypatch.setenv("WORKFLOW_SRC", BAD_PINS["a missing directory"][0])
    client = FakeClient()
    ctx = SimpleNamespace(bundlebees_client=client, bundlebees_state_dir=str(tmp_path / "state"))
    out = json.loads(tools._make_handler(ctx, "bundlebees_dispatch")({"brief": brief()}))
    assert out["code"] == "payload_source_missing"
    assert client.calls == []


def test_a_pin_that_breaks_after_launch_is_an_unrecorded_lease(quiet_flags, monkeypatch, tmp_path):
    monkeypatch.setenv("WORKFLOW_SRC", BAD_PINS["a missing directory"][0])
    out = tools._record_dispatch(tmp_path / "state", "att_0123456789abcdef", brief())
    assert out["lease_recorded"] is False
    assert out["lease_code"] == "payload_source_missing"
    assert out["lease_fix"].strip()


def test_with_no_pin_configured_dispatch_still_reaches_the_launcher(quiet_flags, monkeypatch, tmp_path):
    monkeypatch.delenv("WORKFLOW_SRC", raising=False)
    client = FakeClient()
    out = dispatch(client, tmp_path / "state")
    assert out.get("code") != "internal_error"
    assert len(client.calls) == 1
