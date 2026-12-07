"""Approved acceptance tests for report isolation and the Orbit dependency guard.

Written before the implementation (RED). Four report/orbit tests were observed
failing on a cold runner at an unchanged head and passing on the retry, so the
shared report surface and an assertion-based dependency guard are pinned here:

* a report can be written to its own directory, so two runs never share one
  report path;
* the callers' default is unchanged (``<state>/reports``);
* a missing Orbit dependency is a named reason a test can turn into a skip or an
  error, never an assertion about the environment.

Everything is offline: no node, no Orbit checkout, no network.
"""

from __future__ import annotations

import argparse
import json

import pytest

from bundlebees_plugin import leases, tdd
from tests.test_cli_acdd import _ctx, _frozen, _invoke, _lease, _repo, _result, _verify, _write
from tests.test_cli_acdd import FakeClient, GOOD_PATCH

ID = "BB-value"


def _report(state, frozen):
    key = leases.evidence_key(state)
    records = tdd.load_records(state, ID, key)
    report = tdd.acceptance_report(frozen, frozen["review"]["contract_sha256"], records)
    report["report_version"] = "acceptance_report/1"
    report["generated_at"] = "2026-12-07T00:00:00Z"
    return tdd.sign_record(report, key)


def _accepted(tmp_path):
    repo, base = _repo(tmp_path)
    state = tmp_path / "state"
    frozen = _frozen(base, evidence_required=["red", "green"])
    _lease(state, base, frozen)
    path = _write(tmp_path / "frozen.json", frozen)
    assert _invoke(_ctx(), ["tdd", "red", str(path), "--workdir", str(repo), "--state-dir", str(state)]) == 0
    assert _verify(_ctx(FakeClient(_result(GOOD_PATCH, base))), repo, state) == 0
    return state, frozen, path


def _invoke_tolerant(ctx, argv):
    try:
        return _invoke(ctx, argv)
    except SystemExit as exc:  # an unknown flag must read as a refusal, not a crash
        return int(exc.code or 1)


def _isolation():
    fn = getattr(tdd, "report_directory", None)
    assert callable(fn), "tdd has no report_directory helper: a report has one fixed path"
    return fn


def _orbit_reason():
    fn = getattr(tdd, "orbit_dependency_reason", None)
    assert callable(fn), "tdd has no orbit_dependency_reason helper: a missing dependency is an assert"
    return fn


def test_a_report_directory_override_is_honoured_by_the_writer(tmp_path):
    state, frozen, _path = _accepted(tmp_path)
    own = tmp_path / "reports-a"
    written = tdd.write_report(state, _report(state, frozen), report_dir=own)
    assert written.parent == own
    assert json.loads(written.read_text())["contract_id"] == ID


def test_the_default_report_directory_is_unchanged(tmp_path):
    state, frozen, _path = _accepted(tmp_path)
    assert _isolation()(state) == state.resolve() / "reports"
    written = tdd.write_report(state, _report(state, frozen))
    assert written.parent == state.resolve() / "reports"


def test_two_reports_never_share_one_directory(tmp_path):
    state, frozen, _path = _accepted(tmp_path)
    first = tdd.write_report(state, _report(state, frozen), report_dir=tmp_path / "reports-x")
    second = tdd.write_report(state, _report(state, frozen), report_dir=tmp_path / "reports-y")
    assert first.parent != second.parent
    assert first.name == second.name == f"{ID}.json"


def test_the_cli_writes_the_report_to_the_named_directory(tmp_path, capsys):
    state, frozen, path = _accepted(tmp_path)
    own = tmp_path / "reports-cli"
    code = _invoke_tolerant(_ctx(), ["tdd", "report", str(path), "--state-dir", str(state),
                                     "--report-dir", str(own)])
    assert code == 0, capsys.readouterr()
    assert (own / f"{ID}.json").is_file()


def test_a_missing_orbit_dependency_is_a_named_reason_not_an_assertion():
    reason = _orbit_reason()({"ORBIT_ACDD_SRC": ""})
    assert isinstance(reason, str) and reason.strip()
    assert "assert" not in reason.lower()


def test_the_orbit_dependency_reason_is_empty_when_a_checkout_is_named(tmp_path):
    checkout = tmp_path / "orbitdesktop"
    (checkout / "server").mkdir(parents=True)
    (checkout / "server" / "acdd-evidence.mjs").write_text("export const x = 1;\n", encoding="utf-8")
    assert _orbit_reason()({"ORBIT_ACDD_SRC": str(checkout)}) in ("", None)
