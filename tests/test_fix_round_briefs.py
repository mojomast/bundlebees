"""RED (fix-round-briefs; card t_e3b26960): a fix round can be dispatched at the slice head.

A slice's first attempt is dispatched at the contract's ``source_rev`` (its RED). When
the host asks for changes, the fix must be built on the slice branch as it now
stands, but ``check_brief_against_contract`` refuses any brief whose ``source_rev``
differs from the contract's (``stale_revision``), so no worker fix round can be
dispatched and every fix round falls back to a person.

The owner chose guarded slice-head briefs (2026-12-07). A brief may name a
``source_rev`` other than the contract's only when it declares
``fix_round: {"pr": <positive int>}``. The static contract check accepts that shape;
``verify``, which has the repository, then enforces the guards before any patch is
applied:

* the contract's ``source_rev`` (the RED) is an ancestor of the brief's ``source_rev``
  (refused ``fix_round_diverged`` otherwise);
* every file in the contract's ``scope.test_files`` has the same blob at both
  revisions (refused ``fix_round_tests_changed`` otherwise).

The PR number in ``fix_round`` is a label carried into the record; it is not what
binds the fix round to its slice. Verify checks out the lease's branch and binds the
fix round to it twice: the existing check refuses ``branch_diverged`` unless the
branch head descends from the brief's ``source_rev``, and a fix round must be built
at exactly that head (refused ``fix_round_not_at_head`` when it names an older commit
of the branch), so the patch is verified against the tip it will land on.

The frozen tests are still the ones collected at the RED. A brief without
``fix_round`` keeps today's ``stale_revision`` refusal. The vendored strict brief
schema is the workflow repository's frozen protocol (pinned by sha256), so it is
not changed here: a fix-round brief records one report-only drift finding there. Tests that already pass at the
RED are the contract's regression ACs.
"""

from __future__ import annotations

import pytest

from bundlebees_plugin import contract as acdd
from bundlebees_plugin import leases
from bundlebees_plugin.brief import validate_brief
from tests.test_verify_frozen_pin import (
    ATTEMPT,
    BRANCH,
    GOOD_PATCH,
    SRC,
    T1,
    T2,
    TEST_FILE,
    FakeClient,
    _cases,
    _cli_ctx,
    _fake_sandbox,
    _git,
    _pin_state,
    _repo,
    _seed_red,
    _verify,
)

RED = "a" * 40
HEAD = "b" * 40


def contract_at(rev: str) -> dict:
    return {"source_rev": rev, "scope": {"assigned_files": [SRC], "test_files": [TEST_FILE]}}


def brief_at(rev: str, **extra) -> dict:
    return {"source_rev": rev, "assigned_files": [SRC], **extra}


# ------------------------------------------------------------------ AC-001


def test_a_fix_round_brief_may_name_the_slice_head():
    acdd.check_brief_against_contract(brief_at(HEAD, fix_round={"pr": 7}), contract_at(RED))


# ------------------------------------------------------------------ AC-002 (regression)


@pytest.mark.parametrize(
    "extra",
    [{}, {"fix_round": None}, {"fix_round": {}}, {"fix_round": {"pr": 0}}, {"fix_round": {"pr": -3}},
     {"fix_round": {"pr": "7"}}, {"fix_round": {"pr": True}}, {"fix_round": 7},
     {"fix_round": {"pr": 7, "extra": 1}}],
    ids=["absent", "null", "empty", "zero", "negative", "string", "bool", "not-an-object", "extra-key"],
)
def test_without_a_valid_fix_round_a_different_revision_is_still_stale(extra):
    with pytest.raises(acdd.ContractError) as refused:
        acdd.check_brief_against_contract(brief_at(HEAD, **extra), contract_at(RED))
    assert refused.value.code == "stale_revision"


def test_a_brief_at_the_contract_revision_needs_no_fix_round():
    acdd.check_brief_against_contract(brief_at(RED), contract_at(RED))


# ------------------------------------------------------------------ AC-003


def slice_head(repo, base, *, change_tests: bool = False):
    """Commit one more change on the slice branch (an unrelated file, or the frozen test)."""
    _git(repo, "checkout", BRANCH)
    if change_tests:
        path = repo / TEST_FILE
        path.write_text(path.read_text(encoding="utf-8") + "\n# edited after the RED\n", encoding="utf-8")
    else:
        (repo / "docs").mkdir(exist_ok=True)
        (repo / "docs" / "note.md").write_text("a reviewed change on the slice branch\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "slice work after the RED")
    _git(repo, "push", "origin", BRANCH)
    return _git(repo, "rev-parse", "HEAD")


def fix_round_lease(state, head, frozen, pr=7):
    brief = {
        "objective": "fix the review finding",
        "source_rev": head,
        "branch": BRANCH,
        "assigned_files": [SRC],
        "acceptance": {"criteria": ["AC-001", "AC-002"], "tests": [TEST_FILE]},
        "contract": frozen,
        "fix_round": {"pr": pr},
    }
    return leases.record_lease(state, ATTEMPT, validate_brief(brief))


def worker_at(head):
    return {"attempt_id": ATTEMPT, "branch": BRANCH, "patch": GOOD_PATCH, "base_rev": head,
            "brief": {"branch": BRANCH, "assigned_files": [SRC], "tests": [TEST_FILE]}}


def test_verify_accepts_a_fix_round_built_on_the_slice_head(tmp_path, monkeypatch, capsys):
    repo, base = _repo(tmp_path)
    state = tmp_path / "state"
    frozen, sha, _key = _pin_state(state, repo, base)
    _seed_red(state, repo, base, frozen=frozen, sha=sha)
    head = slice_head(repo, base)
    fix_round_lease(state, head, frozen)
    _fake_sandbox(monkeypatch, _cases(T1, T2))

    rc = _verify(_cli_ctx(FakeClient(worker_at(head))), repo, state, "--dry-run")
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "green: valid" in out


def test_verify_refuses_a_fix_round_whose_head_does_not_descend_from_the_red(tmp_path, monkeypatch, capsys):
    repo, base = _repo(tmp_path)
    state = tmp_path / "state"
    frozen, sha, _key = _pin_state(state, repo, base)
    _seed_red(state, repo, base, frozen=frozen, sha=sha)
    _git(repo, "checkout", "--orphan", "elsewhere")
    _git(repo, "commit", "-m", "same files, unrelated history")
    stranger = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-f", BRANCH)
    _git(repo, "reset", "--hard", stranger)
    _git(repo, "push", "-f", "origin", BRANCH)
    fix_round_lease(state, stranger, frozen)
    _fake_sandbox(monkeypatch, _cases(T1, T2))

    rc = _verify(_cli_ctx(FakeClient(worker_at(stranger))), repo, state, "--dry-run")
    out = capsys.readouterr().out
    assert rc != 0
    assert "fix_round_diverged" in out


def test_verify_refuses_a_fix_round_whose_frozen_tests_changed(tmp_path, monkeypatch, capsys):
    repo, base = _repo(tmp_path)
    state = tmp_path / "state"
    frozen, sha, _key = _pin_state(state, repo, base)
    _seed_red(state, repo, base, frozen=frozen, sha=sha)
    head = slice_head(repo, base, change_tests=True)
    fix_round_lease(state, head, frozen)
    _fake_sandbox(monkeypatch, _cases(T1, T2))

    rc = _verify(_cli_ctx(FakeClient(worker_at(head))), repo, state, "--dry-run")
    out = capsys.readouterr().out
    assert rc != 0
    assert "fix_round_tests_changed" in out


def test_verify_refuses_a_fix_round_at_a_revision_outside_the_leased_branch(tmp_path, monkeypatch, capsys):
    repo, base = _repo(tmp_path)
    state = tmp_path / "state"
    frozen, sha, _key = _pin_state(state, repo, base)
    _seed_red(state, repo, base, frozen=frozen, sha=sha)
    _git(repo, "checkout", "-b", "side", base)
    (repo / "docs").mkdir(exist_ok=True)
    (repo / "docs" / "side.md").write_text("descends from the RED, but not on the leased branch\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "side branch work")
    side = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", BRANCH)
    fix_round_lease(state, side, frozen)
    _fake_sandbox(monkeypatch, _cases(T1, T2))

    rc = _verify(_cli_ctx(FakeClient(worker_at(side))), repo, state, "--dry-run")
    out = capsys.readouterr().out
    assert rc != 0
    assert "branch_diverged" in out


def test_verify_refuses_a_fix_round_at_an_older_commit_of_the_leased_branch(tmp_path, monkeypatch, capsys):
    repo, base = _repo(tmp_path)
    state = tmp_path / "state"
    frozen, sha, _key = _pin_state(state, repo, base)
    _seed_red(state, repo, base, frozen=frozen, sha=sha)
    older = slice_head(repo, base)
    (repo / "docs" / "later.md").write_text("a later commit on the leased branch\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "later slice work")
    _git(repo, "push", "origin", BRANCH)
    fix_round_lease(state, older, frozen)
    _fake_sandbox(monkeypatch, _cases(T1, T2))

    rc = _verify(_cli_ctx(FakeClient(worker_at(older))), repo, state, "--dry-run")
    out = capsys.readouterr().out
    assert rc != 0
    assert "fix_round_not_at_head" in out


# ------------------------------------------------------------------ AC-004 (regression)


def test_verify_still_refuses_a_different_revision_without_a_fix_round(tmp_path, monkeypatch, capsys):
    repo, base = _repo(tmp_path)
    state = tmp_path / "state"
    frozen, sha, _key = _pin_state(state, repo, base)
    _seed_red(state, repo, base, frozen=frozen, sha=sha)
    head = slice_head(repo, base)
    brief = {"objective": "fix", "source_rev": head, "branch": BRANCH, "assigned_files": [SRC],
             "acceptance": {"criteria": ["AC-001", "AC-002"], "tests": [TEST_FILE]}, "contract": frozen}
    leases.record_lease(state, ATTEMPT, validate_brief(brief))
    _fake_sandbox(monkeypatch, _cases(T1, T2))

    rc = _verify(_cli_ctx(FakeClient(worker_at(head))), repo, state, "--dry-run")
    out = capsys.readouterr().out
    assert rc != 0
    assert "stale_revision" in out


def test_verify_at_the_red_is_unchanged(tmp_path, monkeypatch, capsys):
    repo, base = _repo(tmp_path)
    state = tmp_path / "state"
    frozen, sha, _key = _pin_state(state, repo, base)
    _seed_red(state, repo, base, frozen=frozen, sha=sha)
    brief = {"objective": "make value two", "source_rev": base, "branch": BRANCH, "assigned_files": [SRC],
             "acceptance": {"criteria": ["AC-001", "AC-002"], "tests": [TEST_FILE]}, "contract": frozen}
    leases.record_lease(state, ATTEMPT, validate_brief(brief))
    _fake_sandbox(monkeypatch, _cases(T1, T2))

    rc = _verify(_cli_ctx(FakeClient(worker_at(base))), repo, state, "--dry-run")
    assert rc == 0, capsys.readouterr().out
