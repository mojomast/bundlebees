"""Verify applies a source_rev patch onto a feature head that merged main since.

The lane requires a normal merge of ``main`` into the feature branch before the
slice PR opens. When that merge moves context in a file the worker's patch
touches, a direct ``git apply`` on the head refuses (``patch_failed``) although
the patch applies exactly at ``source_rev`` and its change does not overlap
anything the merge brought in. Verify must then apply the patch by three-way
merge against ``source_rev``, refuse a real conflict with the worktree left
clean, count only the patch's own files as changed, and say which apply mode it
used. The patches here carry no ``index`` lines, like the other verify fixtures,
so the three-way path cannot depend on blob ids being present in the diff.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_cli import (
    ATTEMPT_ID,
    BRANCH,
    FakeClient,
    _ctx,
    _git,
    _invoke,
    _lease,
    _repo,
    _result,
    _verify_argv,
)

FIVE_LINES = "a = 1\nb = 2\nc = 3\nd = 4\ne = 5\n"

# Built at source_rev: changes line 3 with full context (lines 1-2 and 4-5).
PATCH_LINE_3 = """diff --git a/src/a.py b/src/a.py
--- a/src/a.py
+++ b/src/a.py
@@ -1,5 +1,5 @@
 a = 1
 b = 2
-c = 3
+c = 30
 d = 4
 e = 5
"""


def _setup_moved_head(tmp_path: Path, main_edit: str, extra_main_file: bool = False):
    """source_rev has FIVE_LINES; main then changes src/a.py; the branch merges main.

    Returns (repo, remote, source_rev, head_after_merge).
    """
    repo, remote, _first = _repo(tmp_path)
    _git(repo, "checkout", "main")
    (repo / "src" / "a.py").write_text(FIVE_LINES, encoding="utf-8")
    _git(repo, "commit", "-am", "five lines")
    source_rev = _git(repo, "rev-parse", "HEAD").stdout.strip()
    _git(repo, "push", "origin", "main")
    _git(repo, "branch", "-f", BRANCH, source_rev)
    _git(repo, "push", "-f", "origin", BRANCH)

    # main moves on after source_rev.
    (repo / "src" / "a.py").write_text(main_edit, encoding="utf-8")
    if extra_main_file:
        (repo / "docs").mkdir(exist_ok=True)
        (repo / "docs" / "other.md").write_text("from main\n", encoding="utf-8")
        _git(repo, "add", "docs/other.md")
    _git(repo, "commit", "-am", "main moves")
    _git(repo, "push", "origin", "main")

    # The lane's required pre-PR step: a normal merge of main into the branch.
    _git(repo, "checkout", BRANCH)
    _git(repo, "merge", "--no-ff", "--no-edit", "main")
    head = _git(repo, "rev-parse", "HEAD").stdout.strip()
    _git(repo, "push", "origin", BRANCH)
    _git(repo, "checkout", "main")
    return repo, remote, source_rev, head


def _payload(state: Path, dry_run: bool) -> dict:
    base = state / "verify-results"
    path = (base / "dry-run" if dry_run else base) / f"{ATTEMPT_ID}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _clean(repo: Path) -> bool:
    return _git(repo, "status", "--porcelain").stdout.strip() == ""


def test_a_source_rev_patch_is_three_way_applied_onto_a_head_that_merged_main(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    repo, remote, source_rev, head = _setup_moved_head(
        tmp_path, "a = 10\nb = 2\nc = 3\nd = 4\ne = 5\n"
    )
    state = tmp_path / "state"
    _lease(state, source_rev)
    client = FakeClient(_result(PATCH_LINE_3, base_rev=source_rev))

    rc = _invoke(_ctx(client), _verify_argv(repo, state, "--dry-run"))
    out = capsys.readouterr().out

    assert rc == 0, out
    assert "patch_failed" not in out
    # Both changes are present: main's line 1 and the worker's line 3.
    assert (repo / "src" / "a.py").read_text(encoding="utf-8") == (
        "a = 10\nb = 2\nc = 30\nd = 4\ne = 5\n"
    )
    payload = _payload(state, dry_run=True)
    assert payload["ok"] is True
    assert payload["files"] == ["src/a.py"]
    assert payload["evidence"]["apply"] == "three_way"
    assert payload["evidence"]["source_rev"] == source_rev
    # Dry run: nothing committed or pushed.
    assert _git(repo, "rev-parse", BRANCH).stdout.strip() == head
    assert _git(remote, "rev-parse", f"refs/heads/{BRANCH}").stdout.strip() == head


def test_a_three_way_conflict_is_refused_and_leaves_the_worktree_clean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    # main changed the same line the worker changed: a real conflict.
    repo, remote, source_rev, head = _setup_moved_head(
        tmp_path, "a = 1\nb = 2\nc = 31\nd = 4\ne = 5\n"
    )
    state = tmp_path / "state"
    _lease(state, source_rev)
    client = FakeClient(_result(PATCH_LINE_3, base_rev=source_rev))

    rc = _invoke(_ctx(client), _verify_argv(repo, state, "--dry-run"))
    out = capsys.readouterr().out

    assert rc != 0
    assert "patch_failed" in out
    _git(repo, "checkout", BRANCH)
    text = (repo / "src" / "a.py").read_text(encoding="utf-8")
    assert "<<<<<<<" not in text and ">>>>>>>" not in text
    assert text == "a = 1\nb = 2\nc = 31\nd = 4\ne = 5\n"
    assert _clean(repo), _git(repo, "status", "--porcelain").stdout
    assert _git(repo, "diff", "--cached", "--name-only").stdout.strip() == ""
    assert _git(repo, "rev-parse", "HEAD").stdout.strip() == head
    assert _git(remote, "rev-parse", f"refs/heads/{BRANCH}").stdout.strip() == head
    payload = _payload(state, dry_run=True)
    assert payload["ok"] is False


def test_a_patch_that_applies_directly_records_the_direct_mode(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    repo, _remote, base_sha = _repo(tmp_path)
    state = tmp_path / "state"
    _lease(state, base_sha)
    patch = """diff --git a/src/a.py b/src/a.py
--- a/src/a.py
+++ b/src/a.py
@@ -1 +1,2 @@
 value = 1
+value = 2
"""
    client = FakeClient(_result(patch, base_rev=base_sha))

    rc = _invoke(_ctx(client), _verify_argv(repo, state, "--dry-run"))
    out = capsys.readouterr().out

    assert rc == 0, out
    assert _payload(state, dry_run=True)["evidence"]["apply"] == "direct"


def test_three_way_counts_only_the_patch_files_not_what_main_brought_in(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    # The merge of main added docs/other.md; it is committed on the head and is
    # not part of the worker's change, so it is neither changed nor in scope.
    repo, _remote, source_rev, _head = _setup_moved_head(
        tmp_path, "a = 10\nb = 2\nc = 3\nd = 4\ne = 5\n", extra_main_file=True
    )
    state = tmp_path / "state"
    _lease(state, source_rev)
    client = FakeClient(_result(PATCH_LINE_3, base_rev=source_rev))

    rc = _invoke(_ctx(client), _verify_argv(repo, state, "--dry-run"))
    out = capsys.readouterr().out

    assert rc == 0, out
    payload = _payload(state, dry_run=True)
    assert payload["files"] == ["src/a.py"]
    assert payload["evidence"]["diffstat"] == {"files": 1, "added": 1, "deleted": 1}


def test_a_three_way_run_commits_the_merged_result_and_pushes_only_the_branch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    repo, remote, source_rev, head = _setup_moved_head(
        tmp_path, "a = 10\nb = 2\nc = 3\nd = 4\ne = 5\n"
    )
    state = tmp_path / "state"
    _lease(state, source_rev)
    client = FakeClient(_result(PATCH_LINE_3, base_rev=source_rev))
    main_before = _git(remote, "rev-parse", "refs/heads/main").stdout.strip()

    rc = _invoke(_ctx(client), _verify_argv(repo, state))
    out = capsys.readouterr().out

    assert rc == 0, out
    payload = _payload(state, dry_run=False)
    sha = payload["sha"]
    assert payload["evidence"]["apply"] == "three_way"
    assert _git(remote, "rev-parse", f"refs/heads/{BRANCH}").stdout.strip() == sha
    assert _git(remote, "rev-parse", "refs/heads/main").stdout.strip() == main_before
    # One new commit on top of the merged head, carrying the merged file.
    assert _git(repo, "rev-parse", f"{sha}^").stdout.strip() == head
    assert _git(repo, "show", f"{sha}:src/a.py").stdout == "a = 10\nb = 2\nc = 30\nd = 4\ne = 5\n"
    changed = _git(repo, "diff", "--name-only", head, sha).stdout.split()
    assert changed == ["src/a.py"]
