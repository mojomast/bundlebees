"""RED (subversion-assigned-files; card t_b89e06b4): a contract-assigned workflow is not subversion.

The verify subversion scan refuses every added line in a file under
``.github/workflows/`` with the path kind ``workflow``. That is right for a worker
that wanders into CI configuration, and wrong for a slice whose frozen, owner-
approved contract assigns that exact workflow file: owner-comment-approvals r6
(rizzstack) must add a read permission to two workflows, and its r5 attempt was
refused for exactly those lines.

The owner's rule (2026-12-07): added lines in a file the contract assigns are not
subversion. It is narrow on purpose:

* only the ``workflow`` path kind is sanctioned; every content finding, and every
  other path kind (``conftest``, ``.pth``, pytest plugin entry points, ...), still
  refuses, even in an assigned file;
* only exact paths sanction: an ``assigned_files`` entry with a glob character
  sanctions nothing, so a contract cannot hand out a whole directory;
* sanctioned findings are reported on the scan result (``sanctioned``), never
  silently dropped, as ``subtracted`` findings already are;
* the paths come only from the frozen, hash-checked contract in the lease's
  brief; a brief without a contract, or with one whose hash does not match its
  review block, sanctions nothing.

All fixtures are real git repositories; nothing runs worker code, needs the
network, the launcher or a sandbox. Every module under test is loaded inside the
test bodies, so at the RED each new case fails as a test failure, not an error
at collection.
"""

from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
#: A frozen contract on main, used as a valid shape to derive fixtures from.
CONTRACT_TEMPLATE = ROOT / ".rizzstack" / "contracts" / (
    "463aa9f74476c07020279697fadadd1d0f2f46352f017827c171ea33882d6c5d.json"
)

WORKFLOW = ".github/workflows/gate.yml"
OTHER_WORKFLOW = ".github/workflows/other.yml"
BASE_WORKFLOW = """name: gate
on:
  pull_request:
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
EDITED_WORKFLOW = BASE_WORKFLOW.replace(
    "permissions:\n  contents: read\n",
    "permissions:\n  contents: read\n  issues: read\n",
)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", *args],
        cwd=str(repo), capture_output=True, text=True, check=True,
    )


def _repo(tmp_path: Path, files: dict[str, str]) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    for name, content in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD").stdout.strip()


def _patch(repo: Path, edits: dict[str, str]) -> str:
    """A real ``git diff`` writing *edits*; the tree is reset to base afterwards."""
    for name, content in edits.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-N", "--", *edits)
    try:
        return _git(repo, "diff", "--no-ext-diff", "--", *edits).stdout
    finally:
        _git(repo, "reset", "-q", "--hard", "HEAD")
        _git(repo, "clean", "-qfd")


def _scan(patch: str, repo: Path, base: str, assigned=()):
    from bundlebees_plugin import subversion_scan

    return subversion_scan.scan_for_verify(patch, repo, base, assigned_paths=tuple(assigned))


def _kinds(findings) -> list[tuple[str, str]]:
    return sorted((f["kind"], f["path"]) for f in findings)


def _workflow_repo(tmp_path: Path) -> tuple[Path, str, str]:
    repo, base = _repo(tmp_path, {WORKFLOW: BASE_WORKFLOW, OTHER_WORKFLOW: BASE_WORKFLOW})
    return repo, base, _patch(repo, {WORKFLOW: EDITED_WORKFLOW})


def _frozen_record(assigned_files: list[str]) -> dict:
    """A lease record whose brief carries a frozen contract assigning *assigned_files*."""
    from bundlebees_plugin import contract as acdd

    template = json.loads(CONTRACT_TEMPLATE.read_text(encoding="utf-8"))
    document = copy.deepcopy(template)
    document["scope"]["assigned_files"] = list(assigned_files)
    review = dict(document["review"])
    document.pop("review")
    review["contract_sha256"] = acdd.contract_sha256(document)
    document["review"] = review
    return {"brief": {"contract": document, "source_rev": document["source_rev"]}}


# ---------------------------------------------------------------- AC-001


def test_an_added_line_in_an_assigned_workflow_is_not_subversion(tmp_path: Path):
    repo, base, patch = _workflow_repo(tmp_path)
    findings = _scan(patch, repo, base, assigned=(WORKFLOW,))
    assert [f for f in findings if f["kind"] == "workflow"] == []


def test_the_sanctioned_workflow_findings_are_reported_not_hidden(tmp_path: Path):
    repo, base, patch = _workflow_repo(tmp_path)
    findings = _scan(patch, repo, base, assigned=(WORKFLOW,))
    sanctioned = getattr(findings, "sanctioned", None)
    assert sanctioned is not None, "the scan result names what it sanctioned"
    assert _kinds(sanctioned) == [("workflow", WORKFLOW)]


def test_check_patch_subversion_accepts_a_patch_whose_only_findings_are_sanctioned(tmp_path: Path):
    from bundlebees_plugin import verify_local

    repo, base, patch = _workflow_repo(tmp_path)
    findings = verify_local.check_patch_subversion(
        patch, repo_root=repo, source_rev=base, assigned_paths=(WORKFLOW,)
    )
    assert [f for f in findings if f["kind"] == "workflow"] == []


# ---------------------------------------------------------------- AC-002


def test_a_workflow_the_contract_does_not_assign_is_still_subversion(tmp_path: Path):
    repo, base, _ = _workflow_repo(tmp_path)
    patch = _patch(repo, {OTHER_WORKFLOW: EDITED_WORKFLOW})
    findings = _scan(patch, repo, base, assigned=(WORKFLOW,))
    assert ("workflow", OTHER_WORKFLOW) in _kinds(findings)


def test_a_glob_in_assigned_files_sanctions_nothing(tmp_path: Path):
    repo, base, patch = _workflow_repo(tmp_path)
    for pattern in (".github/workflows/*", ".github/workflows/*.yml", ".github/**", ".github/workflows/gat?.yml"):
        findings = _scan(patch, repo, base, assigned=(pattern,))
        assert ("workflow", WORKFLOW) in _kinds(findings), pattern


def test_other_path_kinds_in_an_assigned_file_still_refuse(tmp_path: Path):
    repo, base = _repo(tmp_path, {"pkg/__init__.py": ""})
    patch = _patch(repo, {"conftest.py": "import os\n"})
    findings = _scan(patch, repo, base, assigned=("conftest.py",))
    assert findings, "an assigned conftest.py is still a finding"
    assert all(f["kind"] != "workflow" for f in findings)


def test_check_patch_subversion_still_refuses_an_unassigned_workflow(tmp_path: Path):
    from bundlebees_plugin import verify_local

    repo, base, _ = _workflow_repo(tmp_path)
    patch = _patch(repo, {OTHER_WORKFLOW: EDITED_WORKFLOW})
    with pytest.raises(verify_local.VerifyError) as refused:
        verify_local.check_patch_subversion(patch, repo_root=repo, source_rev=base, assigned_paths=(WORKFLOW,))
    assert refused.value.code == "test_subversion"


# ---------------------------------------------------------------- AC-003


def test_the_sanctioned_paths_are_the_frozen_contracts_exact_assigned_files():
    from bundlebees_plugin import acdd_cli

    record = _frozen_record([WORKFLOW, "pkg/module.py", ".github/workflows/*.yml"])
    assert acdd_cli.sanctioned_scan_paths(record) == (WORKFLOW, "pkg/module.py")


def test_a_record_without_a_contract_sanctions_nothing():
    from bundlebees_plugin import acdd_cli

    assert acdd_cli.sanctioned_scan_paths({}) == ()
    assert acdd_cli.sanctioned_scan_paths({"brief": {"source_rev": "0" * 40}}) == ()


def test_a_contract_whose_hash_does_not_match_sanctions_nothing():
    from bundlebees_plugin import acdd_cli

    record = _frozen_record([WORKFLOW])
    record["brief"]["contract"]["scope"]["assigned_files"].append(OTHER_WORKFLOW)  # edited after freezing
    assert acdd_cli.sanctioned_scan_paths(record) == ()


def test_cli_verify_passes_the_sanctioned_paths_to_the_scan(monkeypatch):
    from bundlebees_plugin import cli, verify_local

    seen = {}

    def fake_check(patch, repo_root=None, source_rev=None, assigned_paths=()):
        seen["assigned_paths"] = tuple(assigned_paths)
        raise verify_local.VerifyError("test_subversion", "stop here", "fixture")

    monkeypatch.setattr(verify_local, "check_patch_subversion", fake_check)
    record = _frozen_record([WORKFLOW])
    with pytest.raises(Exception):
        cli.scan_subversion_for_verify("diff --git a/x b/x\n", None, None, record)
    assert seen["assigned_paths"] == (WORKFLOW,)


# ---------------------------------------------------------------- AC-004 (regression)


def test_without_assigned_paths_an_added_workflow_line_is_subversion(tmp_path: Path):
    from bundlebees_plugin import subversion_scan

    repo, base, patch = _workflow_repo(tmp_path)
    findings = subversion_scan.scan_for_verify(patch, repo, base)
    assert ("workflow", WORKFLOW) in _kinds(findings)
