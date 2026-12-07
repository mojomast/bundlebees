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
* the paths come only from a frozen contract the owner's process landed: the
  contract in the lease's brief must be hash-consistent, AND the same contract
  file and a lease naming its hash must both be on the repository's trusted
  default branch (``origin/HEAD``, ``origin/main`` or ``origin/master``, the refs
  the integrate command already trusts). A lease reaches that branch only through
  the lease-tamper gate's reviewed merge, so a self-consistent contract that was
  never landed sanctions nothing (r2, answering the host review of bundlebees#390);
* and that lease must apply to this verification: its ``branch`` and
  ``source_rev`` must equal the branch and source revision verify was asked
  about, so a valid lease for some other slice or revision sanctions nothing
  (r3, answering the second host review of #390).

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


def _frozen_contract(assigned_files: list[str]) -> tuple[dict, str]:
    """A frozen contract assigning *assigned_files*, and its hash."""
    from bundlebees_plugin import contract as acdd

    template = json.loads(CONTRACT_TEMPLATE.read_text(encoding="utf-8"))
    document = copy.deepcopy(template)
    document["scope"]["assigned_files"] = list(assigned_files)
    review = dict(document["review"])
    document.pop("review")
    sha = acdd.contract_sha256(document)
    review["contract_sha256"] = sha
    document["review"] = review
    return document, sha


def _frozen_record(assigned_files: list[str]) -> dict:
    """A lease record whose brief carries a frozen contract assigning *assigned_files*."""
    document, _sha = _frozen_contract(assigned_files)
    return {"brief": {"contract": document, "source_rev": document["source_rev"]}}


SLICE_BRANCH = "feat/fixture-slice"


def _landed_repo(tmp_path: Path, record: dict, *, contract=True, lease=True, lease_sha=None,
                 lease_branch=SLICE_BRANCH, lease_rev=None,
                 remote_ref="refs/remotes/origin/main") -> Path:
    """A repository whose trusted branch carries the record's contract and/or lease."""
    from bundlebees_plugin import contract as acdd

    document = record["brief"]["contract"]
    sha = document["review"]["contract_sha256"]
    files = {"README.md": "fixture\n"}
    if contract:
        files[f".rizzstack/contracts/{sha}.json"] = json.dumps(document, indent=2, sort_keys=True)
    if lease:
        files[f".rizzstack/leases/{document['id']}.json"] = json.dumps(
            {"contract_sha256": lease_sha or sha, "contract_id": document["id"], "branch": lease_branch,
             "source_rev": lease_rev or document["source_rev"]}, indent=2
        )
    repo, head = _repo(tmp_path, files)
    _git(repo, "update-ref", remote_ref, head)
    assert acdd.contract_sha256(document) == sha
    return repo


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


def _paths(record, repo, *, ref="origin/main", source_rev=None, branch=SLICE_BRANCH):
    """sanctioned_scan_paths for the verification of SLICE_BRANCH at the contract's source_rev."""
    from bundlebees_plugin import acdd_cli

    contract = (record.get("brief") or {}).get("contract") or {}
    rev = source_rev if source_rev is not None else contract.get("source_rev")
    return acdd_cli.sanctioned_scan_paths(record, repo, ref, source_rev=rev, branch=branch)


def test_the_sanctioned_paths_are_the_landed_contracts_exact_assigned_files(tmp_path: Path):
    from bundlebees_plugin import acdd_cli

    record = _frozen_record([WORKFLOW, "pkg/module.py", ".github/workflows/*.yml"])
    repo = _landed_repo(tmp_path, record)
    assert _paths(record, repo) == (WORKFLOW, "pkg/module.py")


def test_a_record_without_a_contract_sanctions_nothing(tmp_path: Path):
    from bundlebees_plugin import acdd_cli

    repo = _landed_repo(tmp_path, _frozen_record([WORKFLOW]))
    assert _paths({}, repo) == ()
    assert _paths({"brief": {"source_rev": "0" * 40}}, repo) == ()


def test_a_contract_whose_hash_does_not_match_sanctions_nothing(tmp_path: Path):
    from bundlebees_plugin import acdd_cli

    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record)
    record["brief"]["contract"]["scope"]["assigned_files"].append(OTHER_WORKFLOW)  # edited after freezing
    assert _paths(record, repo) == ()


def test_a_self_consistent_contract_never_landed_sanctions_nothing(tmp_path: Path):
    from bundlebees_plugin import acdd_cli

    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record, contract=False, lease=False)
    assert _paths(record, repo) == ()


def test_a_landed_contract_without_its_lease_sanctions_nothing(tmp_path: Path):
    from bundlebees_plugin import acdd_cli

    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record, lease=False)
    assert _paths(record, repo) == ()


def test_a_lease_naming_another_hash_sanctions_nothing(tmp_path: Path):
    from bundlebees_plugin import acdd_cli

    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record, lease_sha="f" * 64)
    assert _paths(record, repo) == ()


def test_no_repository_or_an_unknown_ref_sanctions_nothing(tmp_path: Path):
    from bundlebees_plugin import acdd_cli

    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record)
    assert _paths(record, None) == ()
    assert _paths(record, repo, ref="origin/no-such-branch") == ()


def test_a_lease_for_another_branch_sanctions_nothing(tmp_path: Path):
    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record, lease_branch="feat/some-other-slice")
    assert _paths(record, repo) == ()


def test_a_lease_for_another_source_revision_sanctions_nothing(tmp_path: Path):
    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record, lease_rev="e" * 40)
    assert _paths(record, repo) == ()


def test_without_the_branch_or_source_revision_nothing_is_sanctioned(tmp_path: Path):
    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record)
    assert _paths(record, repo) == (WORKFLOW,)
    assert _paths(record, repo, branch=None) == ()
    assert _paths(record, repo, branch="") == ()
    assert _paths(record, repo, source_rev="") == ()
    assert _paths(record, repo, source_rev="d" * 40) == ()


def test_cli_verify_passes_the_sanctioned_paths_to_the_scan(tmp_path: Path, monkeypatch):
    from bundlebees_plugin import cli, verify_local

    seen = {}

    def fake_check(patch, repo_root=None, source_rev=None, assigned_paths=()):
        seen["assigned_paths"] = tuple(assigned_paths)
        raise verify_local.VerifyError("test_subversion", "stop here", "fixture")

    monkeypatch.setattr(verify_local, "check_patch_subversion", fake_check)
    record = _frozen_record([WORKFLOW])
    repo = _landed_repo(tmp_path, record)  # trusted branch reached as origin/main
    source_rev = record["brief"]["contract"]["source_rev"]
    with pytest.raises(Exception):
        cli.scan_subversion_for_verify("diff --git a/x b/x\n", repo, source_rev, record, branch=SLICE_BRANCH)
    assert seen["assigned_paths"] == (WORKFLOW,)
    seen.clear()
    with pytest.raises(Exception):
        cli.scan_subversion_for_verify("diff --git a/x b/x\n", repo, source_rev, record, branch="feat/elsewhere")
    assert seen["assigned_paths"] == ()


# ---------------------------------------------------------------- AC-004 (regression)


def test_without_assigned_paths_an_added_workflow_line_is_subversion(tmp_path: Path):
    from bundlebees_plugin import subversion_scan

    repo, base, patch = _workflow_repo(tmp_path)
    findings = subversion_scan.scan_for_verify(patch, repo, base)
    assert ("workflow", WORKFLOW) in _kinds(findings)
