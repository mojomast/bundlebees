"""Approved acceptance tests for a repo-aware ``supersedes`` check on validate.

Written before the implementation (RED). ``contract validate`` must refuse a
contract whose ``supersedes`` names a contract file that is not present under
``.rizzstack/contracts`` at the validated revision, and must say so with a named
code plus a message that points at ``notes`` and an empty ``supersedes``.

The check is repo-aware: the revision is the validated revision in the given
repository (its HEAD), not whatever happens to be in the working tree.
Everything is offline: a temporary git repository, no remote.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from bundlebees_plugin import contract as acdd

ID = "contract-validate-supersedes"
TEST_ID = "tests/test_contract_validate_supersedes.py::test_supersedes_resolution"
PREDECESSOR = "a" * 64
ABSENT = "b" * 64


def _git(repo: Path, *argv: str) -> str:
    return subprocess.run(
        ["git", *argv], cwd=repo, text=True, capture_output=True, check=True
    ).stdout.strip()


def _repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "user.email", "t@example.invalid")
    (repo / "src").mkdir()
    (repo / "src" / "a.py").write_text("value = 1\n", encoding="utf-8")
    contracts = repo / ".rizzstack" / "contracts"
    contracts.mkdir(parents=True)
    (contracts / f"{PREDECESSOR}.json").write_text(
        json.dumps({"contract_version": "acdd/1", "id": "predecessor"}) + "\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base with one predecessor contract")
    return repo, _git(repo, "rev-parse", "HEAD")


def _contract(source_rev: str, **overrides) -> dict:
    data = {
        "contract_version": "acdd/1",
        "id": ID,
        "title": "a supersedes hash resolves at the validated revision",
        "outcome": {"summary": "validate is repo-aware", "observable_behavior": ["validate refuses a missing predecessor"]},
        "interfaces": [{"name": "check_supersedes_at_revision", "kind": "other", "change": "add"}],
        "acceptance_criteria": [
            {
                "id": "AC-001",
                "given": "a contract naming a predecessor",
                "when": "it is validated against a revision",
                "then": "the predecessor file must exist there",
                "verification": "test",
                "tests": [TEST_ID],
            },
        ],
        "scope": {
            "assigned_files": ["bundlebees_plugin/contract.py", "bundlebees_plugin/acdd_cli.py"],
            "test_files": ["tests/test_contract_validate_supersedes.py"],
            "prohibited": [".rizzstack/**", "CHANGELOG.md", "tests/test_cli_acdd.py"],
        },
        "source_rev": source_rev,
        "tdd": {"applicable": True, "test_first": True},
        "verification": {"independent": True},
        "evidence_required": ["red", "green"],
        "authorization": {"human_gates": ["merge", "tag", "release", "deploy", "publish"]},
        "notes": ["If no predecessor file is needed, drop supersedes."],
    }
    data.update(overrides)
    return data


def _check():
    fn = getattr(acdd, "check_supersedes_at_revision", None)
    assert callable(fn), "contract.validate has no repo-aware supersedes check"
    return fn


def test_a_supersedes_hash_present_at_the_revision_is_accepted(tmp_path):
    repo, rev = _repo(tmp_path)
    contract = acdd.validate_contract(_contract(rev, supersedes=[PREDECESSOR]))
    assert _check()(contract, repo)["resolved"] == [PREDECESSOR]


def test_a_supersedes_hash_absent_at_the_revision_is_refused(tmp_path):
    repo, rev = _repo(tmp_path)
    contract = acdd.validate_contract(_contract(rev, supersedes=[ABSENT]))
    with pytest.raises(acdd.ContractError) as caught:
        _check()(contract, repo)
    assert caught.value.code == "supersedes_not_at_revision"


def test_the_refusal_names_the_hash_and_points_at_notes_and_an_empty_supersedes(tmp_path):
    repo, rev = _repo(tmp_path)
    contract = acdd.validate_contract(_contract(rev, supersedes=[ABSENT]))
    with pytest.raises(acdd.ContractError) as caught:
        _check()(contract, repo)
    message = str(caught.value)
    assert ABSENT in message
    assert "notes" in message
    assert "supersedes: []" in message


def test_a_file_only_in_the_working_tree_is_not_at_the_revision(tmp_path):
    repo, rev = _repo(tmp_path)
    (repo / ".rizzstack" / "contracts" / f"{ABSENT}.json").write_text("{}", encoding="utf-8")
    contract = acdd.validate_contract(_contract(rev, supersedes=[ABSENT]))
    with pytest.raises(acdd.ContractError) as caught:
        _check()(contract, repo)
    assert caught.value.code == "supersedes_not_at_revision"


def test_a_contract_without_supersedes_is_unchanged(tmp_path):
    repo, rev = _repo(tmp_path)
    contract = acdd.validate_contract(_contract(rev))
    assert _check()(contract, repo)["resolved"] == []


def test_an_existing_contract_with_supersedes_still_validates(tmp_path):
    repo, rev = _repo(tmp_path)
    data = _contract(rev, supersedes=[PREDECESSOR])
    validated = acdd.validate_contract(data)
    assert validated["supersedes"] == [PREDECESSOR]
