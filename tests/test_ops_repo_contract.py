"""Typed operational primitives and repository resolution (PERF-P2).

The contract is about refusing to guess. ``path`` and ``repo`` are distinct
shapes, a repository name resolves only through a configured map, a map file
admits only its known keys, and every refusal names the shapes it accepts.
Alongside the resolver the package owns two classifications that recovery
loops depended on: a porcelain ``M`` counts as modified wherever it appears in
the status column, and a gateway process is identified by ``argv[0]`` — never
by a substring of the command text.

Everything is built in a temporary directory with a throwaway git repository,
so the suite runs from a clean checkout with no home-directory path and no
live configuration.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

try:  # the module is the slice; a missing import must fail in the bodies below
    from bundlebees_plugin import ops_repo
except Exception:  # pragma: no cover - exercised only at the RED revision
    ops_repo = None

ACCEPTED = ("kind", "path", "repo")


def _ops():
    assert ops_repo is not None, "bundlebees_plugin.ops_repo must exist"
    return ops_repo


@pytest.fixture()
def repo_root(tmp_path: Path) -> Path:
    root = tmp_path / "work"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / "a.txt").write_text("a\n")
    return root


@pytest.fixture()
def config(tmp_path: Path, repo_root: Path) -> Path:
    path = tmp_path / "repos.json"
    path.write_text(json.dumps({"version": 1, "repos": {"alpha": str(repo_root)}}))
    return path


def _resolve(config: Path, **kwargs):
    return _ops().resolve_repo(config_path=str(config), **kwargs)


def test_local_path_is_accepted(config, repo_root):
    result = _resolve(config, path=str(repo_root))
    assert result["ok"] is True
    assert result["target"] == str(repo_root.resolve())


def test_mapped_repo_name_is_accepted(config, repo_root):
    result = _resolve(config, repo="alpha")
    assert result["ok"] is True
    assert result["target"] == str(repo_root.resolve())


def test_owner_slash_name_is_rejected_as_a_repo_identity(config):
    result = _resolve(config, path="mojomast/bundlebees")
    assert result["ok"] is False
    assert result["error"] == "not_a_path"
    assert "repo=" in result["detail"]
    assert result["accepted"] == ACCEPTED


def test_unknown_repo_name_is_not_guessed(config):
    result = _resolve(config, repo="mojomast/bundlebees")
    assert result["ok"] is False
    assert result["error"] == "repo_not_mapped"
    assert result["mapped"] == ["alpha"]


def test_both_arguments_is_ambiguous(config, repo_root):
    result = _resolve(config, path=str(repo_root), repo="alpha")
    assert result["ok"] is False
    assert result["error"] == "ambiguous_arguments"


def test_missing_path_is_actionable(config, tmp_path):
    result = _resolve(config, path=str(tmp_path / "does-not-exist"))
    assert result["ok"] is False
    assert result["error"] == "path_not_found"
    assert result["accepted"] == ACCEPTED


def test_non_git_directory_is_refused(config, tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    result = _resolve(config, path=str(plain))
    assert result["ok"] is False
    assert result["error"] == "not_a_git_repo"


def test_bad_kind_is_refused(config, repo_root):
    result = _resolve(config, kind="remote", path=str(repo_root))
    assert result["ok"] is False
    assert result["error"] == "bad_kind"


def test_every_error_names_the_accepted_shapes(config, tmp_path, repo_root):
    plain = tmp_path / "plain2"
    plain.mkdir()
    for kwargs in ({"path": "x/y"}, {"repo": "nope"}, {"path": str(tmp_path / "nope")},
                   {"path": str(plain)}, {"kind": "remote", "path": str(repo_root)},
                   {"path": str(repo_root), "repo": "alpha"}):
        result = _resolve(config, **kwargs)
        assert result["ok"] is False
        assert result["accepted"] == ACCEPTED


# --- the two classification defects, pinned by new tests --------------------


@pytest.mark.parametrize("text,count", [
    (" M bundlebees_plugin/cli.py\n", 1),        # unstaged worktree modification
    ("M  bundlebees_plugin/cli.py\n", 1),        # staged modification
    ("MM bundlebees_plugin/cli.py\n", 1),        # one path, still one modified path
    (" M a.py\n?? b.py\n", 1),                   # untracked is not modified
    ("A  c.py\n D d.py\n", 0),                   # added and deleted entries are not modifications
    (" D d.py\n", 0),                            # a deletion alone is not a modification
    ("AM a.py\n", 1),                            # added in the index, modified in the worktree
    ("MD a.py\n", 1),                            # modified in the index, deleted in the worktree
    ("", 0),
])
def test_porcelain_modified_count_sees_a_worktree_modification(text, count):
    assert _ops().porcelain_modified_count(text) == count


@pytest.mark.parametrize("argv,is_gateway", [
    (["/usr/local/bin/hermes-gateway", "--serve"], True),
    (["hermes-gateway"], True),
    (["bash", "-c", "grep hermes-gateway /var/log/x"], False),
    (["python3", "reviewer.py", "--name", "hermes-gateway"], False),
    ([], False),
])
def test_process_classification_uses_argv0_not_a_command_substring(argv, is_gateway):
    assert _ops().is_gateway_process(argv) is is_gateway


def test_config_allowlist_refuses_an_arbitrary_key(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"version": 1, "repos": {}, "paths": {"x": "/tmp"}}))
    with pytest.raises(_ops().ConfigRefused) as exc:
        _ops().load_repo_map(str(path))
    assert "paths" in str(exc.value)
