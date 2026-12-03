"""Typed operational primitives and repository resolution (PERF-P2).

The contract refuses to guess.  ``path`` and ``repo`` are distinct argument
shapes: a path is an absolute local directory and a repository name resolves
only through an explicitly configured map.  Every refusal returns the same
accepted shapes so a caller can correct itself from one response.

The module also owns two classifications recovery loops depend on: a porcelain
``M`` in either status column counts as one modified path, and a gateway
process is identified by the basename of ``argv[0]`` only.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Iterable, Mapping

ACCEPTED: tuple[str, ...] = ("kind", "path", "repo")
KINDS: tuple[str, ...] = ("path", "repo")
GATEWAY_EXECUTABLE = "hermes-gateway"

_MAP_KEYS = frozenset({"version", "repos"})
_MAP_VERSION = 1


class ConfigRefused(Exception):
    """A repository map is unreadable or has a key outside its allowlist."""

    code = "config_refused"

    def __init__(self, detail: str) -> None:
        self.detail = str(detail)
        super().__init__(self.detail)


def _refusal(
    error: str,
    detail: str,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "ok": False,
        "error": error,
        "detail": detail,
        "accepted": ACCEPTED,
        **extra,
    }


def load_repo_map(config_path: str | os.PathLike[str] | None) -> dict[str, str]:
    """Read a repository map and return its ``repos`` mapping.

    The document is a JSON object with exactly two admitted top-level keys:
    ``version`` (the integer 1) and ``repos`` (a mapping of repository name to
    an absolute local path).  An unknown key is refused by name.
    """

    if config_path is None or str(config_path) == "":
        raise ConfigRefused("a repository map path is required")

    try:
        raw = Path(config_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigRefused(f"repository map {config_path} could not be read: {exc}") from None

    try:
        document = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigRefused(f"repository map {config_path} is not valid JSON: {exc}") from None

    if not isinstance(document, Mapping):
        raise ConfigRefused(f"repository map {config_path} must be a JSON object")

    unknown = sorted(str(key) for key in document if key not in _MAP_KEYS)
    if unknown:
        names = ", ".join(repr(key) for key in unknown)
        raise ConfigRefused(
            f"repository map {config_path} has unknown key(s): {names}; "
            f"admitted keys are {', '.join(sorted(_MAP_KEYS))}"
        )

    version = document.get("version")
    if version != _MAP_VERSION:
        raise ConfigRefused(
            f"repository map {config_path} has unsupported version {version!r}; "
            f"version must be {_MAP_VERSION}"
        )

    repos = document.get("repos", {})
    if not isinstance(repos, Mapping):
        raise ConfigRefused(f"repository map {config_path} field 'repos' must be an object")

    resolved: dict[str, str] = {}
    for name, value in repos.items():
        if not isinstance(name, str) or not name:
            raise ConfigRefused(
                f"repository map {config_path} has a non-string repository name"
            )
        if not isinstance(value, str) or not value:
            raise ConfigRefused(
                f"repository map {config_path} repository {name!r} must map to a path string"
            )
        if not os.path.isabs(os.path.expanduser(value)):
            raise ConfigRefused(
                f"repository map {config_path} repository {name!r} path must be absolute"
            )
        resolved[name] = value
    return resolved


def _git_repository(path: Path) -> bool:
    try:
        completed = subprocess.run(
            ["git", "-C", os.fspath(path), "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def _coerce_path(value: Any) -> str:
    try:
        return os.fspath(value)
    except TypeError:
        return ""


def _resolve_path(value: Any) -> dict[str, Any]:
    raw = _coerce_path(value)
    if isinstance(raw, bytes):
        raw = os.fsdecode(raw)
    expanded = os.path.expanduser(raw) if isinstance(raw, str) else ""
    if not expanded or not os.path.isabs(expanded):
        return _refusal(
            "not_a_path",
            "path must be an absolute local directory; "
            "for a configured repository name use repo=<name>",
        )

    candidate = Path(expanded)
    if not candidate.exists():
        return _refusal(
            "path_not_found",
            f"local path {expanded} does not exist; pass an existing directory "
            "or use repo=<name> for a configured repository",
        )
    if not candidate.is_dir():
        return _refusal(
            "not_a_path",
            f"local path {expanded} is not a directory; "
            "pass a repository directory or use repo=<name>",
        )
    if not _git_repository(candidate):
        return _refusal(
            "not_a_git_repo",
            f"local path {expanded} is not a git repository; "
            "pass a git repository directory or use repo=<name>",
        )
    return {"ok": True, "target": str(candidate.resolve())}


def _resolve_repo_name(
    repo: str,
    config_path: str | os.PathLike[str] | None,
) -> dict[str, Any]:
    try:
        mapping = load_repo_map(config_path)
    except ConfigRefused as exc:
        return _refusal("config_refused", str(exc))

    candidate = mapping.get(repo)
    if candidate is None:
        return _refusal(
            "repo_not_mapped",
            f"repository {repo!r} is not in the configured map; mapped names: "
            f"{', '.join(sorted(mapping)) or '(none)'}",
            mapped=sorted(mapping),
        )

    result = _resolve_path(candidate)
    if not result["ok"]:
        result["detail"] = (
            f"configured repository {repo!r} -> {candidate}: {result['detail']}"
        )
    return result


def resolve_repo(
    *,
    path: Any = None,
    repo: Any = None,
    kind: str | None = None,
    config_path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Resolve exactly one explicit target to a local repository path.

    Supply either ``path`` (an absolute local directory) or ``repo`` (a name
    present in ``config_path``'s map), never both.  ``kind``, when given, must
    be one of ``ACCEPTED``'s target shapes.  The result is either
    ``{"ok": True, "target": ...}`` or a structured refusal carrying
    ``error``, ``detail`` and the accepted argument shapes.
    """

    if path is not None and repo is not None:
        return _refusal(
            "ambiguous_arguments",
            "name exactly one target: path=<absolute local path> or repo=<mapped name>",
        )

    if kind is not None and kind not in KINDS:
        return _refusal(
            "bad_kind",
            f"kind {kind!r} is not supported; use kind={' or kind='.join(KINDS)}",
        )

    if path is None and repo is None:
        return _refusal(
            "no_target",
            "name exactly one target: path=<absolute local path> or repo=<mapped name>",
        )

    if path is not None:
        return _resolve_path(path)

    if not isinstance(repo, str) or not repo:
        return _refusal(
            "repo_not_mapped",
            "repo must be a non-empty name from the configured map",
            mapped=[],
        )
    return _resolve_repo_name(repo, config_path)


def porcelain_modified_count(text: str) -> int:
    """Count paths with ``M`` in either porcelain status column."""

    count = 0
    for line in str(text).splitlines():
        if len(line) >= 2 and "M" in line[:2]:
            count += 1
    return count


def is_gateway_process(argv: Iterable[str]) -> bool:
    """True iff the basename of ``argv[0]`` is the gateway executable."""

    items = list(argv) if argv is not None else []
    if not items:
        return False
    first = items[0]
    if not isinstance(first, (str, bytes, os.PathLike)):
        return False
    return os.path.basename(os.fspath(first)) == GATEWAY_EXECUTABLE
