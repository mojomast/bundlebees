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
_GIT_SELECTION_VARIABLES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_CEILING_DIRECTORIES",
)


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


def _unique_pairs(pairs: list[tuple[Any, Any]]) -> dict[Any, Any]:
    """Build an object, refusing a duplicate key instead of keeping the last."""

    seen: set[Any] = set()
    for key, _value in pairs:
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(key)
    return dict(pairs)


def _read_map_document(config_path: str | os.PathLike[str] | None) -> Mapping[Any, Any]:
    """Read ``config_path`` as a JSON object, refusing anything else."""

    if config_path is None or str(config_path) == "":
        raise ConfigRefused("a repository map path is required")

    try:
        raw = Path(config_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigRefused(f"repository map {config_path} could not be read: {exc}") from None
    except (UnicodeDecodeError, ValueError) as exc:
        raise ConfigRefused(
            f"repository map {config_path} is not valid UTF-8 text: {exc}"
        ) from None

    try:
        document = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (TypeError, ValueError) as exc:
        raise ConfigRefused(f"repository map {config_path} is not valid JSON: {exc}") from None

    if not isinstance(document, Mapping):
        raise ConfigRefused(f"repository map {config_path} must be a JSON object")
    return document


def _check_admitted_keys(config_path: Any, document: Mapping[Any, Any]) -> None:
    unknown = sorted(str(key) for key in document if key not in _MAP_KEYS)
    if unknown:
        names = ", ".join(repr(key) for key in unknown)
        raise ConfigRefused(
            f"repository map {config_path} has unknown key(s): {names}; "
            f"admitted keys are {', '.join(sorted(_MAP_KEYS))}"
        )


def _check_version(config_path: Any, document: Mapping[Any, Any]) -> None:
    if "version" not in document:
        raise ConfigRefused(
            f"repository map {config_path} is missing required key 'version'"
        )
    version = document["version"]
    if type(version) is not int or version != _MAP_VERSION:  # noqa: E721 - bool is not 1
        raise ConfigRefused(
            f"repository map {config_path} has unsupported version {version!r}; "
            f"version must be the integer {_MAP_VERSION}"
        )


def _check_repository_path(config_path: Any, name: str, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigRefused(
            f"repository map {config_path} repository {name!r} must map to a path string"
        )
    if not os.path.isabs(value):
        raise ConfigRefused(
            f"repository map {config_path} repository {name!r} path must be absolute"
        )
    return value


def _check_repositories(config_path: Any, document: Mapping[Any, Any]) -> dict[str, str]:
    if "repos" not in document:
        raise ConfigRefused(f"repository map {config_path} is missing required key 'repos'")
    repos = document["repos"]
    if not isinstance(repos, Mapping):
        raise ConfigRefused(f"repository map {config_path} field 'repos' must be an object")

    resolved: dict[str, str] = {}
    for name, value in repos.items():
        if not isinstance(name, str) or not name:
            raise ConfigRefused(
                f"repository map {config_path} has a non-string repository name"
            )
        resolved[name] = _check_repository_path(config_path, name, value)
    return resolved


def load_repo_map(config_path: str | os.PathLike[str] | None) -> dict[str, str]:
    """Read a repository map and return its ``repos`` mapping.

    The document is a JSON object with exactly two required top-level keys:
    ``version`` (the integer 1, never ``true`` or ``1.0``) and ``repos`` (a
    mapping of repository name to an absolute local path).  An unknown key is
    refused by name, and a missing ``version`` or ``repos`` is refused rather
    than defaulted.
    """

    document = _read_map_document(config_path)
    _check_admitted_keys(config_path, document)
    _check_version(config_path, document)
    return _check_repositories(config_path, document)


def _git_environment() -> dict[str, str]:
    """The process environment without any repository-selection variable."""

    return {
        key: value
        for key, value in os.environ.items()
        if key not in _GIT_SELECTION_VARIABLES
    }


def probe_git_repository(path: Path) -> str | None:
    """Return ``None`` for a git repository, else a refusal code.

    ``git_unavailable`` means the probe could not run at all (no git binary, a
    timeout, or a spawn failure); ``not_a_git_repo`` means git ran and said no.
    """

    try:
        completed = subprocess.run(
            ["git", "-C", os.fspath(path), "rev-parse", "--show-toplevel"],
            capture_output=True,
            timeout=10,
            check=False,
            env=_git_environment(),
        )
    except (OSError, subprocess.SubprocessError):
        return "git_unavailable"
    if completed.returncode < 0:
        # killed by a signal: the probe did not run to a verdict
        return "git_unavailable"
    if completed.returncode != 0:
        return "not_a_git_repo"
    raw = completed.stdout or b""
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if not raw:
        return "not_a_git_repo"
    toplevel = os.fsdecode(raw)
    # a subdirectory of another repository is not the requested repository
    if os.path.realpath(toplevel) != os.path.realpath(path):
        return "not_a_git_repo"
    return None


def _coerce_path(value: Any) -> str:
    try:
        return os.fsdecode(value)
    except TypeError:
        return ""


def _resolve_path(value: Any) -> dict[str, Any]:
    raw = _coerce_path(value)
    # Absoluteness is judged on the supplied string, before any expansion, so
    # a ``~``-relative path is refused instead of silently widened.
    if not raw or not os.path.isabs(raw):
        return _refusal(
            "not_a_path",
            "path must be an absolute local directory; "
            "for a configured repository name use repo=<name>",
        )

    candidate = Path(raw)
    if not candidate.exists():
        return _refusal(
            "path_not_found",
            f"local path {raw} does not exist; pass an existing directory "
            "or use repo=<name> for a configured repository",
        )
    if not candidate.is_dir():
        return _refusal(
            "not_a_path",
            f"local path {raw} is not a directory; "
            "pass a repository directory or use repo=<name>",
        )
    probe = probe_git_repository(candidate)
    if probe == "git_unavailable":
        return _refusal(
            "git_unavailable",
            f"git could not be run to inspect {raw}; "
            "check that git is installed and responsive",
        )
    if probe is not None:
        return _refusal(
            "not_a_git_repo",
            f"local path {raw} is not a git repository; "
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


def _request_refusal(
    path: Any,
    repo: Any,
    kind: str | None,
) -> dict[str, Any] | None:
    """Validate the argument shape, returning a refusal or ``None``."""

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

    shape = "path" if path is not None else "repo"
    if kind is not None and kind != shape:
        return _refusal(
            "bad_kind",
            f"kind {kind!r} does not match the supplied {shape}= argument; "
            f"use kind={shape}",
        )
    return None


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
    be one of ``KINDS`` and must agree with the argument actually supplied.
    The result is either ``{"ok": True, "target": ...}`` or a structured
    refusal carrying ``error``, ``detail`` and the accepted argument shapes.
    """

    refusal = _request_refusal(path, repo, kind)
    if refusal is not None:
        return refusal

    if path is not None:
        return _resolve_path(path)

    if not isinstance(repo, str) or not repo:
        return _refusal(
            "repo_not_mapped",
            "repo must be a non-empty name from the configured map",
            mapped=[],
        )
    return _resolve_repo_name(repo, config_path)


_UNMERGED_PAIRS = frozenset({"DD", "AU", "UD", "UA", "DU", "AA", "UU"})


def _porcelain_record_ok(line: str) -> bool:
    """A record is a valid porcelain v1 ``XY`` combination, a space and a path.

    * a blank index column carries a worktree state: `` M``, `` T``, `` D``, `` R``;
    * a staged add/modify/rename/copy/type-change may also carry a worktree
      state: ``MTADRC`` x `` MTD``;
    * a staged deletion (``D ``) has no worktree entry, so ``DM``/``DT`` never occur;
    * intent-to-add `` A``, untracked ``??``, ignored ``!!``, and the seven
      unmerged pairs stand alone; a blank pair is not a record.
    """

    if len(line) < 4 or line[2] != " ":
        return False
    pair = line[:2]
    x, y = pair[0], pair[1]
    if pair in ("??", "!!") or pair in _UNMERGED_PAIRS:
        return True
    if x == " ":
        return y in " MTDR"
    if x == "D":
        return y == " "
    return x in "MTARC" and y in " MTD"


def porcelain_modified_count(text: str) -> int:
    """Count paths with ``M`` in either porcelain status column.

    The whole status string is validated, not just the matching lines: a
    non-``str`` input is a ``TypeError``, and a non-empty record that is not a
    two-column status field is a ``ValueError``.  A blank record (such as the
    trailing line of a double-terminated string) is not a record at all.
    """

    if not isinstance(text, str):
        raise TypeError(f"porcelain status text must be str, not {type(text).__name__}")

    count = 0
    for line in text.splitlines():
        if not line:
            continue
        if not _porcelain_record_ok(line):
            raise ValueError(
                f"malformed porcelain status record {line!r}: expected a two-column "
                "porcelain status, a space and a non-empty path"
            )
        if "M" in line[:2]:
            count += 1
    return count


def is_gateway_process(argv: Iterable[str]) -> bool:
    """True iff the basename of ``argv[0]`` is the gateway executable."""

    if argv is None or isinstance(argv, (str, bytes)):
        return False
    try:
        first = next(iter(argv), None)
    except TypeError:
        return False
    if not isinstance(first, (str, bytes, os.PathLike)):
        return False
    try:
        name = os.fsdecode(os.path.basename(os.fspath(first)))
    except TypeError:
        return False
    return name == GATEWAY_EXECUTABLE
