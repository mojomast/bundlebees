"""Command line interface for slop-lint."""

from __future__ import annotations

import argparse
import json
import re
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath

from slop_lint import baseline, engine

SKIP_DIRS = frozenset({"node_modules", "__pycache__", "venv", ".venv"})
SOURCE_SUFFIX = ".py"
LEASES_TREE = ".rizzstack/leases"
# The one rule a frozen test file is exempt from. A frozen RED test is fixed by
# its contract and no slice may edit it, so its complexity cannot be refactored;
# every other rule still applies to it.
FROZEN_TEST_EXEMPT_RULES = frozenset({"complexity"})
FROZEN_OPTION = "--frozen-tests-from"


class UsageError(Exception):
    """Raised for an unusable command line or input path."""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="slop-lint", description="Scan Python source for slop and ratchet it.")
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("check", help="fail on findings above the baseline")
    check.add_argument("paths", nargs="+", metavar="PATH")
    check.add_argument("--baseline", required=True, metavar="FILE")
    check.add_argument("--report-only", action="store_true", help="print findings but never fail on them")
    check.add_argument(
        "--pass-on-unpruned",
        action="store_true",
        help="do not fail when the baseline allows more findings than now occur",
    )
    _add_frozen_option(check)

    write = commands.add_parser("baseline", help="write a baseline from the current tree")
    write.add_argument("paths", nargs="+", metavar="PATH")
    write.add_argument("--write", required=True, metavar="FILE")
    _add_frozen_option(write)

    prune = commands.add_parser("prune", help="drop stale baseline counts without raising any")
    prune.add_argument("paths", nargs="+", metavar="PATH")
    prune.add_argument("--baseline", required=True, metavar="FILE")
    _add_frozen_option(prune)
    return parser


def _add_frozen_option(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        FROZEN_OPTION,
        dest="frozen_from",
        metavar="REV",
        help="skip the complexity rule for tests/**/test_*.py files that a lease committed at REV freezes",
    )


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    return _parser().parse_args(argv)


def _relative(path: Path) -> str:
    try:
        text = os.path.relpath(os.fspath(path), os.fspath(Path.cwd()))
    except ValueError:
        text = os.fspath(path)
    return text.replace(os.sep, "/")


def _walk(root: Path):
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not name.startswith(".")
            and name not in SKIP_DIRS
            and not os.path.islink(os.path.join(directory, name))
        )
        for name in sorted(filenames):
            if name.endswith(SOURCE_SUFFIX):
                yield Path(directory) / name


def _collect(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[str] = set()
    for item in paths:
        root = Path(item)
        if not root.exists():
            raise UsageError(f"path does not exist: {item}")
        if root.is_dir():
            candidates = _walk(root)
        elif root.is_file():
            candidates = [root]
        else:
            raise UsageError(f"path is not a file or directory: {item}")
        for candidate in candidates:
            if not candidate.name.endswith(SOURCE_SUFFIX) or not candidate.is_file():
                continue
            key = os.path.normcase(os.path.abspath(os.fspath(candidate)))
            if key in seen:
                continue
            seen.add(key)
            found.append(candidate)
    found.sort(key=_relative)
    return found


def _read(path: Path) -> str:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc.strerror or exc}") from exc
    text = raw.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _git(root: Path, *args: str) -> bytes | None:
    """Run git and return its raw stdout, or None if git could not run or failed."""
    try:
        result = subprocess.run(["git", "-C", os.fspath(root), *args], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def _git_required(root: Path, *args: str) -> bytes:
    """Run git; any failure is a usage error, never an empty answer (fail closed)."""
    out = _git(root, *args)
    if out is None:
        raise UsageError(f"{FROZEN_OPTION}: git {' '.join(args[:2])} failed; lease data could not be read")
    return out


# A lease entry is admitted only if it is an ordinary repository path: path components made of
# letters, digits, "_", "." and "-", separated by single "/", none of them "." or "..". Anything
# else (controls, spaces, backslashes, absolute or empty paths, "." or ".." parts, non-strings)
# invalidates the whole lease. An allowlist, so new kinds of odd input fail by default.
LEASE_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
REGULAR_FILE_MODES = (b"100644", b"100755")


def _clean_relative(value) -> str | None:
    """A lease entry as an allowlisted repository-relative path, or None."""
    if not isinstance(value, str) or not LEASE_PATH.fullmatch(value):
        return None
    if any(part in (".", "..") for part in value.split("/")):
        return None
    return value


def _no_constant(name: str):
    raise ValueError(f"{name} is not valid JSON")


def _unique_keys(pairs):
    """Refuse duplicate keys: a later member must never hide an earlier, malformed one."""
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen[key] = value
    return seen


def _lease_test_files(raw: bytes | str | None) -> list[str]:
    """Every scope.test_files entry of one lease, or nothing if any part is malformed."""
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else (raw or "")
        body = json.loads(text, parse_constant=_no_constant, object_pairs_hook=_unique_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return []
    scope = body.get("scope") if isinstance(body, dict) else None
    files = scope.get("test_files") if isinstance(scope, dict) else None
    if not isinstance(files, list):
        return []
    cleaned = [_clean_relative(item) for item in files]
    return [] if None in cleaned else cleaned


def _require_repository_root(root: Path) -> None:
    """Lease paths are repository-relative, so findings must be too: run from the top level."""
    top = _git(root, "rev-parse", "--show-toplevel")
    if top is None:
        raise UsageError(f"{FROZEN_OPTION}: not inside a git repository")
    if os.path.realpath(top.decode("utf-8", "replace").strip()) != os.path.realpath(os.fspath(root)):
        raise UsageError(f"{FROZEN_OPTION}: run slop-lint from the repository root")


def frozen_test_files(rev: str, root: Path | None = None) -> frozenset[str]:
    """Test files frozen by the leases committed at ``rev``.

    Must run from the repository root. Any git failure while reading lease data is a usage
    error; only a leases directory that is confirmed absent at ``rev`` yields an empty set.
    """
    root = root or Path.cwd()
    commit = None if rev.startswith("-") else _git(root, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    if not commit:
        raise UsageError(f"{FROZEN_OPTION}: cannot resolve {rev!r} to a commit in a git repository")
    _require_repository_root(root)
    commit_sha = commit.decode("ascii", "replace").strip()
    entry = _git_required(root, "ls-tree", "-z", "--full-tree", commit_sha, "--", LEASES_TREE)
    if not entry:
        return frozenset()
    meta = entry.split(b"\t", 1)[0].split()
    if len(meta) != 3 or meta[1] != b"tree":
        raise UsageError(f"{FROZEN_OPTION}: {LEASES_TREE} at {rev!r} is not a directory")
    listing = _git_required(root, "ls-tree", "-z", meta[2].decode("ascii"))
    found: set[str] = set()
    for item in filter(None, listing.split(b"\0")):
        info, _, name = item.partition(b"\t")
        mode, kind, sha = info.split()[:3]
        if kind != b"blob" or not name.endswith(b".json"):
            continue
        if mode not in REGULAR_FILE_MODES:  # a symlink is a blob holding its target: never a lease
            continue
        found.update(_lease_test_files(_git_required(root, "cat-file", "blob", sha.decode("ascii"))))
    return frozenset(found)


def _is_test_file(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return len(parts) >= 2 and parts[0] == "tests" and parts[-1].startswith("test_") and parts[-1].endswith(".py")


def _exempt(finding, frozen: frozenset[str]) -> bool:
    return finding.rule in FROZEN_TEST_EXEMPT_RULES and finding.path in frozen and _is_test_file(finding.path)


def _scan(paths: list[str], frozen_from: str | None = None) -> list:
    frozen = frozen_test_files(frozen_from) if frozen_from is not None else frozenset()
    findings = []
    for path in _collect(paths):
        scanned = engine.scan_source(_read(path), _relative(path))
        findings.extend(finding for finding in scanned if not _exempt(finding, frozen))
    findings.sort(key=lambda finding: (finding.path, finding.line, finding.rule, finding.message))
    return findings


def _check(args: argparse.Namespace) -> int:
    try:
        allowed = baseline.load(args.baseline)
    except baseline.BaselineError as exc:
        print(f"slop-lint: error: {exc}", file=sys.stderr)
        return 2

    findings = _scan(args.paths, args.frozen_from)
    current = baseline.counts(findings)
    result = baseline.compare(current, allowed)
    _print_new(findings, result)

    if result.fixed:
        for path, rule in result.fixed:
            print(
                f"slop-lint: stale baseline entry: {path}: {rule}: "
                f"allowed {allowed[path][rule]}, found {current.get(path, {}).get(rule, 0)}",
                file=sys.stderr,
            )

    failed = False
    if result.new and not args.report_only:
        failed = True
    if result.fixed and not args.pass_on_unpruned:
        failed = True
    return 1 if failed else 0


def _print_new(findings: list, result) -> None:
    allowances = {(path, rule): count for path, rule, _, count in result.new}
    grouped: dict[tuple[str, str], list] = {}
    for finding in findings:
        key = (finding.path, finding.rule)
        if key in allowances:
            grouped.setdefault(key, []).append(finding)
    selected = []
    for key, count in allowances.items():
        selected.extend(grouped.get(key, [])[count:])
    selected.sort(key=lambda finding: (finding.path, finding.line, finding.rule, finding.message))
    for finding in selected:
        print(f"{finding.path}:{finding.line}: {finding.rule}: {finding.message}")


def _write_baseline(args: argparse.Namespace) -> int:
    findings = _scan(args.paths, args.frozen_from)
    try:
        baseline.dump(baseline.counts(findings), args.write)
    except baseline.BaselineError as exc:
        print(f"slop-lint: error: {exc}", file=sys.stderr)
        return 2
    return 0


def _prune(args: argparse.Namespace) -> int:
    try:
        allowed = baseline.load(args.baseline)
    except baseline.BaselineError as exc:
        print(f"slop-lint: error: {exc}", file=sys.stderr)
        return 2

    current = baseline.counts(_scan(args.paths, args.frozen_from))
    pruned: dict[str, dict[str, int]] = {}
    for path in sorted(allowed):
        for rule in sorted(allowed[path]):
            found = current.get(path, {}).get(rule, 0)
            if found > 0:
                pruned.setdefault(path, {})[rule] = min(allowed[path][rule], found)
    try:
        baseline.dump(pruned, args.baseline)
    except baseline.BaselineError as exc:
        print(f"slop-lint: error: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run slop-lint and return 0 (clean), 1 (findings or stale) or 2 (usage)."""
    try:
        args = _parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        if args.command == "check":
            return _check(args)
        if args.command == "baseline":
            return _write_baseline(args)
        return _prune(args)
    except UsageError as exc:
        print(f"slop-lint: error: {exc}", file=sys.stderr)
        return 2
