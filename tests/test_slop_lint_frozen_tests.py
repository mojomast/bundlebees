"""RED (slop-lint-frozen-tests-port): bundlebees runs the frozen-test exemption.

workflow#213 taught slop-lint to exempt a lease-frozen test file from the
complexity rule, with lease data trusted only as committed at a revision the
caller names (``--frozen-tests-from REV``). bundlebees vendors slop-lint, so it
still fails every slice whose frozen RED test is complex (bundlebees#367).

This contract ports it: the vendored copy is re-pinned to the workflow commit
that landed the exemption, and the bundlebees workflow passes the base the
change merges into. The summary step also stops saying "no findings" when the
lint step failed without a report (host note 3 on workflow#213).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SLOP = ROOT / "tools" / "slop-lint"
MANIFEST = SLOP / "vendor-manifest.json"
WORKFLOW = ROOT / ".github" / "workflows" / "slop-lint.yml"
EXEMPTION_COMMIT = "7124c6d7155f07b3cc4e4a86bff30b889cb29efd"

COMPLEX = "def test_f():\n    x = 0\n" + "".join(
    f"    if x == {i}:\n        x += 1\n" for i in range(12)
) + "    assert x\n"
MUTABLE = "def test_g(a=[]):\n    assert a == []\n"
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(cwd: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=cwd, env=dict(os.environ, **GIT_ENV),
        capture_output=True, text=True, timeout=60, check=True,
    )
    return result.stdout.strip()


def commit_all(cwd: Path) -> str:
    if not (cwd / ".git").exists():
        git(cwd, "init", "-q")
    git(cwd, "add", "-A")
    git(cwd, "commit", "-q", "--allow-empty", "-m", "snapshot")
    return git(cwd, "rev-parse", "HEAD")


def lint(cwd: Path, *extra: str) -> subprocess.CompletedProcess:
    baseline = cwd.parent / f"{cwd.name}-baseline.json"
    baseline.write_text("{}", encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(SLOP), **GIT_ENV)
    return subprocess.run(
        [sys.executable, "-m", "slop_lint", "check", ".", "--baseline", str(baseline),
         "--pass-on-unpruned", *extra],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=60,
    )


def write(cwd: Path, rel: str, text: str) -> None:
    path = cwd / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def lease(cwd: Path, test_files: list[str]) -> None:
    body = {"id": "s", "scope": {"assigned_files": ["pkg/code.py"], "test_files": test_files}}
    write(cwd, ".rizzstack/leases/s.json", json.dumps(body))


def repo(tmp_path: Path, frozen_source: str, leased: list[str] | None) -> tuple[Path, str]:
    """A repository whose base commit holds a test file and, optionally, a lease naming it."""
    root = tmp_path / "repo"
    write(root, "tests/test_frozen.py", frozen_source)
    if leased is not None:
        lease(root, leased)
    return root, commit_all(root)


def workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def steps() -> list[dict]:
    return workflow()["jobs"]["slop-lint"]["steps"]


def step(name: str) -> dict:
    found = [s for s in steps() if s.get("name") == name]
    assert len(found) == 1, f"exactly one step named {name!r}"
    return found[0]


LINT_STEP = "Run slop-lint against the baseline"
SUMMARY_STEP = "Append the report to the job summary"


def run_summary(tmp_path: Path, outcome: str, report: str) -> str:
    """Run the summary step's script as Actions would, and return the summary it wrote."""
    summary_step = step(SUMMARY_STEP)
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    (runner_temp / "slop.txt").write_text(report, encoding="utf-8")
    summary = tmp_path / "summary.md"
    env = {k: str(v) for k, v in summary_step.get("env", {}).items()}
    env.update(PATH=os.environ["PATH"], RUNNER_TEMP=str(runner_temp),
               GITHUB_STEP_SUMMARY=str(summary), SLOP_OUTCOME=outcome)
    subprocess.run(["bash", "-eo", "pipefail", "-c", summary_step["run"]],
                   env=env, check=True, timeout=60)
    return summary.read_text(encoding="utf-8")


class TestVendoredCopy:
    def test_the_vendored_copy_is_pinned_at_the_commit_that_landed_the_exemption(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        assert manifest["source_repo"] == "mojomast/workflow"
        assert manifest["source_commit"] == EXEMPTION_COMMIT

    def test_the_vendored_check_command_offers_frozen_tests_from(self):
        env = dict(os.environ, PYTHONPATH=str(SLOP))
        result = subprocess.run([sys.executable, "-m", "slop_lint", "check", "--help"],
                                env=env, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0
        assert "--frozen-tests-from" in result.stdout


class TestExemptionThroughTheVendoredCopy:
    def test_a_test_frozen_by_a_base_lease_is_exempt_from_complexity(self, tmp_path):
        root, base = repo(tmp_path, COMPLEX, ["tests/test_frozen.py"])
        result = lint(root, "--frozen-tests-from", base)
        assert result.returncode == 0, result.stdout + result.stderr

    def test_a_lease_only_in_the_change_exempts_nothing(self, tmp_path):
        root, base = repo(tmp_path, COMPLEX, None)
        lease(root, ["tests/test_frozen.py"])
        commit_all(root)
        result = lint(root, "--frozen-tests-from", base)
        assert result.returncode == 1, result.stderr
        assert "tests/test_frozen.py" in result.stdout and "complexity" in result.stdout

    def test_other_rules_still_apply_to_a_frozen_test(self, tmp_path):
        root, base = repo(tmp_path, MUTABLE, ["tests/test_frozen.py"])
        result = lint(root, "--frozen-tests-from", base)
        assert result.returncode == 1, result.stderr
        assert "mutable-default" in result.stdout

    def test_a_non_test_path_named_in_a_lease_is_not_exempt(self, tmp_path):
        root = tmp_path / "repo"
        write(root, "pkg/code.py", COMPLEX)
        lease(root, ["pkg/code.py"])
        base = commit_all(root)
        result = lint(root, "--frozen-tests-from", base)
        assert result.returncode == 1, result.stderr
        assert "pkg/code.py" in result.stdout and "complexity" in result.stdout

    def test_an_unknown_revision_fails_closed(self, tmp_path):
        root, _ = repo(tmp_path, COMPLEX, ["tests/test_frozen.py"])
        result = lint(root, "--frozen-tests-from", "0" * 40)
        assert result.returncode == 2
        assert "cannot resolve" in result.stderr


class TestWorkflowPassesTheTrustedBase:
    def test_the_checkout_fetches_the_history_the_base_needs(self):
        checkout = steps()[0]
        assert checkout["uses"].startswith("actions/checkout@")
        assert checkout["with"]["fetch-depth"] == 0
        assert checkout["with"]["persist-credentials"] is False

    def test_the_trusted_revision_is_the_base_never_the_head(self):
        trusted = step(LINT_STEP)["env"]["TRUSTED_REV"]
        assert trusted == "${{ github.event.pull_request.base.sha || github.event.before }}"

    def test_the_lint_step_passes_the_trusted_revision(self):
        lint_step = step(LINT_STEP)
        assert lint_step.get("id") == "slop"
        assert '--frozen-tests-from "$TRUSTED_REV"' in lint_step["run"]

    def test_the_summary_reports_a_lint_failure_that_left_no_report(self, tmp_path):
        assert step(SUMMARY_STEP)["env"]["SLOP_OUTCOME"] == "${{ steps.slop.outcome }}"
        text = run_summary(tmp_path, "failure", "")
        assert "No findings above the baseline." not in text
        assert "slop-lint failed" in text

    def test_the_summary_still_reports_a_clean_run(self, tmp_path):
        assert step(SUMMARY_STEP)["env"]["SLOP_OUTCOME"] == "${{ steps.slop.outcome }}"
        assert "No findings above the baseline." in run_summary(tmp_path, "success", "")


class TestUnchangedGuarantees:
    def test_without_the_option_a_complex_test_still_fails(self, tmp_path):
        root, _ = repo(tmp_path, COMPLEX, ["tests/test_frozen.py"])
        result = lint(root)
        assert result.returncode == 1, result.stderr
        assert "complexity" in result.stdout

    def test_no_expression_is_interpolated_into_a_run_script(self):
        for s in steps():
            assert not re.search(r"\$\{\{", s.get("run", "")), s.get("name")
