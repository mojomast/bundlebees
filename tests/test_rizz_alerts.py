"""RED (rizz-alerts; OR-0176 item 5): the stall alerts live in the repo, and the beat reads last.json.

The coordinator's five no-agent stall producers (ingest, cursor, review host, merge
lane, dispatch beat) ran from a script kept only on the Hermes host. Its beat
producer read only ``dispatch-beat/log-only.jsonl``, whose writer job is disabled,
so it reported "no dispatch-beat tick for N min" while the beat was rewriting
``dispatch-beat/last.json`` every tick, and that false alarm halted dispatch.

This slice lands the script at ``scripts/rizz_alerts.py``. Every producer is a
pure function of a state mapping (thresholds fixed by the owner in OR-0114 item 3);
the beat collector reads ``last.json`` first and falls back to the log only when
``last.json`` gives no usable timestamp, including when it is not a JSON object.
An unmeasurable source is UNKNOWN and never alerts.

Every path the script reads comes from an environment variable set here, so no
test touches the coordinator's real state. At the RED the script does not exist,
so every test fails.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "rizz_alerts.py"
NOW = 1_800_000_000.0


def iso(age_seconds: float) -> str:
    return datetime.fromtimestamp(NOW - age_seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def data(tmp_path, monkeypatch) -> Path:
    plugin_data = tmp_path / "plugin-data"
    (plugin_data / "dispatch-beat").mkdir(parents=True)
    monkeypatch.setenv("RIZZ_ALERTS_PLUGIN_DATA", str(plugin_data))
    monkeypatch.setenv("RIZZ_ALERTS_JOBS", str(tmp_path / "jobs.json"))
    monkeypatch.setenv("RIZZ_ALERTS_LEDGER", str(tmp_path / "no-ledger.sqlite3"))
    return plugin_data


def load_alerts():
    """Load the script by path; a missing script is a test failure (RED), not a setup error."""
    if not SCRIPT.is_file():
        pytest.fail("scripts/rizz_alerts.py does not exist yet (RED)")
    spec = importlib.util.spec_from_file_location("rizz_alerts_under_test", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def beat_state(age: float) -> dict:
    return {"beat": {"status": "ok", "ts": iso(age)}}


# ------------------------------------------------------------------ AC-001


def test_the_drill_proves_every_producer_fires_and_clears(data):
    alerts = load_alerts()
    results = alerts.drill(now=NOW)
    assert results and all(row["ok"] for row in results), results
    producers = {row["producer"] for row in results}
    assert {"ingest", "cursor", "review_host", "lane", "beat", "all"} <= producers


@pytest.mark.parametrize(
    ("producer", "threshold"),
    [("beat", 30 * 60), ("cursor", 45 * 60), ("lane", 6 * 3600)],
)
def test_a_producer_fires_only_past_its_owner_threshold(data, producer, threshold):
    alerts = load_alerts()
    def state(age):
        entry = {"status": "ok", "ts": iso(age)}
        if producer == "lane":
            entry["enabled"] = True
        return {producer: entry}

    assert alerts.evaluate(state(threshold), now=NOW) == []
    fired = alerts.evaluate(state(threshold + 60), now=NOW)
    assert [alert["id"] for alert in fired] == [producer]


def test_the_review_host_needs_two_refusals_inside_thirty_minutes(data):
    alerts = load_alerts()
    one = {"review_host": {"status": "ok", "refusal_ts": [NOW - 60], "latest_reason": "x"}}
    old = {"review_host": {"status": "ok", "refusal_ts": [NOW - 60, NOW - 1900], "latest_reason": "x"}}
    two = {"review_host": {"status": "ok", "refusal_ts": [NOW - 60, NOW - 120], "latest_reason": "x"}}
    assert alerts.evaluate(one, now=NOW) == []
    assert alerts.evaluate(old, now=NOW) == []
    assert [alert["id"] for alert in alerts.evaluate(two, now=NOW)] == ["review_host"]


def test_an_unknown_source_never_alerts_and_a_disabled_lane_stays_silent(data):
    alerts = load_alerts()
    unknown = {name: {"status": "unknown", "why": "test"}
               for name in ("ingest", "cursor", "review_host", "lane", "beat")}
    assert alerts.evaluate(unknown, now=NOW) == []
    stale_disabled = {"lane": {"status": "ok", "ts": iso(30 * 3600), "enabled": False}}
    assert alerts.evaluate(stale_disabled, now=NOW) == []


# ------------------------------------------------------------------ AC-002


def write_last(data: Path, payload) -> None:
    text = payload if isinstance(payload, str) else json.dumps(payload)
    (data / "dispatch-beat" / "last.json").write_text(text, encoding="utf-8")


def write_log(data: Path, age: float) -> None:
    (data / "dispatch-beat" / "log-only.jsonl").write_text(json.dumps({"at": iso(age)}) + "\n", encoding="utf-8")


def test_a_fresh_last_json_wins_over_a_stale_log(data):
    alerts = load_alerts()
    write_last(data, {"at": iso(60)})
    write_log(data, 3 * 3600)
    beat = alerts.collect_beat(NOW)
    assert beat["status"] == "ok" and beat["source"] == "last.json"
    assert alerts.evaluate({"beat": beat}, now=NOW) == []


def test_a_stale_last_json_still_alerts(data):
    alerts = load_alerts()
    write_last(data, {"at": iso(45 * 60)})
    beat = alerts.collect_beat(NOW)
    assert [alert["id"] for alert in alerts.evaluate({"beat": beat}, now=NOW)] == ["beat"]


def test_without_last_json_the_log_is_the_fallback(data):
    alerts = load_alerts()
    write_log(data, 60)
    beat = alerts.collect_beat(NOW)
    assert beat["status"] == "ok" and beat["source"] == "log-only.jsonl"


@pytest.mark.parametrize("payload", ["{not json", "[1, 2, 3]", "\"a string\"", "{}", "{\"at\": null}"],
                         ids=["unparseable", "array", "string", "no-timestamp", "null-timestamp"])
def test_a_last_json_without_a_usable_timestamp_falls_back_to_the_log(data, payload):
    alerts = load_alerts()
    write_last(data, payload)
    write_log(data, 60)
    beat = alerts.collect_beat(NOW)
    assert beat["status"] == "ok" and beat["source"] == "log-only.jsonl"


def test_with_neither_file_the_beat_is_unknown_and_silent(data):
    alerts = load_alerts()
    beat = alerts.collect_beat(NOW)
    assert beat["status"] == "unknown"
    assert alerts.evaluate({"beat": beat}, now=NOW) == []


# ------------------------------------------------------------------ AC-003


def run_script(tmp_path, data, *args) -> subprocess.CompletedProcess:
    if not SCRIPT.is_file():
        pytest.fail("scripts/rizz_alerts.py does not exist yet (RED)")
    env = {
        "PATH": str(tmp_path / "no-tools"),  # no journalctl: the ingest source is UNKNOWN
        "HOME": str(tmp_path / "home"),
        "RIZZ_ALERTS_PLUGIN_DATA": str(data),
        "RIZZ_ALERTS_JOBS": str(tmp_path / "jobs.json"),
        "RIZZ_ALERTS_LEDGER": str(tmp_path / "no-ledger.sqlite3"),
    }
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True,
                          env=env, timeout=120, check=False)


def test_the_drill_command_exits_zero_and_reports_passed(tmp_path, data):
    done = run_script(tmp_path, data, "--drill")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["passed"] is True


def test_a_live_run_with_nothing_measurable_reports_no_alerts(tmp_path, data):
    done = run_script(tmp_path, data, "--json")
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout)
    assert report["alerts"] == []
    assert {entry["status"] for entry in report["state"].values()} == {"unknown"}


def test_a_live_run_alerts_on_a_stale_beat(tmp_path, data):
    stale = datetime.fromtimestamp(time.time() - 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_last(data, {"at": stale})
    done = run_script(tmp_path, data)
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("ALERT beat:"), done.stdout
    assert os.fspath(data) not in done.stdout
