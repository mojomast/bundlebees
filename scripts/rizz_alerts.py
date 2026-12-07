#!/usr/bin/env python3
"""Evaluate the coordinator's no-agent stall producers."""

import argparse
from collections.abc import Mapping
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time


PRODUCERS = ("ingest", "cursor", "review_host", "lane", "beat")
THRESHOLDS = {
    "ingest": 20 * 60,
    "cursor": 45 * 60,
    "lane": 6 * 3600,
    "beat": 30 * 60,
}
REFUSAL_WINDOW = 30 * 60
TIMESTAMP_KEYS = (
    "ts",
    "at",
    "timestamp",
    "last_ts",
    "last_at",
    "last_run",
    "last_run_at",
    "last_success",
    "last_success_at",
    "last_tick",
    "last_heartbeat",
    "updated_at",
    "imported_at",
)


def _now(value):
    return time.time() if value is None else float(value)


def _iso(value):
    return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _timestamp(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _unknown(why):
    return {"status": "unknown", "why": why}


def _ok(value, **extra):
    state = {"status": "ok", "ts": _iso(value)}
    state.update(extra)
    return state


def _alert(producer, message, **extra):
    result = {"id": producer, "message": message}
    result.update(extra)
    return result


def _age(now, stamp):
    return max(0.0, now - stamp)


def _minutes(seconds):
    return int(seconds // 60)


def _stale_check(producer, entry, now, threshold, description):
    if not isinstance(entry, Mapping) or entry.get("status") != "ok":
        return None
    stamp = _timestamp(entry.get("ts"))
    if stamp is None:
        return None
    age = _age(now, stamp)
    if age <= threshold:
        return None
    return _alert(
        producer,
        f"no {description} for {_minutes(age)} min",
        age_seconds=age,
        threshold_seconds=threshold,
    )


def check_ingest(entry, now=None):
    now = _now(now)
    if isinstance(entry, Mapping) and entry.get("status") == "error":
        return _alert("ingest", "ingest is failing", reason=str(entry.get("why") or "unknown"))
    return _stale_check("ingest", entry, now, THRESHOLDS["ingest"], "successful ingest")


def check_cursor(entry, now=None):
    return _stale_check("cursor", entry, _now(now), THRESHOLDS["cursor"], "cursor advance")


def _recent_refusals(entry, now):
    values = entry.get("refusal_ts", [])
    if not isinstance(values, (list, tuple)):
        return []
    stamps = (_timestamp(value) for value in values)
    return [stamp for stamp in stamps if stamp is not None and 0 <= now - stamp <= REFUSAL_WINDOW]


def check_review_host(entry, now=None):
    now = _now(now)
    if not isinstance(entry, Mapping) or entry.get("status") != "ok":
        return None
    recent = _recent_refusals(entry, now)
    if len(recent) < 2:
        return None
    reason = str(entry.get("latest_reason") or "unspecified refusal")
    return _alert(
        "review_host",
        f"{len(recent)} review-host refusals inside 30 min: {reason}",
        refusal_count=len(recent),
        latest_reason=reason,
    )


def check_lane(entry, now=None):
    if isinstance(entry, Mapping) and not entry.get("enabled", True):
        return None
    return _stale_check("lane", entry, _now(now), THRESHOLDS["lane"], "merge-lane tick")


def check_beat(entry, now=None):
    return _stale_check("beat", entry, _now(now), THRESHOLDS["beat"], "dispatch-beat tick")


CHECKS = {
    "ingest": check_ingest,
    "cursor": check_cursor,
    "review_host": check_review_host,
    "lane": check_lane,
    "beat": check_beat,
}


def evaluate(state, now=None):
    now = _now(now)
    if not isinstance(state, Mapping):
        return []
    alerts = []
    for producer in PRODUCERS:
        result = CHECKS[producer](state.get(producer, {}), now)
        if result is not None:
            alerts.append(result)
    return alerts


def _drill_cases(now):
    fresh = _iso(now)
    cases = {
        "ingest": (
            {"status": "ok", "ts": _iso(now - THRESHOLDS["ingest"] - 60)},
            {"status": "ok", "ts": fresh},
        ),
        "cursor": (
            {"status": "ok", "ts": _iso(now - THRESHOLDS["cursor"] - 60)},
            {"status": "ok", "ts": fresh},
        ),
        "review_host": (
            {"status": "ok", "refusal_ts": [now - 120, now - 60], "latest_reason": "drill"},
            {"status": "ok", "refusal_ts": [now - 60], "latest_reason": "drill"},
        ),
        "lane": (
            {"status": "ok", "enabled": True, "ts": _iso(now - THRESHOLDS["lane"] - 60)},
            {"status": "ok", "enabled": True, "ts": fresh},
        ),
        "beat": (
            {"status": "ok", "ts": _iso(now - THRESHOLDS["beat"] - 60)},
            {"status": "ok", "ts": fresh},
        ),
    }
    return cases


def drill(now=None):
    now = _now(now)
    cases = _drill_cases(now)
    results = []
    for producer in PRODUCERS:
        firing, clearing = cases[producer]
        fired = CHECKS[producer](firing, now)
        cleared = CHECKS[producer](clearing, now)
        ok = fired is not None and fired.get("id") == producer and cleared is None
        results.append({"producer": producer, "ok": ok, "fired": fired is not None, "cleared": cleared is None})
    firing_state = {name: case[0] for name, case in cases.items()}
    clearing_state = {name: case[1] for name, case in cases.items()}
    fired_ids = {item["id"] for item in evaluate(firing_state, now)}
    all_ok = fired_ids == set(PRODUCERS) and evaluate(clearing_state, now) == []
    results.append({"producer": "all", "ok": all_ok})
    return results


def _path(name, default):
    return Path(os.environ.get(name, os.fspath(default))).expanduser()


def _plugin_data():
    return _path("RIZZ_ALERTS_PLUGIN_DATA", Path.home() / ".hermes" / "plugin-data")


def _jobs_path():
    return _path("RIZZ_ALERTS_JOBS", Path.home() / ".hermes" / "jobs.json")


def _ledger_path():
    return _path("RIZZ_ALERTS_LEDGER", Path.home() / ".hermes" / "ledger.sqlite3")


def _read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _mapping_timestamp(payload):
    if not isinstance(payload, Mapping):
        return None
    for key in TIMESTAMP_KEYS:
        stamp = _timestamp(payload.get(key))
        if stamp is not None:
            return stamp
    return None


def _last_log_timestamp(path):
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        try:
            payload = json.loads(line)
        except ValueError:
            continue
        stamp = _mapping_timestamp(payload)
        if stamp is not None:
            return stamp
    return None


def _last_json_beat(path):
    payload = _read_json(path)
    stamp = _mapping_timestamp(payload)
    if stamp is None:
        return None
    return _ok(stamp, source="last.json")


def collect_beat(now=None):
    directory = _plugin_data() / "dispatch-beat"
    current = _last_json_beat(directory / "last.json")
    if current is not None:
        return current
    stamp = _last_log_timestamp(directory / "log-only.jsonl")
    if stamp is not None:
        return _ok(stamp, source="log-only.jsonl")
    return _unknown("no usable dispatch-beat timestamp")


def _journal_timestamp(payload):
    if not isinstance(payload, Mapping):
        return None
    realtime = payload.get("__REALTIME_TIMESTAMP")
    try:
        if realtime is not None:
            return float(realtime) / 1_000_000
    except (TypeError, ValueError, OverflowError):
        pass
    return _mapping_timestamp(payload)


def _latest_journal_timestamp(output):
    latest = None
    for line in output.splitlines():
        try:
            payload = json.loads(line)
        except ValueError:
            continue
        stamp = _journal_timestamp(payload)
        if stamp is not None and (latest is None or stamp > latest):
            latest = stamp
    return latest


def _run_ingest_journal():
    return subprocess.run(
        [
            "journalctl",
            "--user-unit=bundlebees-rails-ingest.service",
            "--output=json",
            "--no-pager",
            "-n",
            "100",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def collect_ingest(now=None):
    try:
        done = _run_ingest_journal()
    except (OSError, subprocess.SubprocessError):
        return _unknown("ingest journal unavailable")
    if done.returncode != 0:
        return _unknown("ingest journal unavailable")
    stamp = _latest_journal_timestamp(done.stdout)
    if stamp is None:
        return _unknown("no usable ingest journal timestamp")
    return _ok(stamp, source="journalctl")


def _job_rows():
    payload = _read_json(_jobs_path())
    if isinstance(payload, Mapping) and "jobs" in payload:
        payload = payload["jobs"]
    if isinstance(payload, Mapping):
        rows = []
        for name, value in payload.items():
            if isinstance(value, Mapping):
                row = dict(value)
                row.setdefault("name", name)
                rows.append(row)
        return rows
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, Mapping)]
    return None


def _job_name(row):
    values = (row.get(key) for key in ("name", "id", "job", "unit"))
    return " ".join(str(value) for value in values if value is not None).lower().replace("_", "-")


def _find_job(rows, *needles):
    for row in rows or []:
        name = _job_name(row)
        if any(needle in name for needle in needles):
            return row
    return None


def collect_cursor(now=None):
    row = _find_job(_job_rows(), "cursor")
    stamp = _mapping_timestamp(row)
    if stamp is not None:
        return _ok(stamp, source="jobs.json")
    return _cursor_from_ledger()


def _cursor_from_ledger():
    path = _ledger_path()
    if not path.is_file():
        return _unknown("cursor state unavailable")
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=1) as database:
            row = database.execute("SELECT MAX(imported_at) FROM import_receipts").fetchone()
    except (OSError, sqlite3.Error):
        return _unknown("cursor state unavailable")
    stamp = _timestamp(row[0]) if row else None
    if stamp is None:
        return _unknown("no usable cursor timestamp")
    return _ok(stamp, source="ledger")


def _refusal_values(row):
    for key in ("refusal_ts", "refusals", "refusal_times"):
        values = row.get(key)
        if isinstance(values, list):
            return values
    return []


def collect_review_host(now=None):
    row = _find_job(_job_rows(), "review-host", "review host")
    if row is None:
        return _unknown("review-host state unavailable")
    refusals = [_timestamp(value) for value in _refusal_values(row)]
    return {
        "status": "ok",
        "refusal_ts": [value for value in refusals if value is not None],
        "latest_reason": str(row.get("latest_reason") or row.get("reason") or ""),
        "source": "jobs.json",
    }


def collect_lane(now=None):
    rows = _job_rows()
    if rows is None:
        return _unknown("merge-lane state unavailable")
    row = _find_job(rows, "merge-lane", "merge lane", "lane")
    if row is None:
        return {"status": "ok", "enabled": False, "source": "jobs.json"}
    enabled = row.get("enabled", not row.get("disabled", False))
    stamp = _mapping_timestamp(row)
    if stamp is None:
        return _unknown("no usable merge-lane timestamp") if enabled else {
            "status": "ok", "enabled": False, "source": "jobs.json"
        }
    return _ok(stamp, enabled=bool(enabled), source="jobs.json")


def collect(now=None):
    now = _now(now)
    return {
        "ingest": collect_ingest(now),
        "cursor": collect_cursor(now),
        "review_host": collect_review_host(now),
        "lane": collect_lane(now),
        "beat": collect_beat(now),
    }


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--drill", action="store_true", help="prove every producer fires and clears")
    mode.add_argument("--json", action="store_true", help="emit the live state and alerts as JSON")
    return parser


def main(argv=None):
    args = _parser().parse_args(argv)
    if args.drill:
        results = drill()
        passed = all(row["ok"] for row in results)
        print(json.dumps({"passed": passed, "results": results}, sort_keys=True))
        return 0 if passed else 1
    state = collect()
    alerts = evaluate(state)
    if args.json:
        print(json.dumps({"state": state, "alerts": alerts}, sort_keys=True))
    elif alerts:
        for alert in alerts:
            print(f"ALERT {alert['id']}: {alert['message']}")
    else:
        print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
