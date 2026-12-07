#!/usr/bin/env python3
"""Rizzstack stall alerts — five no-agent producers, one script.

Owner decisions (rizzstack#90 OR-0114 item 3) fix the thresholds:

  ingest      no successful import for a source in 2 h
  cursor      no cursor advance in 45 min
  lane        no merge-lane decision in 6 h while the lane is enabled
              (suppressed entirely while it is disabled)
  beat        no dispatch-beat tick in 30 min
  review_host 2 refusals in 30 min (the host exposes no disk figure through
              its forced command, so the probe stays UNKNOWN)

Every producer is a pure function of a state mapping, so the drill can feed it
synthetic stalls without touching live files, and a real run feeds it measured
state. A source that cannot be measured is reported UNKNOWN and produces no
alert — never a silent zero, never a fabricated freshness.

Usage:
  rizz_alerts.py            # collect live state, print one line per alert
  rizz_alerts.py --json     # same, machine-readable, with the state used
  rizz_alerts.py --drill    # prove every producer fires on a synthetic stall
                            # and clears on recovery; exit 1 if any fails
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sqlite3
import subprocess
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
import time

PRODUCERS = ("ingest", "cursor", "review_host", "lane", "beat")
THRESHOLDS = {
    "ingest": 2 * 3600,
    "cursor": 45 * 60,
    "lane": 6 * 3600,
    "beat": 30 * 60,
}
REFUSALS_REQUIRED = 2
REFUSAL_WINDOW = 30 * 60
MAX_EPOCH = 253402300799.0  # 9999-12-31T23:59:59Z, the last second datetime takes
BEAT_KEYS = ("at", "ts")
INGEST_UNIT = "bundlebees-rails-ingest.service"
BENIGN_INGEST_ERRORS = frozenset({"ingest_running"})
FUTURE_SKEW = 60  # a stamp this far ahead of now is not evidence of freshness
LANE_JOBS = ("rizzstack-auto-merge-v5", "rizzstack-merge-lane-v5")
REFUSAL_RE = re.compile(r'"ok"\s*:\s*false|MiB free')


def _now(value):
    return time.time() if value is None else float(value)


def _iso(value):
    """Render an epoch, or None when the value cannot be a real instant."""
    try:
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return None


def _timestamp(value):
    """An epoch inside datetime's range, or None for anything unusable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            stamp = float(value)
        except (OverflowError, ValueError):
            return None
    elif isinstance(value, str) and value.strip():
        stamp = _parse_iso(value.strip())
    else:
        return None
    if stamp is None or not math.isfinite(stamp) or not 0 <= stamp <= MAX_EPOCH:
        return None
    return stamp


def _parse_iso(text):
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except (ValueError, OverflowError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _clean(value):
    """One alert field, escaped so a payload cannot impersonate another line."""
    printable = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return " ".join(printable.split())[:200]


def _unknown(why):
    return {"status": "unknown", "why": why}


def _ok(value, **extra):
    state = {"status": "ok", "ts": _iso(value)}
    state.update(extra)
    return state


def _alert(producer, message, **extra):
    result = {"id": producer, "message": _clean(message)}
    result.update(extra)
    return result


def _age(now, stamp):
    """Seconds since *stamp*, or None when the stamp is ahead of the clock."""
    if stamp is None or stamp > now + FUTURE_SKEW:
        return None
    return max(0.0, now - stamp)


def _minutes(seconds):
    return int(seconds // 60)


def _stale_check(producer, entry, now, threshold, description):
    if not isinstance(entry, Mapping) or entry.get("status") != "ok":
        return None
    stamp = _timestamp(entry.get("ts"))
    age = _age(now, stamp)
    if age is None or age <= threshold:
        return None
    return _alert(
        producer,
        f"no {description} for {_minutes(age)} min (threshold {_minutes(threshold)} min)",
        age_seconds=age,
        threshold_seconds=threshold,
    )


def _source_reason(name, facts, now):
    """One per-source ingest reason, or None when the source is healthy."""
    if not isinstance(facts, Mapping):
        return None
    error = facts.get("error")
    since = _age(now, _timestamp(facts.get("last_ok_ts")))
    suffix = "" if since is None else f" (last success {_minutes(since)} min ago)"
    if error:
        return f"{name}: {error}{suffix}"
    if since is not None and since > THRESHOLDS["ingest"]:
        return f"{name}: no successful import for {_minutes(since)} min"
    return None


def _ingest_reasons(entry, now):
    reasons = []
    error = entry.get("error")
    if error:
        reasons.append(f"the ingest unit reported {error}")
    sources = entry.get("per_source")
    if isinstance(sources, Mapping):
        for name in sorted(sources):
            reason = _source_reason(name, sources[name], now)
            if reason is not None:
                reasons.append(reason)
    since = _age(now, _timestamp(entry.get("ts")))
    if not reasons and since is not None and since > THRESHOLDS["ingest"]:
        reasons.append(f"no successful import for {_minutes(since)} min")
    return reasons


def check_ingest(entry, now=None):
    """Alert on a source error or a success older than two hours."""
    now = _now(now)
    if not isinstance(entry, Mapping) or entry.get("status") != "ok":
        return None
    reasons = _ingest_reasons(entry, now)
    if not reasons:
        return None
    return _alert("ingest", "; ".join(reasons), reasons=reasons)


def check_cursor(entry, now=None):
    return _stale_check("cursor", entry, _now(now), THRESHOLDS["cursor"], "cursor advance")


def _recent_refusals(entry, now):
    """Refusal stamps inside the window, or None when the history is incomplete."""
    values = entry.get("refusal_ts")
    if not isinstance(values, (list, tuple)):
        return None
    stamps = []
    for value in values:
        stamp = _timestamp(value)
        if stamp is None:
            return None
        if 0 <= now - stamp <= REFUSAL_WINDOW:
            stamps.append(stamp)
    return stamps


def check_review_host(entry, now=None):
    now = _now(now)
    if not isinstance(entry, Mapping) or entry.get("status") != "ok":
        return None
    recent = _recent_refusals(entry, now)
    if recent is None or len(recent) < REFUSALS_REQUIRED:
        return None
    reason = _clean(entry.get("latest_reason") or "unspecified refusal")
    return _alert(
        "review_host",
        f"{len(recent)} review-host refusals inside {_minutes(REFUSAL_WINDOW)} min: {reason}",
        refusal_count=len(recent),
        latest_reason=reason,
    )


def check_lane(entry, now=None):
    if not isinstance(entry, Mapping) or entry.get("status") != "ok":
        return None
    if entry.get("enabled") is not True:
        return None  # owner rule: fully suppressed while the lane is disabled
    return _stale_check("lane", entry, _now(now), THRESHOLDS["lane"], "merge-lane decision")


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
        result = CHECKS[producer](state.get(producer) or {}, now)
        if result is not None:
            alerts.append(result)
    return alerts


def _drill_cases(now):
    fresh = _iso(now)
    return {
        "ingest": (
            {
                "status": "ok",
                "ts": _iso(now - THRESHOLDS["ingest"] - 60),
                "per_source": {
                    "bundlebees": {"last_ok_ts": _iso(now - 5 * 3600), "error": "source_gap"},
                    "launcher": {"last_ok_ts": fresh, "error": None},
                },
            },
            {
                "status": "ok",
                "ts": fresh,
                "per_source": {
                    "bundlebees": {"last_ok_ts": fresh, "error": None},
                    "launcher": {"last_ok_ts": fresh, "error": None},
                },
            },
        ),
        "cursor": (
            {"status": "ok", "ts": _iso(now - THRESHOLDS["cursor"] - 60), "position": 7},
            {"status": "ok", "ts": fresh, "position": 8},
        ),
        "review_host": (
            {"status": "ok", "refusal_ts": [now - 60, now - 120], "latest_reason": "drill"},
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


def drill(now=None):
    """Prove every producer fires on a synthetic stall and clears on recovery."""
    now = _now(now)
    cases = _drill_cases(now)
    results = []
    for producer in PRODUCERS:
        firing, clearing = cases[producer]
        fired = CHECKS[producer](firing, now)
        cleared = CHECKS[producer](clearing, now)
        ok = fired is not None and fired.get("id") == producer and cleared is None
        results.append(
            {"producer": producer, "ok": ok, "fired": fired is not None, "cleared": cleared is None}
        )
    firing_state = {name: case[0] for name, case in cases.items()}
    clearing_state = {name: case[1] for name, case in cases.items()}
    fired_ids = {item["id"] for item in evaluate(firing_state, now)}
    all_ok = fired_ids == set(PRODUCERS) and evaluate(clearing_state, now) == []
    results.append({"producer": "all", "ok": all_ok})
    return results


def _path(name, default):
    return Path(os.environ[name] if os.environ.get(name) else default).expanduser()


def _plugin_data():
    return _path("RIZZ_ALERTS_PLUGIN_DATA", Path.home() / ".hermes" / "plugin-data" / "bundlebees")


def _jobs_path():
    return _path("RIZZ_ALERTS_JOBS", Path.home() / ".hermes" / "cron" / "jobs.json")


def _ledger_path():
    return _path("RIZZ_ALERTS_LEDGER", Path.home() / ".local" / "state" / "rizzstack-rails" / "ledger.sqlite3")


def _read_text(path, errors="replace"):
    try:
        return path.read_text(encoding="utf-8", errors=errors)
    except (OSError, UnicodeDecodeError):
        return None


def _read_json(path):
    text = _read_text(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _mapping_stamp(payload, keys):
    if not isinstance(payload, Mapping):
        return None
    for key in keys:
        stamp = _timestamp(payload.get(key))
        if stamp is not None:
            return stamp
    return None


def _log_stamp(path, keys=BEAT_KEYS):
    """The newest usable stamp in a JSONL file, None when the tail is unreadable."""
    text = _read_text(path, errors="strict")
    if text is None:
        return None
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    try:
        payload = json.loads(lines[-1])
    except ValueError:
        return None  # an unreadable tail is an unknown tick, not an older one
    return _mapping_stamp(payload, keys)


def _last_json_beat(path):
    stamp = _mapping_stamp(_read_json(path), BEAT_KEYS)
    return None if stamp is None else _ok(stamp, source="last.json")


def collect_beat(now=None):
    """Freshness of the dispatch beat: last.json first, the log only as fallback."""
    directory = _plugin_data() / "dispatch-beat"
    current = _last_json_beat(directory / "last.json")
    if current is not None:
        return current
    stamp = _log_stamp(directory / "log-only.jsonl")
    if stamp is not None:
        return _ok(stamp, source="log-only.jsonl")
    return _unknown("no usable dispatch-beat timestamp")


def _journal_results(limit=200):
    """Every completion record the ingest unit printed, oldest first."""
    try:
        done = subprocess.run(
            ["journalctl", "--user", "-u", INGEST_UNIT, "--output=json", "--no-pager",
             "-n", str(limit)],
            capture_output=True,
            text=True,
            timeout=90,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    records = []
    for line in done.stdout.splitlines():
        record = _mapping_stamp_line(line)
        if record is not None:
            records.append(record)
    records.sort(key=lambda item: item[0])
    return records


def _mapping_stamp_line(line):
    try:
        record = json.loads(line)
    except ValueError:
        return None
    if not isinstance(record, Mapping):
        return None
    body = _completion_body(record.get("MESSAGE"))
    if body is None:
        return None
    stamp = _timestamp(_realtime(record))
    return None if stamp is None else (stamp, body)


def _realtime(record):
    raw = record.get("__REALTIME_TIMESTAMP")
    try:
        return float(raw) / 1_000_000
    except (TypeError, ValueError):
        return None


def _completion_body(message):
    """The unit's own {"ok": ...} result line, or None for any other record."""
    if not isinstance(message, str) or not message.lstrip().startswith("{"):
        return None
    try:
        body = json.loads(message)
    except ValueError:
        return None
    if not isinstance(body, Mapping) or not isinstance(body.get("ok"), bool):
        return None
    return body


def _error_code(value):
    if isinstance(value, Mapping):
        return _clean(value.get("code") or "failed")
    return _clean(value or "failed")


def _per_source(records):
    """Per-source facts, or None when a completion record is malformed."""
    sources = {}
    for stamp, body in records or []:
        facts_by_source = body.get("sources")
        if facts_by_source is None:
            continue
        if not isinstance(facts_by_source, Mapping):
            return None
        for name, facts in facts_by_source.items():
            if not isinstance(facts, Mapping) or not isinstance(facts.get("ok"), bool):
                return None
            slot = sources.setdefault(str(name), {"last_ok": None, "error": None})
            if facts["ok"]:
                slot["last_ok"] = stamp
                slot["error"] = None
            else:
                slot["error"] = _error_code(facts.get("error"))
    return sources


def _overall_error(records):
    """The unit's own failure state, ignoring a benign skip while another run holds the lock."""
    error = None
    for _stamp, body in records or []:
        if body.get("ok") is False:
            code = _error_code(body.get("error"))
            if code in BENIGN_INGEST_ERRORS:
                continue  # a skip says nothing about the last real result
            error = code
        else:
            error = None
    return error


def _ledger_cursor():
    """(newest import receipt, cursor position) from the ledger, or (None, None)."""
    path = _ledger_path()
    if not path.is_file():
        return None, None
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=1) as database:
            receipt = database.execute("SELECT MAX(imported_at) FROM import_receipts").fetchone()
            cursor = database.execute("SELECT next_seq FROM import_cursors LIMIT 1").fetchone()
    except (OSError, sqlite3.Error):
        return None, None
    return _timestamp(receipt[0]) if receipt else None, (cursor[0] if cursor else None)


def _ingest_state(records, receipts, position):
    sources = _per_source(records)
    if sources is None:
        return None
    stamps = [slot["last_ok"] for slot in sources.values() if slot.get("last_ok") is not None]
    if receipts is not None:
        stamps.append(receipts)
    newest = max(stamps) if stamps else None
    return {
        "status": "ok",
        "ts": _iso(newest) if newest is not None else None,
        "per_source": {
            name: {"last_ok_ts": _iso(slot["last_ok"]) if slot.get("last_ok") is not None else None,
                   "error": slot.get("error")}
            for name, slot in sources.items()
        },
        "position": position,
        "error": _overall_error(records),
    }


def collect_ingest(now=None):
    records = _journal_results()
    receipts, position = _ledger_cursor()
    if records is None and receipts is None:
        return _unknown("no ingest journal and no import receipts")
    state = _ingest_state(records, receipts, position)
    if state is None:
        return _unknown("a malformed ingest completion record")
    if state["ts"] is None and not state["error"] and not any(
        slot["error"] for slot in state["per_source"].values()
    ):
        return _unknown("no successful ingest recorded in the journal window")
    return state


def collect_cursor(now=None):
    stamp, position = _ledger_cursor()
    if stamp is None or position is None:
        return _unknown("no import receipt and cursor position in the ledger")
    return _ok(stamp, position=position, source="ledger")


def _is_refusal(text):
    """A refusal record: a JSON result saying ok is false, or the host's disk line."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("{"):
            try:
                payload = json.loads(stripped)
            except ValueError:
                payload = None
            if isinstance(payload, Mapping) and payload.get("ok") is False:
                return True
        if REFUSAL_RE.search(stripped):
            return True
    return False


def _refusal_files(directory, now):
    """(stamps, latest reason) for refusals inside the window, or None if incomplete."""
    if not directory.is_dir():
        return None
    stamps = []
    reason = ""
    try:
        paths = sorted(directory.glob("review-*.err"))
    except OSError:
        return None
    for path in paths:
        try:
            modified = path.stat().st_mtime
        except OSError:
            return None  # a record that vanished makes the count incomplete
        if now - modified > REFUSAL_WINDOW:
            continue
        text = _read_text(path, errors="strict")
        if text is None:
            return None  # an unreadable record makes the count incomplete
        if _is_refusal(text):
            stamps.append(modified)
            lines = text.strip().splitlines()
            reason = lines[-1] if lines else "refusal"
    return stamps, reason


def collect_review_host(now=None):
    now = _now(now)
    found = _refusal_files(_plugin_data() / "orchestrator", now)
    if found is None:
        return _unknown("refusal history unavailable")
    stamps, reason = found
    return {
        "status": "ok",
        "refusal_ts": stamps,
        "latest_reason": _clean(reason),
        "source": "orchestrator",
    }


def _job_rows():
    payload = _read_json(_jobs_path())
    if isinstance(payload, Mapping) and "jobs" in payload:
        payload = payload["jobs"]
    if isinstance(payload, Mapping):
        return [dict(value, name=value.get("name", name))
                for name, value in payload.items() if isinstance(value, Mapping)]
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, Mapping)]
    return None


def _job_enabled(name):
    """The validated enablement of the one job called *name*, or None."""
    matches = [row for row in _job_rows() or []
               if _clean(row.get("name") or row.get("id") or "") == name]
    if len(matches) != 1:
        return None
    enabled = matches[0].get("enabled")
    return enabled if isinstance(enabled, bool) else None


def collect_lane(now=None):
    enabled = None
    for name in LANE_JOBS:
        enabled = _job_enabled(name)
        if enabled is not None:
            break
    if enabled is None:
        return _unknown("merge-lane job state unreadable")
    if not enabled:
        return {"status": "ok", "enabled": False, "source": "jobs.json"}  # suppressed, no log needed
    stamp = _log_stamp(_plugin_data() / "merge-lane.jsonl")
    if stamp is None:
        return _unknown("no readable merge-lane decision in the log")
    return _ok(stamp, enabled=True, source="merge-lane.jsonl")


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


def _unknown_lines(state):
    lines = []
    for name in PRODUCERS:
        entry = state.get(name)
        if isinstance(entry, Mapping) and entry.get("status") == "unknown":
            lines.append(f"UNKNOWN {name}: {_clean(entry.get('why') or 'unavailable')}")
    return lines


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
        return 0
    for alert in alerts:
        print(f"ALERT {alert['id']}: {_clean(alert['message'])}")
    unavailable = _unknown_lines(state)
    for line in unavailable:
        print(line)
    if not alerts and not unavailable:
        print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
