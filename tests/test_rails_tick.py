"""The rails tick as a deterministic, configured no-agent step (PERF-P1).

Two layers are pinned here:

* the pure decision rule — exhaustive over the four axes the job uses
  (``has_more``, rows imported this tick, rows remaining, and an unknown
  remaining count), including the rule that an unknown head is never DONE and
  that the floor is the job's own number;
* the command-line tick — one JSON line, one cron-safe exit code, a head
  endpoint that is unreachable or incomplete degrading instead of reporting
  success, a refused source advancing nothing, and a replay at the same
  ``(head, cursor)`` printing DONE at most once.

Every installation value (ledger, state directory, head endpoint, chain,
interpreter) arrives as an argument: nothing here reads a home directory or
the live coordinator configuration, so the suite runs from a clean checkout.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

try:  # the module is the slice; a missing import must fail in the bodies below
    from bundlebees_plugin import rails_tick
except Exception:  # pragma: no cover - exercised only at the RED revision
    rails_tick = None


DONE = "done"
REPORT = "report"
SILENT = "silent"
REMAINING_FLOOR = 50_000


def decide(has_more, imported, remaining):
    assert rails_tick is not None, "bundlebees_plugin.rails_tick must exist"
    return rails_tick.decide(has_more, imported, remaining)


# --- the decision rule -----------------------------------------------------


@pytest.mark.parametrize("has_more,imported,remaining,expected", [
    # DONE: the export closed (the job's own completion condition)
    (False, 0, 0, DONE),
    (False, 0, 10_000_000, DONE),
    (False, 210, 0, DONE),
    # REPORT: rows landed this tick
    (True, 1, 900_000, REPORT),
    (True, 210, 900_000, REPORT),
    # SILENT: nothing landed, work remains above the floor
    (True, 0, REMAINING_FLOOR + 1, SILENT),
    (True, 0, 500_000, SILENT),
    # DONE at or below the floor
    (True, 0, REMAINING_FLOOR, DONE),
    (True, 0, 0, DONE),
    # an unknown remaining count with nothing imported is never silence-as-done
    (True, 0, None, SILENT),
    # an import wins over a spent budget
    (True, 5, 0, REPORT),
])
def test_decision_matrix(has_more, imported, remaining, expected):
    assert decide(has_more, imported, remaining) == expected


def test_floor_is_the_jobs_own_number():
    assert rails_tick is not None, "bundlebees_plugin.rails_tick must exist"
    assert rails_tick.REMAINING_FLOOR == REMAINING_FLOOR


def test_unknown_head_is_not_done():
    assert decide(True, 0, None) != DONE


# --- the command-line tick --------------------------------------------------


class _Head(BaseHTTPRequestHandler):
    status = 200
    payload = {"head": "a" * 40, "complete": True, "remaining": 0}

    def do_GET(self):  # noqa: N802 - http.server API
        body = json.dumps(type(self).payload).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep pytest output clean
        pass


def _head_server(status: int, payload: dict):
    handler = type("_HeadBound", (_Head,), {"status": status, "payload": payload})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/head?chain=test-chain"


def _tick(tmp_path: Path, url: str, *extra: str, state: Path | None = None):
    ledger = tmp_path / "ledger.sqlite3"
    state = state or (tmp_path / "state")
    state.mkdir(mode=0o700, exist_ok=True)
    argv = [sys.executable, "-B", "-m", "bundlebees_plugin.rails_tick",
            "--ledger", str(ledger), "--state-dir", str(state),
            "--head-url", url, *extra]
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(argv, cwd=REPO_ROOT, capture_output=True, text=True,
                          timeout=120, stdin=subprocess.DEVNULL, env=env)
    lines = [line for line in (proc.stdout or "").strip().splitlines() if line.strip()]
    payload = json.loads(lines[-1]) if lines else {}
    return proc.returncode, payload, proc.stdout, ledger


def test_unreachable_head_is_degraded_and_never_done(tmp_path):
    server, url = _head_server(503, {"error": "down"})
    try:
        rc, payload, _, _ = _tick(tmp_path, url)
    finally:
        server.shutdown()
    assert rc == 3
    assert payload.get("decision") != DONE
    assert payload["error"]["code"] == "head_unavailable"


def test_partial_head_completeness_is_degraded_and_never_done(tmp_path):
    server, url = _head_server(200, {"head": "b" * 40, "complete": False, "remaining": 0})
    try:
        rc, payload, _, _ = _tick(tmp_path, url)
    finally:
        server.shutdown()
    assert rc == 3
    assert payload.get("decision") != DONE
    assert payload["error"]["code"] == "head_incomplete"


def test_refused_source_advances_nothing(tmp_path):
    server, url = _head_server(200, {"head": "c" * 40, "complete": True, "remaining": 0})
    try:
        rc, payload, _, ledger = _tick(tmp_path, url, "--source", "not_a_source")
    finally:
        server.shutdown()
    assert rc == 2
    assert payload["error"]["code"] == "invalid_source"
    assert not ledger.exists(), "a refused source must not create or touch the ledger"


def test_done_prints_once_per_head_and_cursor(tmp_path):
    server, url = _head_server(200, {"head": "d" * 40, "complete": True, "remaining": 0})
    try:
        rc1, payload1, _, ledger = _tick(tmp_path, url, "--source", "outbox")
        rc2, payload2, stdout2, _ = _tick(tmp_path, url, "--source", "outbox")
    finally:
        server.shutdown()
    assert (rc1, rc2) == (0, 0)
    assert payload1["decision"] == DONE
    assert payload1["head"] == "d" * 40
    assert payload1["printed"] is True
    # the same (head, cursor) pair does not announce DONE twice
    assert payload2["printed"] is False
