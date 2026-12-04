"""PERF-P7: the scheduled tick must survive a capped ingest (RED first).

P1's tick reads the ingest CLI's exit status and delegates the decision. Before
P7 a capped run exited 0 with ``has_more: true``, so the tick saw ordinary
backlog. After P7 the same run exits 4 and reports the capped source as
``ok: false`` with ``error.code == "page_cap"`` while keeping the pages it
committed. The tick has to map that documented partial outcome back onto the
same ``decide()`` outcome a pre-P7 capped run produced: exit 0, no error, no
DONE announcement. A real source failure (exit 3) still degrades, and the
tick's own exit-code contract stays 0 / 2 / 3.

The ingest CLI is doubled here, not the tick's internals: the fake replaces
``bundlebees_plugin.rails_ingest.main`` -- the same seam the tick already uses
-- and prints the wire document the P7 contract defines, so the test pins the
tick against the documented protocol rather than against today's ingest.
"""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "contrib") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "contrib"))

from bundlebees_plugin import rails_tick  # noqa: E402

DONE = "done"
REPORT = "report"
SILENT = "silent"


class _Head(BaseHTTPRequestHandler):
    payload = {"head": "c" * 40, "complete": True, "remaining": 0}

    def do_GET(self):  # noqa: N802 - http.server API
        body = json.dumps(type(self).payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep pytest output clean
        pass


def _head_server(remaining):
    handler = type("_HeadBound", (_Head,), {"payload": {"head": "c" * 40,
                                                       "complete": True,
                                                       "remaining": remaining}})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/head?chain=test-chain"


def _argv(tmp_path: Path, url: str) -> list[str]:
    state = tmp_path / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    return ["--ledger", str(tmp_path / "ledger.sqlite3"), "--state-dir", str(state),
            "--head-url", url, "--source", "outbox", "--page-limit", "1",
            "--max-pages", "1"]


def _run_tick(tmp_path: Path, capsys, monkeypatch, remaining, code, payload):
    """Run one tick whose ingest CLI exits ``code`` printing ``payload``."""

    server, url = _head_server(remaining)
    calls: list[list[str]] = []

    def fake_main(argv=None):
        calls.append(list(argv or []))
        print(json.dumps(payload))
        return code

    monkeypatch.setattr(rails_tick.rails_ingest, "main", fake_main)
    try:
        rc = rails_tick.main(_argv(tmp_path, url))
    finally:
        server.shutdown()
    lines = [line for line in capsys.readouterr().out.strip().splitlines() if line.strip()]
    doc = json.loads(lines[-1]) if lines else {}
    return rc, doc, calls


def _capped(imported: int) -> dict:
    return {"ok": False,
            "sources": {"outbox": {"ok": False, "imported": imported,
                                   "has_more": True,
                                   "error": {"code": "page_cap"}}}}


def test_a_capped_ingest_is_a_partial_tick_not_a_degraded_one(tmp_path, capsys, monkeypatch):
    """Exit 4 becomes the same decision a pre-P7 capped run produced."""

    rc, doc, calls = _run_tick(tmp_path, capsys, monkeypatch, 900_000, 4, _capped(2))

    assert rc == rails_tick.EXIT_OK, "a bounded run is not a failed tick"
    assert doc["ok"] is True
    assert doc["decision"] == rails_tick.decide(True, 2, 900_000) == REPORT
    assert doc["imported"] == 2, "the pages the capped run committed still count"
    assert doc["has_more"] is True
    assert "error" not in doc
    assert doc["sources"]["outbox"]["error"]["code"] == "page_cap"
    assert calls and "--max-pages" in calls[0]


def test_a_capped_tick_never_announces_done(tmp_path, capsys, monkeypatch):
    """A capped run with pages imported reports; it never prints DONE."""

    rc, doc, _ = _run_tick(tmp_path, capsys, monkeypatch, 0, 4, _capped(2))

    assert rc == rails_tick.EXIT_OK
    assert doc["decision"] == REPORT
    assert doc["printed"] is False
    assert not (tmp_path / "state" / "rails-tick-done.json").exists()


def test_a_capped_tick_that_imported_nothing_stays_silent(tmp_path, capsys, monkeypatch):
    """The cap is backlog, not completion: zero imports above the floor is silence."""

    rc, doc, _ = _run_tick(tmp_path, capsys, monkeypatch, 900_000, 4, _capped(0))

    assert rc == rails_tick.EXIT_OK
    assert doc["ok"] is True
    assert doc["decision"] == rails_tick.decide(True, 0, 900_000) == SILENT
    assert doc["imported"] == 0
    assert "error" not in doc


def test_a_real_source_failure_still_degrades(tmp_path, capsys, monkeypatch):
    """Exit 3 keeps its meaning: the tick fails, it does not call it backlog."""

    failed = {"ok": False,
              "sources": {"outbox": {"ok": False,
                                     "error": {"code": "source_unsafe"}}}}
    rc, doc, _ = _run_tick(tmp_path, capsys, monkeypatch, 900_000, 3, failed)

    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert doc["decision"] != DONE
    assert doc["error"]["code"] == "source_unsafe"


def test_a_mixed_payload_with_a_failed_source_still_degrades(tmp_path, capsys, monkeypatch):
    """A non-page_cap failure is never reclassified as a bounded run."""

    mixed = {"ok": False,
             "sources": {"outbox": {"ok": False, "imported": 1, "has_more": True,
                                    "error": {"code": "page_cap"}},
                         "bundlebees": {"ok": False,
                                        "error": {"code": "source_unsafe"}}}}
    rc, doc, _ = _run_tick(tmp_path, capsys, monkeypatch, 900_000, 4, mixed)

    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert "error" in doc


def test_a_complete_run_is_unchanged(tmp_path):
    """A real uncapped tick still ends in DONE and announces it once."""

    server, url = _head_server(0)
    state = tmp_path / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    ledger = tmp_path / "ledger.sqlite3"
    argv = ["--ledger", str(ledger), "--state-dir", str(state), "--head-url", url,
            "--source", "outbox"]
    try:
        assert rails_tick.main(argv) == rails_tick.EXIT_OK
        assert rails_tick.main(argv) == rails_tick.EXIT_OK
    finally:
        server.shutdown()
    marker = json.loads((state / "rails-tick-done.json").read_text())
    assert len(marker["announced"]) == 1, "DONE is announced once per (head, cursor)"

def test_a_capped_tick_at_the_floor_is_silent_not_done(tmp_path, capsys, monkeypatch):
    """Known pending pages are never completion, even at the remaining floor."""

    rc, doc, _ = _run_tick(tmp_path, capsys, monkeypatch, 0, 4, _capped(0))

    assert rc == rails_tick.EXIT_OK
    assert doc["decision"] == SILENT, "a capped run is backlog, never DONE"
    assert doc["decision"] != DONE
    assert doc["printed"] is False
    assert not (tmp_path / "state" / "rails-tick-done.json").exists()


def test_an_exit_4_without_a_capped_entry_is_not_a_partial_tick(tmp_path, capsys, monkeypatch):
    """Exit 4 alone proves nothing: a report with no page_cap entry is refused."""

    complete = {"ok": False,
                "sources": {"outbox": {"ok": True, "imported": 3, "has_more": False}}}
    rc, doc, _ = _run_tick(tmp_path, capsys, monkeypatch, 900_000, 4, complete)

    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert doc["error"]["code"] == "source_incomplete", (
        "the report is refused as incomplete, not degraded by a later step")


@pytest.mark.parametrize("payload", [
    {"ok": False},
    {"ok": False, "sources": {}},
    {"ok": False, "sources": []},
    {"ok": False, "sources": {"outbox": {"ok": False, "has_more": True,
                                         "error": {"code": "page_cap"}}}},
    {"ok": False, "sources": {"outbox": {"ok": False, "imported": 1, "has_more": False,
                                         "error": {"code": "page_cap"}}}},
    {"ok": False, "sources": {"outbox": {"ok": False, "imported": True, "has_more": True,
                                         "error": {"code": "page_cap"}}}},
    {"ok": False, "sources": {"outbox": {"ok": False, "imported": -1, "has_more": True,
                                         "error": {"code": "page_cap"}}}},
], ids=["no-sources-key", "empty-map", "list", "no-imported", "not-pending", "bool-imported",
        "negative-imported"])
def test_a_malformed_exit_4_report_degrades(tmp_path, capsys, monkeypatch, payload):
    """A malformed bounded report is refused as source_incomplete.

    The exact code is pinned, not just "degraded": a wrong path that lets a bad
    entry through still ends up degraded on some later step (a missing ledger,
    a missing marker), so asserting only the exit status would pass for the
    wrong reason and a mutated validator would survive.
    """

    rc, doc, _ = _run_tick(tmp_path, capsys, monkeypatch, 900_000, 4, payload)

    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert doc["error"]["code"] == "source_incomplete", (
        "a malformed bounded report is refused where it is read, not later")
    assert doc["decision"] != DONE


def test_a_bounded_report_that_omits_a_requested_source_is_incomplete(
        tmp_path, capsys, monkeypatch):
    """Exit 4 with a valid cap entry but a missing requested source is refused.

    Every *reported* entry can be valid while a source the tick asked for is
    absent -- then the report gives no basis for counting that source's imports
    or for ruling out its failure. The bounded branch must account for every
    requested source, so the omission is ``source_incomplete``, not a healthy
    partial tick.
    """

    server, url = _head_server(900_000)
    calls: list[list[str]] = []

    def fake_main(argv=None):
        calls.append(list(argv or []))
        print(json.dumps(_capped(2)))
        return 4

    monkeypatch.setattr(rails_tick.rails_ingest, "main", fake_main)
    state = tmp_path / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    argv = ["--ledger", str(tmp_path / "ledger.sqlite3"), "--state-dir", str(state),
            "--head-url", url, "--source", "outbox", "--source", "bundlebees",
            "--page-limit", "1", "--max-pages", "1"]
    try:
        rc = rails_tick.main(argv)
    finally:
        server.shutdown()
    lines = [line for line in capsys.readouterr().out.strip().splitlines() if line.strip()]
    doc = json.loads(lines[-1]) if lines else {}

    assert calls and calls[0].count("--source") == 2, (
        "both sources were requested, only one was reported")
    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert doc["error"]["code"] == "source_incomplete"


# --- AC-016: the exit-4 report's source set must equal the requested set -----
#
# The bounded branch is only as trustworthy as the set it accounts for. Every
# reported entry can be valid and the set can still be wrong: a source nobody
# asked for can carry the only ``page_cap`` (so a required source's failure is
# invisible), a requested source can be absent (AC-015), or a source can come
# back under another name (a rename or a case variant, which the map format
# expresses as a second key rather than a duplicate). All of those are
# ``source_incomplete``. The single row that is a healthy partial tick is the
# one whose set is exactly the requested set.


def _run_tick_requesting(tmp_path, capsys, monkeypatch, remaining, code, payload, requested):
    """Run one tick that requested exactly ``requested`` and printed ``payload``."""

    server, url = _head_server(remaining)
    calls: list[list[str]] = []

    def fake_main(argv=None):
        calls.append(list(argv or []))
        print(json.dumps(payload))
        return code

    monkeypatch.setattr(rails_tick.rails_ingest, "main", fake_main)
    state = tmp_path / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    argv = ["--ledger", str(tmp_path / "ledger.sqlite3"), "--state-dir", str(state),
            "--head-url", url, "--page-limit", "1", "--max-pages", "1"]
    for name in requested:
        argv.extend(("--source", name))
    try:
        rc = rails_tick.main(argv)
    finally:
        server.shutdown()
    lines = [line for line in capsys.readouterr().out.strip().splitlines() if line.strip()]
    doc = json.loads(lines[-1]) if lines else {}
    return rc, doc, calls


def _report(**entries) -> dict:
    return {"ok": False, "sources": dict(entries)}


def test_a_bounded_report_with_an_unrequested_source_is_incomplete(
        tmp_path, capsys, monkeypatch):
    """An extra source beside a valid cap entry is still a set mismatch."""

    report = _report(outbox={"ok": False, "imported": 2, "has_more": True,
                             "error": {"code": "page_cap"}},
                     bundlebees={"ok": True, "imported": 5, "has_more": False})
    rc, doc, calls = _run_tick_requesting(tmp_path, capsys, monkeypatch, 900_000, 4,
                                          report, ["outbox"])

    assert calls[0].count("--source") == 1
    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert doc["error"]["code"] == "source_incomplete", (
        "the report named a source the tick did not ask for")


def test_a_bounded_report_whose_only_cap_is_an_unrequested_source_is_incomplete(
        tmp_path, capsys, monkeypatch):
    """A capped source nobody requested cannot carry the bounded branch."""

    report = _report(outbox={"ok": True, "imported": 1, "has_more": False},
                     bundlebees={"ok": False, "imported": 2, "has_more": True,
                                 "error": {"code": "page_cap"}})
    rc, doc, _ = _run_tick_requesting(tmp_path, capsys, monkeypatch, 900_000, 4,
                                      report, ["outbox"])

    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert doc["error"]["code"] == "source_incomplete", (
        "the only page_cap entry belonged to an unrequested source")


def test_a_bounded_report_that_renames_a_requested_source_is_incomplete(
        tmp_path, capsys, monkeypatch):
    """A case or spelling variant is a different key, so it is not a match."""

    report = _report(Outbox={"ok": False, "imported": 2, "has_more": True,
                             "error": {"code": "page_cap"}})
    rc, doc, _ = _run_tick_requesting(tmp_path, capsys, monkeypatch, 900_000, 4,
                                      report, ["outbox"])

    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert doc["error"]["code"] == "source_incomplete", (
        "\"Outbox\" is not the requested \"outbox\"; the requested source is absent")


@pytest.mark.parametrize("requested,report,expected_code", [
    # missing: a requested source absent beside a valid cap (AC-015)
    (["outbox", "bundlebees"],
     _report(outbox={"ok": False, "imported": 2, "has_more": True,
                     "error": {"code": "page_cap"}}),
     "source_incomplete"),
    # extra: a valid cap plus a source that was never requested
    (["outbox"],
     _report(outbox={"ok": False, "imported": 2, "has_more": True,
                     "error": {"code": "page_cap"}},
             bundlebees={"ok": True, "imported": 5, "has_more": False}),
     "source_incomplete"),
    # cap only on an extra source, every requested source complete
    (["outbox"],
     _report(outbox={"ok": True, "imported": 1, "has_more": False},
             bundlebees={"ok": False, "imported": 2, "has_more": True,
                         "error": {"code": "page_cap"}}),
     "source_incomplete"),
    # empty
    (["outbox"], {"ok": False, "sources": {}}, "source_incomplete"),
    # malformed: a capped entry whose imported count is not a count
    (["outbox"],
     _report(outbox={"ok": False, "imported": "2", "has_more": True,
                     "error": {"code": "page_cap"}}),
     "source_incomplete"),
    # all complete (ok: true everywhere) but exit 4
    (["outbox"],
     _report(outbox={"ok": True, "imported": 3, "has_more": False}),
     "source_incomplete"),
    # all complete, two sources, exit 4
    (["outbox", "bundlebees"],
     _report(outbox={"ok": True, "imported": 3, "has_more": False},
             bundlebees={"ok": True, "imported": 4, "has_more": False}),
     "source_incomplete"),
    # renamed: a variant key instead of the requested name
    (["outbox"],
     _report(Outbox={"ok": False, "imported": 2, "has_more": True,
                     "error": {"code": "page_cap"}}),
     "source_incomplete"),
    # control: the set equals the requested set, so this one is a bounded tick
    (["outbox"],
     _report(outbox={"ok": False, "imported": 2, "has_more": True,
                     "error": {"code": "page_cap"}}),
     None),
], ids=["missing", "extra", "cap-only-on-extra", "empty", "malformed",
        "all-complete-but-exit-4", "all-complete-two-sources", "renamed", "exact-set"])
def test_the_exit_4_source_set_matrix(tmp_path, capsys, monkeypatch, requested, report,
                                      expected_code):
    """Every cell of the exit-4 set matrix, pinned in one table.

    ``None`` is the only healthy row: exit 0, no error, the committed pages
    counted. Every other row is refused as ``source_incomplete`` -- never a
    healthy partial tick, never ``source_unavailable`` for a shape the contract
    has already named.
    """

    rc, doc, _ = _run_tick_requesting(tmp_path, capsys, monkeypatch, 900_000, 4,
                                      report, requested)

    if expected_code is None:
        assert rc == rails_tick.EXIT_OK
        assert doc["ok"] is True
        assert "error" not in doc
        assert doc["imported"] == 2
        assert doc["has_more"] is True
        assert doc["decision"] != DONE
        return
    assert rc == rails_tick.EXIT_DEGRADED
    assert doc["ok"] is False
    assert doc["error"]["code"] == expected_code
    assert doc["decision"] != DONE
