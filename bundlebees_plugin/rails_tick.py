"""Run one deterministic Rails ingest tick without a Hermes session.

The command performs a bounded head preflight, delegates the ingest itself to
``bundlebees_plugin.rails_ingest`` unchanged, and turns the result into one of
three decisions: ``done``, ``report`` or ``silent``. Every installation value
arrives as an argument, so a timer can run it from a clean checkout. Output is
one JSON line; exit codes are 0 for a completed tick, 2 for a refused
configuration and 3 for a failed or degraded tick.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sqlite3
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import rails_ingest

DONE = "done"
REPORT = "report"
SILENT = "silent"
REMAINING_FLOOR = 50_000

EXIT_OK = 0
EXIT_REFUSED = 2
EXIT_DEGRADED = 3

_MAX_HEAD_BYTES = 1 << 20
_MARKER_NAME = "rails-tick-done.json"


class _HeadRefused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _ConfigRefused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def decide(has_more, imported, remaining):
    if not has_more:
        return DONE
    if imported > 0:
        return REPORT
    if remaining is not None and remaining <= REMAINING_FLOOR:
        return DONE
    return SILENT


def _valid_head_url(value: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return False
    return (
        parsed.scheme.lower() in ("http", "https")
        and bool(parsed.netloc)
        and parsed.username is None
        and parsed.password is None
        and not any(ch.isspace() for ch in value)
    )


def _fetch_head(url: str, timeout: float) -> tuple[str, int | None]:
    if not _valid_head_url(url):
        raise _ConfigRefused("not_configured")
    request = urllib.request.Request(
        url, headers={"Accept": "application/json"}, method="GET"
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", None)
            body = response.read(_MAX_HEAD_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
        raise _HeadRefused("head_unavailable") from exc
    if status is not None and not 200 <= int(status) < 300:
        raise _HeadRefused("head_unavailable")
    if len(body) > _MAX_HEAD_BYTES:
        raise _HeadRefused("head_incomplete")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _HeadRefused("head_incomplete") from None
    if not isinstance(payload, dict):
        raise _HeadRefused("head_incomplete")
    head = payload.get("head")
    if not isinstance(head, str) or not head:
        raise _HeadRefused("head_incomplete")
    if payload.get("complete") is not True:
        raise _HeadRefused("head_incomplete")
    remaining = payload.get("remaining")
    if remaining is not None and (
        isinstance(remaining, bool) or not isinstance(remaining, int)
    ):
        raise _HeadRefused("head_incomplete")
    return head, remaining


def _ingest_argv(args) -> list[str]:
    argv = ["--ledger", args.ledger, "--state-dir", args.state_dir]
    for name in args.source:
        argv.extend(("--source", name))
    argv.extend(("--page-limit", str(args.page_limit)))
    argv.extend(("--max-pages", str(args.max_pages)))
    if args.launcher_url is not None:
        argv.extend(("--launcher-url", args.launcher_url))
    if args.launcher_chain is not None:
        argv.extend(("--launcher-chain", args.launcher_chain))
    if args.rails_token_file is not None:
        argv.extend(("--rails-token-file", args.rails_token_file))
    if args.allow_private:
        argv.append("--allow-private")
    return argv


def _run_ingest(args) -> tuple[int, dict]:
    stream = io.StringIO()
    try:
        with contextlib.redirect_stdout(stream):
            code = rails_ingest.main(_ingest_argv(args))
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else EXIT_REFUSED
    except Exception:
        return EXIT_DEGRADED, {"ok": False, "error": {"code": "source_unavailable"}}
    lines = [line for line in stream.getvalue().strip().splitlines() if line.strip()]
    if not lines:
        return code, {}
    try:
        payload = json.loads(lines[-1])
    except ValueError:
        return code, {}
    return code, payload if isinstance(payload, dict) else {}


def _payload_code(payload: dict, fallback: str) -> str:
    error = payload.get("error")
    if isinstance(error, dict):
        code = error.get("code")
        if isinstance(code, str) and code:
            return code
    sources = payload.get("sources")
    if isinstance(sources, dict):
        for entry in sources.values():
            if not isinstance(entry, dict) or entry.get("ok") is not False:
                continue
            error = entry.get("error")
            if isinstance(error, dict):
                code = error.get("code")
                if isinstance(code, str) and code:
                    return code
    return fallback


def _ledger_cursor(path: str) -> str | None:
    ledger = Path(path)
    try:
        if not ledger.is_file():
            return None
    except OSError:
        return None
    uri = "file:" + urllib.parse.quote(str(ledger)) + "?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=5)
        connection.row_factory = sqlite3.Row
    except sqlite3.Error:
        return None
    try:
        tables = {
            row["name"]
            for row in connection.execute(
                "select name from sqlite_master where type='table'"
            )
        }
        state: dict = {}
        if "event_rows" in tables:
            row = connection.execute(
                "select seq, rails_hash from event_rows order by seq desc limit 1"
            ).fetchone()
            state["events"] = (
                [row["seq"], row["rails_hash"]] if row is not None else None
            )
        if "source_pages" in tables:
            state["sources"] = {
                row["source_key"]: [row["page"], row["cursor"]]
                for row in connection.execute(
                    "select source_key, page, cursor from source_pages"
                    " where page = (select max(page) from source_pages as p"
                    " where p.source_key = source_pages.source_key)"
                    " order by source_key"
                )
            }
        if "import_cursors" in tables:
            state["chains"] = {
                row["chain_id"]: [
                    row["next_seq"], row["state"], row["head_hash"]
                ]
                for row in connection.execute(
                    "select chain_id, next_seq, state, head_hash"
                    " from import_cursors order by chain_id"
                )
            }
        return json.dumps(state, sort_keys=True, separators=(",", ":"))
    except sqlite3.Error:
        return None
    finally:
        try:
            connection.close()
        except sqlite3.Error:
            pass


def _marker_path(state_dir: str) -> Path:
    return Path(state_dir) / _MARKER_NAME


def _announced(state_dir: str, head: str, cursor: str | None) -> bool:
    try:
        with open(_marker_path(state_dir), "r", encoding="utf-8") as handle:
            marker = json.load(handle)
    except (OSError, ValueError, RecursionError):
        return False
    return (
        isinstance(marker, dict)
        and marker.get("head") == head
        and marker.get("cursor") == cursor
    )


def _remember(state_dir: str, head: str, cursor: str | None) -> None:
    directory = Path(state_dir)
    fd, name = tempfile.mkstemp(prefix=".rails-tick-", dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"head": head, "cursor": cursor}, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, _marker_path(state_dir))
    except BaseException:
        try:
            os.unlink(name)
        except OSError:
            pass
        raise


def _print(doc: dict) -> None:
    print(json.dumps(doc, sort_keys=True))


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # keep main() returning a code instead of exiting
        raise _ConfigRefused("not_configured")


def _parser() -> _Parser:
    parser = _Parser(description="Run one configured Rails ingest tick.")
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--head-url", required=True)
    parser.add_argument("--source", action="append", default=[])
    parser.add_argument("--page-limit", type=int, default=200)
    parser.add_argument("--max-pages", type=int, default=50)
    parser.add_argument("--launcher-url")
    parser.add_argument("--launcher-chain")
    parser.add_argument("--rails-token-file")
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--timeout", "--head-timeout", type=float, default=15.0)
    return parser


def main(argv=None) -> int:
    try:
        args = _parser().parse_args(argv)
    except _ConfigRefused as exc:
        _print({"ok": False, "decision": SILENT, "error": {"code": exc.code}})
        return EXIT_REFUSED

    try:
        head, remaining = _fetch_head(args.head_url, args.timeout)
    except _ConfigRefused as exc:
        _print({"ok": False, "decision": SILENT, "error": {"code": exc.code}})
        return EXIT_REFUSED
    except _HeadRefused as exc:
        _print({"ok": False, "decision": SILENT, "error": {"code": exc.code}})
        return EXIT_DEGRADED

    code, ingest = _run_ingest(args)
    if code != EXIT_OK or ingest.get("ok") is not True:
        if code == EXIT_REFUSED:
            _print({
                "ok": False,
                "decision": SILENT,
                "error": {"code": _payload_code(ingest, "not_configured")},
            })
            return EXIT_REFUSED
        _print({
            "ok": False,
            "decision": SILENT,
            "head": head,
            "error": {"code": _payload_code(ingest, "source_unavailable")},
        })
        return EXIT_DEGRADED

    sources = ingest.get("sources")
    if not isinstance(sources, dict):
        _print({
            "ok": False,
            "decision": SILENT,
            "head": head,
            "error": {"code": "source_unavailable"},
        })
        return EXIT_DEGRADED

    imported = 0
    has_more = False
    for entry in sources.values():
        if not isinstance(entry, dict):
            continue
        count = entry.get("imported")
        if isinstance(count, int) and not isinstance(count, bool) and count > 0:
            imported += count
        if entry.get("has_more") is True:
            has_more = True

    decision = decide(has_more, imported, remaining)
    printed = False
    if decision == DONE:
        cursor = _ledger_cursor(args.ledger)
        if not _announced(args.state_dir, head, cursor):
            try:
                _remember(args.state_dir, head, cursor)
            except OSError:
                _print({
                    "ok": False,
                    "decision": SILENT,
                    "head": head,
                    "error": {"code": "state_unavailable"},
                })
                return EXIT_DEGRADED
            printed = True

    _print({
        "ok": True,
        "decision": decision,
        "head": head,
        "imported": imported,
        "has_more": has_more,
        "remaining": remaining,
        "printed": printed,
        "sources": sources,
    })
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
