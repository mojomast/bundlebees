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
import fcntl
import http.client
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
EXIT_PARTIAL = 4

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


def _head_payload(body: bytes) -> tuple[str, int | None]:
    """Parse a head document, refusing anything that is not complete."""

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
    if remaining is None:
        return head, None
    if isinstance(remaining, bool) or not isinstance(remaining, int):
        raise _HeadRefused("head_incomplete")
    if remaining < 0:
        raise _HeadRefused("head_incomplete")
    return head, remaining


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
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        ValueError,
        TimeoutError,
    ) as exc:
        raise _HeadRefused("head_unavailable") from exc
    if status is not None and not 200 <= int(status) < 300:
        raise _HeadRefused("head_unavailable")
    if len(body) > _MAX_HEAD_BYTES:
        raise _HeadRefused("head_incomplete")
    return _head_payload(body)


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
    return _ingest_payload(stream.getvalue(), code)


def _ingest_payload(text: str, code: int) -> tuple[int, dict]:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    if not lines:
        return code, {}
    try:
        payload = json.loads(lines[-1])
    except ValueError:
        return code, {}
    return code, payload if isinstance(payload, dict) else {}


def _error_code(value) -> str | None:
    if not isinstance(value, dict):
        return None
    code = value.get("code")
    return code if isinstance(code, str) and code else None


def _payload_code(payload: dict, fallback: str) -> str:
    code = _error_code(payload.get("error"))
    if code:
        return code
    sources = payload.get("sources")
    if isinstance(sources, dict):
        for entry in sources.values():
            if not isinstance(entry, dict) or entry.get("ok") is not False:
                continue
            code = _error_code(entry.get("error"))
            if code and code != "page_cap":
                return code
    return fallback


def _ledger_events(connection: sqlite3.Connection) -> list | None:
    row = connection.execute(
        "select seq, rails_hash from event_rows order by seq desc limit 1"
    ).fetchone()
    return [row["seq"], row["rails_hash"]] if row is not None else None


def _ledger_sources(connection: sqlite3.Connection) -> dict:
    return {
        row["source_key"]: [row["page"], row["cursor"]]
        for row in connection.execute(
            "select source_key, page, cursor from source_pages"
            " where page = (select max(page) from source_pages as p"
            " where p.source_key = source_pages.source_key)"
            " order by source_key"
        )
    }


def _ledger_chains(connection: sqlite3.Connection) -> dict:
    return {
        row["chain_id"]: [row["next_seq"], row["state"], row["head_hash"]]
        for row in connection.execute(
            "select chain_id, next_seq, state, head_hash"
            " from import_cursors order by chain_id"
        )
    }


def _ledger_snapshot(connection: sqlite3.Connection) -> dict:
    tables = {
        row["name"]
        for row in connection.execute(
            "select name from sqlite_master where type='table'"
        )
    }
    state: dict = {}
    if "event_rows" in tables:
        state["events"] = _ledger_events(connection)
    if "source_pages" in tables:
        state["sources"] = _ledger_sources(connection)
    if "import_cursors" in tables:
        state["chains"] = _ledger_chains(connection)
    return state


def _ledger_present(path: str) -> bool | None:
    """Whether an entry exists at ``path``: ``False`` absent, ``None`` unreadable."""

    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    return True


def _ledger_cursor_read(path: str) -> str:
    """The canonical snapshot string of an existing ledger; raises on any failure."""

    uri = "file:" + urllib.parse.quote(str(Path(path))) + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=5)
    try:
        connection.row_factory = sqlite3.Row
        snapshot = _ledger_snapshot(connection)
    finally:
        try:
            connection.close()
        except sqlite3.Error:
            pass
    if not snapshot:
        raise ValueError("the ledger has none of the recognised tables")
    return json.dumps(snapshot, sort_keys=True, separators=(",", ":"))


def _ledger_cursor(path: str) -> tuple[str, str | None]:
    """Read the ledger cursor tagged ``absent``, ``unreadable`` or ``ok``.

    Only ``os.lstat`` saying the entry does not exist is ``absent`` (first use).
    Every other outcome -- permissions, a dangling symlink, a directory, an
    unreadable database, or an existing file with none of the recognised tables
    -- is ``unreadable`` so the tick refuses instead of treating it as first use.
    """

    present = _ledger_present(path)
    if present is False:
        return "absent", None
    if present is None:
        return "unreadable", None
    try:
        return "ok", _ledger_cursor_read(path)
    except Exception:
        return "unreadable", None


def _marker_path(state_dir: str) -> Path:
    return Path(state_dir) / _MARKER_NAME


def _pair(entry) -> tuple[str, str] | None:
    if not isinstance(entry, dict):
        return None
    head, cursor = entry.get("head"), entry.get("cursor")
    if not isinstance(head, str) or not head:
        return None
    if not isinstance(cursor, str) or not cursor:
        return None
    return head, cursor


def _announced_pairs(marker) -> list[tuple[str, str]] | None:
    announced = marker.get("announced")
    if not isinstance(announced, list) or not announced:
        return None
    pairs = [_pair(entry) for entry in announced]
    if any(pair is None for pair in pairs):
        return None
    return pairs


def _marker_pairs(marker) -> list[tuple[str, str]] | None:
    """The announced (head, cursor) pairs a marker records, or ``None`` if malformed."""

    if not isinstance(marker, dict):
        return None
    if "announced" in marker:
        return _announced_pairs(marker)
    # the one-pair shape written before the history existed, read as one entry
    pair = _pair(marker)
    return [pair] if pair is not None else None


def _read_marker(state_dir: str) -> tuple[str, list[tuple[str, str]]]:
    """Read the marker once: ``absent`` (empty history), ``ok`` (pairs) or ``unreadable``."""

    path = _marker_path(state_dir)
    # lstat distinguishes a missing marker from every other failure, including
    # a dangling symlink or an unreadable directory, which must never look absent
    try:
        os.lstat(path)
    except FileNotFoundError:
        return "absent", []
    except OSError:
        return "unreadable", []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            marker = json.load(handle)
    except (OSError, ValueError, RecursionError):
        return "unreadable", []
    pairs = _marker_pairs(marker)
    if pairs is None:
        return "unreadable", []
    return "ok", pairs


def _marker_state(state_dir: str, head: str, cursor: str | None) -> str:
    """Classify the marker: ``same``, ``different``, ``absent`` or ``unreadable``."""

    state, pairs = _read_marker(state_dir)
    if state == "unreadable":
        return "unreadable"
    if state == "absent":
        return "absent"
    return "same" if (head, cursor) in pairs else "different"


def _remember(state_dir: str, head: str, cursor: str | None, pairs) -> None:
    """Append one pair to the history read under the lock; history is never evicted."""

    history = [pair for pair in (pairs or []) if pair != (head, cursor)]
    history.append((head, cursor))
    document = {"announced": [{"head": h, "cursor": c} for h, c in history]}
    directory = Path(state_dir)
    fd, name = tempfile.mkstemp(prefix=".rails-tick-", dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, _marker_path(state_dir))
        directory_fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.unlink(name)
        except OSError:
            pass
        raise


def _acquire_tick_lock(ledger: str) -> int | None:
    """Open the ledger's tick lock without blocking; ``None`` if already held.

    The lock is keyed on the ledger's real path, so two ticks that share a
    ledger serialize whatever state directory each was given.
    """

    path = Path(os.path.realpath(ledger) + ".tick.lock")
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    except OSError:
        os.close(fd)
        raise
    return fd


def _release_tick_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        os.close(fd)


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


def _source_entry_ok(entry) -> bool:
    if not isinstance(entry, dict) or entry.get("ok") is not True:
        return False
    imported = entry.get("imported")
    if isinstance(imported, bool) or not isinstance(imported, int) or imported < 0:
        return False
    return isinstance(entry.get("has_more"), bool)


def _summarize_sources(sources, requested) -> tuple[int, bool] | None:
    """Validate a complete, non-empty, well-typed source picture; ``None`` if not.

    Every entry the ingest reported must be valid — a failed or malformed extra
    entry is not ignorable evidence — and every requested name must be present.
    Requested names are counted once, so a repeated ``--source`` cannot
    double-count imports.
    """

    if not isinstance(sources, dict) or not sources:
        return None
    if not all(_source_entry_ok(entry) for entry in sources.values()):
        return None
    wanted = list(dict.fromkeys(requested))
    missing = [name for name in wanted if name not in sources]
    if missing:
        return None
    entries = [sources[name] for name in wanted] if wanted else list(sources.values())
    imported = sum(entry["imported"] for entry in entries)
    has_more = any(entry["has_more"] for entry in entries)
    return imported, has_more


def _bounded_entry_ok(entry) -> bool:
    """Validate one source entry in a bounded (exit-4) ingest report."""

    if not isinstance(entry, dict) or not isinstance(entry.get("ok"), bool):
        return False
    imported = entry.get("imported")
    if isinstance(imported, bool) or not isinstance(imported, int) or imported < 0:
        return False
    if not isinstance(entry.get("has_more"), bool):
        return False
    if entry["ok"] is True:
        return entry.get("error") is None and entry["has_more"] is False
    if _error_code(entry.get("error")) != "page_cap":
        return False
    return entry["has_more"] is True


def _bounded_cap(entry) -> bool:
    return (
        isinstance(entry, dict)
        and entry.get("ok") is False
        and _error_code(entry.get("error")) == "page_cap"
    )


def _requested_set_matches(sources, requested) -> bool:
    """True when ``sources`` names exactly the requested set, once each."""

    if not isinstance(sources, dict) or not sources:
        return False
    return set(sources) == set(dict.fromkeys(requested))


def _bounded_summary(ingest, requested) -> tuple[int, bool] | None:
    """Validate a capped ingest report; ``None`` means it is not a bounded tick.

    The document must declare failure itself, carry no top-level error, name
    exactly the requested sources once each, be well typed, and contain at
    least one real page cap. A non-cap failure is not a partial tick.
    """

    if not isinstance(ingest, dict):
        return None
    if ingest.get("ok") is not False or ingest.get("error") is not None:
        return None
    sources = ingest.get("sources")
    if not isinstance(sources, dict) or not sources:
        return None
    wanted = list(dict.fromkeys(requested))
    if set(sources) != set(wanted):
        return None
    entries = [sources[name] for name in wanted]
    if not all(_bounded_entry_ok(entry) for entry in entries):
        return None
    if not any(_bounded_cap(entry) for entry in entries):
        return None
    imported = sum(entry["imported"] for entry in entries)
    has_more = any(entry["has_more"] for entry in entries)
    return imported, has_more


def _bounded_tick(ingest: dict, requested, head: str,
                  remaining: int | None) -> tuple[dict, int]:
    """Turn a validated exit-4 report into the pre-P7 capped tick outcome."""

    summary = _bounded_summary(ingest, requested)
    if summary is None:
        # a report that does not account for exactly the requested set is
        # source_incomplete, whatever code an individual entry also carries
        if ingest.get("error") is not None:
            return _degraded("source_incomplete", head)
        if not _requested_set_matches(ingest.get("sources"), requested):
            return _degraded("source_incomplete", head)
        return _degraded(_payload_code(ingest, "source_incomplete"), head)
    imported, has_more = summary

    decision = decide(has_more, imported, remaining)
    if decision == DONE:
        decision = SILENT
    payload = {
        "ok": True,
        "decision": decision,
        "head": head,
        "imported": imported,
        "has_more": has_more,
        "remaining": remaining,
        "printed": False,
        "sources": ingest.get("sources"),
    }
    return payload, EXIT_OK


def _degraded(code: str, head: str | None = None) -> tuple[dict, int]:
    payload: dict = {"ok": False, "decision": SILENT}
    if head is not None:
        payload["head"] = head
    payload["error"] = {"code": code}
    return payload, EXIT_DEGRADED


def _announce_done(args, head: str, cursor: str | None) -> tuple[dict, int] | None:
    """Print DONE at most once per (head, cursor); ``None`` means not announced.

    ``cursor`` is read *after* the ingest ran, so the pair recorded and checked
    is the state the tick actually produced. An empty or unreadable cursor
    refuses instead of announcing. The whole tick holds the ledger lock, so the
    check and the update are serialized.
    """

    if not cursor or cursor == "{}":
        return _degraded("state_unavailable", head)
    try:
        state, pairs = _read_marker(args.state_dir)
        if state == "unreadable":
            return _degraded("state_unavailable", head)
        if (head, cursor) in pairs:
            return None
        _remember(args.state_dir, head, cursor, pairs)
        return {"printed": True}, EXIT_OK
    except OSError:
        return _degraded("state_unavailable", head)


def _ingest_failure(code: int, ingest: dict, head: str) -> tuple[dict, int]:
    fallback = "not_configured" if code == EXIT_REFUSED else "source_unavailable"
    payload, label = _degraded(_payload_code(ingest, fallback), head)
    if code == EXIT_REFUSED:
        payload.pop("head", None)
        return payload, EXIT_REFUSED
    return payload, label


def _failed_tick(code: int, ingest: dict, head: str,
                 remaining: int | None, requested) -> tuple[dict, int]:
    if code == EXIT_PARTIAL:
        return _bounded_tick(ingest, requested, head, remaining)
    return _ingest_failure(code, ingest, head)


def _marker_announce(args, head: str):
    """Announce DONE for the cursor read after ingest, or ``None`` when announced."""

    state, cursor = _ledger_cursor(args.ledger)
    if state == "unreadable":
        return _degraded("state_unavailable", head)
    return _announce_done(args, head, cursor)


def _tick(args) -> tuple[dict, int]:
    try:
        head, remaining = _fetch_head(args.head_url, args.timeout)
    except _ConfigRefused as exc:
        return {"ok": False, "decision": SILENT, "error": {"code": exc.code}}, EXIT_REFUSED
    except _HeadRefused as exc:
        return _degraded(exc.code)

    # validate the ledger before any ingest: absent is first use, anything else
    # that will not read (or has no recognised tables) refuses untouched
    cursor_state, _ = _ledger_cursor(args.ledger)
    if cursor_state == "unreadable":
        return _degraded("state_unavailable", head)

    code, ingest = _run_ingest(args)
    if code != EXIT_OK or ingest.get("ok") is not True:
        return _failed_tick(code, ingest, head, remaining, args.source)

    summary = _summarize_sources(ingest.get("sources"), args.source)
    if summary is None:
        return _degraded("source_incomplete", head)
    imported, has_more = summary

    decision = decide(has_more, imported, remaining)
    printed = False
    if decision == DONE:
        announced = _marker_announce(args, head)
        if announced is not None:
            payload, label = announced
            if "error" in payload:
                return payload, label
            printed = payload["printed"]

    payload = {
        "ok": True,
        "decision": decision,
        "head": head,
        "imported": imported,
        "has_more": has_more,
        "remaining": remaining,
        "printed": printed,
        "sources": ingest.get("sources"),
    }
    return payload, EXIT_OK


def main(argv=None) -> int:
    try:
        args = _parser().parse_args(argv)
    except _ConfigRefused as exc:
        _print({"ok": False, "decision": SILENT, "error": {"code": exc.code}})
        return EXIT_REFUSED

    try:
        fd = _acquire_tick_lock(args.ledger)
    except OSError:
        payload, code = _degraded("state_unavailable")
        _print(payload)
        return code
    try:
        if fd is None:
            print('{"ok": true, "decision": "silent", "reason": "tick_running"}')
            return EXIT_OK
        try:
            payload, code = _tick(args)
        except Exception:
            payload, code = _degraded("internal_error")
        _print(payload)
        return code
    finally:
        if fd is not None:
            _release_tick_lock(fd)


if __name__ == "__main__":
    raise SystemExit(main())
