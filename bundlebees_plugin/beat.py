"""The beat flow: the sweep backstop's duties, with the reconciliation sweep first.

:func:`beat` runs from the factory driver's opt-in ``--sweep`` backstop — at
most once per ``--sweep-interval-s`` (default 1800 s) — not from the Hermes
30-minute heartbeat, which is an LLM prompt job that works the campaign plan's
slices and the merge stream. The beat is the **reconcile safety net only**:
landings are dispatched by the event-driven factory service (seconds) or the
2-minute scout hook, and the beat classifies whatever those push triggers
missed.
Its duties used to be implicit and
sequenced by whatever the turn happened to be busy with — which is how the gap
happened: while the beats were working the merge wave, completed bees whose
branches were never pushed sat unprocessed for 30+ minutes because nothing
diffed the launcher's attempt list against origin. This module makes
completed-attempt reconciliation a *first-class* duty: every beat runs
:func:`beat_reconciliation.sweep` — the launcher-side diff the no-LLM scout
structurally cannot do — before and regardless of the merge stream, and reports
both duties even when one fails or is busy.

The flag-gated ready-column observation (:mod:`bundlebees_plugin.board_stock`)
is a third, observation-only duty; with its flag unset it does not exist.

The scout's origin-delta detection is unchanged: :func:`scout_tick` performs
exactly the same read-only classification the sweep uses, writes nothing, and
leaves any acting to its caller.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Mapping

from . import beat_reconciliation
from . import board_plan_orphans
from . import board_stock
from .security import scrub

SCHEMA = "rizzstack.beat-report/1"

#: The beat's duties, in the order the beat runs them. The reconciliation
#: sweep is first-class: it is never skipped because merge work is pending.
DUTY_SWEEP = "reconcile_completed_attempts"
DUTY_MERGE = "merge_stream"
#: Flag-gated: ready-column stocking is an observation, never an action.
DUTY_STOCK = "stock_ready_column"
#: Plan/board drift: actionable cards with no slice, reported or folded.
DUTY_PLAN_ORPHANS = "board_plan_orphans"

_MAX_TEXT = 300


def _clip(text: str) -> str:
    return str(text)[:_MAX_TEXT]


def _stock_duty(state_dir: Path, *, now: Any = None) -> dict[str, Any]:
    """Observe the ready column once; a failure is a duty error, not a crash."""

    try:
        record = board_stock.flag(Path(state_dir), now=now)
    except Exception as exc:  # noqa: BLE001 - the beat outlives its duties
        return {
            "status": "error",
            "code": str(getattr(exc, "code", type(exc).__name__)),
            "error": _clip(scrub(str(getattr(exc, "message", "") or exc))),
        }
    return {
        "status": "ok",
        "state": record.get("state"),
        "ready_approved": record.get("ready_approved"),
        "free_slots": record.get("free_slots"),
        "shortfall": record.get("shortfall"),
        "revision": record.get("revision"),
        "notified": record.get("notified"),
    }


def beat(
    state_dir: Path,
    *,
    launcher: Any,
    origin_branches: Any,
    open_prs: Any,
    merge_stream: Callable[[], Any] | None = None,
    processor: Any = None,
    branch_of: Callable[[Mapping[str, Any]], Any] | None = None,
    plan_path: Any = None,
    board_reader: Callable[[], Any] | None = None,
    now: Any = None,
    wait_s: float = 0.0,
) -> dict[str, Any]:
    """Run one beat: the reconciliation sweep first, then the merge stream.

    ``merge_stream`` is the beat's existing wave work (integration ticks and
    the like); a busy or failing merge stream never gates or eats the sweep.
    The report carries every duty's own status, and the beat's overall status
    is ``busy``/``partial``/``ok`` accordingly.
    """

    duties: dict[str, Any] = {}
    duties[DUTY_SWEEP] = beat_reconciliation.sweep(
        Path(state_dir),
        launcher=launcher,
        origin_branches=origin_branches,
        open_prs=open_prs,
        processor=processor,
        branch_of=branch_of,
        now=now,
        wait_s=wait_s,
    )
    if merge_stream is not None:
        try:
            outcome = merge_stream()
        except Exception as exc:  # noqa: BLE001 - the beat outlives its duties
            duties[DUTY_MERGE] = {
                "status": "error",
                "error": _clip(scrub(f"{type(exc).__name__}: {exc}")),
            }
        else:
            duties[DUTY_MERGE] = (
                dict(outcome)
                if isinstance(outcome, Mapping)
                else {"status": "ok", "result": _clip(scrub(str(outcome)))}
            )
    if plan_path is not None:
        try:
            plan_result = board_plan_orphans.check(
                Path(plan_path), board_reader=board_reader, fold=True
            )
        except Exception as exc:  # noqa: BLE001 - the beat outlives its duties
            duties[DUTY_PLAN_ORPHANS] = {
                "status": "error",
                "reason": board_plan_orphans.REASON_PLAN_INVALID,
                "reported": [],
                "folded": [],
                "error": _clip(scrub(f"{type(exc).__name__}: {exc}")),
            }
        else:
            duties[DUTY_PLAN_ORPHANS] = {
                "status": "ok" if plan_result.get("ok") else "error",
                "reason": plan_result.get("reason"),
                "reported": list(plan_result.get("reported") or []),
                "folded": list(plan_result.get("folded") or []),
            }
    # Flag-gated and observation-only: with BUNDLEBEES_BOARD_STOCK unset the
    # duty does not exist, so the report and the filesystem are unchanged.
    if board_stock.enabled():
        duties[DUTY_STOCK] = _stock_duty(Path(state_dir), now=now)
    statuses = [str(duty.get("status") or "ok") for duty in duties.values()]
    # The merge stream being busy is normal operation, not a beat failure: the
    # overall status reflects a busy sweep, a failing duty, or success.
    overall = (
        "busy"
        if str(duties[DUTY_SWEEP].get("status") or "") == "busy"
        else ("partial" if "error" in statuses else "ok")
    )
    return {
        "schema": SCHEMA,
        "at": beat_reconciliation.stamp(now),
        "status": overall,
        "duties": duties,
    }


def scout_tick(
    state_dir: Path,
    *,
    launcher: Any,
    origin_branches: Any,
    open_prs: Any,
    branch_of: Callable[[Mapping[str, Any]], Any] | None = None,
    now: Any = None,
) -> dict[str, Any]:
    """The no-LLM scout tick: diff the launcher attempt list against origin.

    Read-only end to end: the same classification the sweep uses, no
    processing, no claim files, no durable writes. The scout keeps reporting;
    the beat keeps acting.
    """

    return beat_reconciliation.sweep(
        Path(state_dir),
        launcher=launcher,
        origin_branches=origin_branches,
        open_prs=open_prs,
        processor=None,
        branch_of=branch_of,
        now=now,
        record=False,
        claim=False,
    )


__all__ = [
    "DUTY_MERGE",
    "DUTY_PLAN_ORPHANS",
    "DUTY_STOCK",
    "DUTY_SWEEP",
    "SCHEMA",
    "beat",
    "scout_tick",
]
