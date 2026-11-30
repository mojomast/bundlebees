"""Keep the board and the campaign plan in step.

Every actionable board card is expected to have a plan slice.  This module
reports the cards that do not, and can fold them into the plan as planned
slices under an ``orphans`` wave.  It is report-only unless folding is asked
for, and folding is idempotent: a card referenced by a slice id or by a
slice's ``board_card`` is never folded twice.

Two card shapes are deliberately not actionable:

* terminal cards (``done``, ``cancelled``/``canceled``, ``archive``/``archived``
  and ``completed``), normalised case- and whitespace-insensitively;
* cards carrying a ``bundlebees-card-only`` marker line in their body, which
  says the owner tracks that card outside the plan.

The beat calls :func:`check` each tick.  Everything it can fail on is a
structured reason, never an exception: an unreadable board, an unreadable plan
and an invalid plan all come back in the result.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping

SCHEMA = "rizzstack.board-plan-orphans/1"

CARD_ONLY_MARKER = "bundlebees-card-only"

TERMINAL_STATUSES = frozenset(
    {
        "done",
        "cancelled",
        "canceled",
        "archive",
        "archived",
        "completed",
    }
)

REASON_OK = "ok"
REASON_ORPHANS_REPORTED = "orphans_reported"
REASON_ORPHANS_FOLDED = "orphans_folded"
REASON_BOARD_UNREADABLE = "board_unreadable"
REASON_PLAN_UNREADABLE = "plan_unreadable"
REASON_PLAN_INVALID = "plan_invalid"
REASON_PLAN_UNWRITABLE = "plan_unwritable"


class BoardPlanError(Exception):
    """A stable refusal name for a board or plan that cannot be processed."""

    def __init__(self, code: str, message: str, fix: str = "") -> None:
        super().__init__(message)
        self.code = str(code)
        self.message = str(message)
        self.fix = str(fix)


def _mapping(value: Any) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _normal_status(value: Any) -> str:
    return str(value if value is not None else "").strip().lower()


def actionable(card: Mapping[str, Any]) -> bool:
    """True when a card is neither terminal nor card-only."""

    if card_only(card):
        return False
    return _normal_status(card.get("status")) not in TERMINAL_STATUSES


def card_only(card: Mapping[str, Any]) -> bool:
    """True when the body carries its own ``bundlebees-card-only`` marker line."""

    body = card.get("body")
    if not isinstance(body, str):
        return False
    for line in body.splitlines():
        stripped = line.strip()
        if stripped == CARD_ONLY_MARKER:
            return True
        if stripped.startswith(CARD_ONLY_MARKER + ":"):
            return True
        if stripped.startswith(CARD_ONLY_MARKER + " "):
            return True
    return False


def parse_board_cards(payload: Any) -> list[dict[str, Any]]:
    """Return the board's task list as normalised card mappings.

    A payload without a task list is unreadable; cards without a usable string
    id are ignored because they cannot be reported or referenced by a slice.
    """

    body = _mapping(payload)
    if body is None:
        raise BoardPlanError(REASON_BOARD_UNREADABLE, "the board payload is not an object")
    tasks = body.get("tasks")
    if not isinstance(tasks, list):
        raise BoardPlanError(REASON_BOARD_UNREADABLE, "the board payload has no task list")

    cards: list[dict[str, Any]] = []
    for raw in tasks:
        item = _mapping(raw)
        if item is None:
            continue
        card_id = item.get("id")
        if not isinstance(card_id, str) or not card_id:
            continue
        card = dict(item)
        card.setdefault("title", "")
        card.setdefault("status", "")
        card.setdefault("body", "")
        card["card_only"] = card_only(card)
        cards.append(card)
    return cards


def _wave_slices(wave: Any) -> list[Any]:
    if not isinstance(wave, Mapping):
        raise BoardPlanError(REASON_PLAN_INVALID, "a wave is not an object")
    if "slices" not in wave:
        return []
    slices = wave.get("slices")
    if not isinstance(slices, list):
        raise BoardPlanError(REASON_PLAN_INVALID, "a wave's slices is not a list")
    return slices


def flatten_plan_slices(plan: Any) -> list[dict[str, Any]]:
    """Return every slice, all waves in order and the top-level list last."""

    body = _mapping(plan)
    if body is None:
        raise BoardPlanError(REASON_PLAN_INVALID, "the plan is not an object")

    waves = body.get("waves", [])
    if not isinstance(waves, list):
        raise BoardPlanError(REASON_PLAN_INVALID, "the plan's waves is not a list")

    collected: list[dict[str, Any]] = []
    for wave in waves:
        for item in _wave_slices(wave):
            if not isinstance(item, Mapping):
                raise BoardPlanError(REASON_PLAN_INVALID, "a slice is not an object")
            collected.append(dict(item))

    if "slices" in body:
        top = body.get("slices")
        if not isinstance(top, list):
            raise BoardPlanError(REASON_PLAN_INVALID, "the plan's slices is not a list")
        for item in top:
            if not isinstance(item, Mapping):
                raise BoardPlanError(REASON_PLAN_INVALID, "a slice is not an object")
            collected.append(dict(item))
    return collected


def plan_references(plan: Any) -> set[str]:
    """Collect every non-empty string slice id and board_card in the plan."""

    references: set[str] = set()
    for item in flatten_plan_slices(plan):
        for key in ("id", "board_card"):
            value = item.get(key)
            if isinstance(value, str) and value:
                references.add(value)
    return references


def find_orphans(cards: Any, plan: Any) -> list[dict[str, Any]]:
    """Return the actionable, unreferenced cards sorted by id."""

    references = plan_references(plan)
    orphans: list[dict[str, Any]] = []
    for raw in cards or []:
        card = _mapping(raw)
        if card is None:
            continue
        card_id = card.get("id")
        if not isinstance(card_id, str) or not card_id:
            continue
        if card.get("card_only") is True or card_only(card):
            continue
        status = _normal_status(card.get("status"))
        if status in TERMINAL_STATUSES:
            continue
        if card_id in references:
            continue
        title = card.get("title")
        orphans.append(
            {
                "id": card_id,
                "title": str(title) if title is not None else "",
                "status": status,
                "card_only": False,
            }
        )
    orphans.sort(key=lambda item: item["id"])
    return orphans


def _new_orphans_wave(waves: list[Any]) -> dict[str, Any]:
    highest = 0
    for wave in waves:
        if not isinstance(wave, Mapping):
            continue
        number = wave.get("wave")
        if isinstance(number, (int, float)) and not isinstance(number, bool):
            highest = max(highest, int(number))
    return {"wave": highest + 1, "name": "orphans", "status": "open", "slices": []}


def _folded_waves(folded_plan: dict[str, Any]) -> list[Any]:
    waves = folded_plan.get("waves")
    if waves is None:
        waves = []
        folded_plan["waves"] = waves
    return waves


def _orphans_target(waves: list[Any]) -> Any:
    target = next(
        (
            wave
            for wave in waves
            if isinstance(wave, Mapping) and wave.get("name") == "orphans"
        ),
        None,
    )
    if target is None:
        target = _new_orphans_wave(waves)
        waves.append(target)
    return target


def _orphans_slices(target: Any) -> list[Any]:
    slices = target.get("slices")
    if not isinstance(slices, list):
        slices = []
        target["slices"] = slices
    return slices


def _foldable_orphan(raw: Any, references: set[str]) -> Mapping[str, Any] | None:
    orphan = _mapping(raw)
    if orphan is None:
        return None
    card_id = orphan.get("id")
    if not isinstance(card_id, str) or not card_id:
        return None
    if orphan.get("card_only") is True or card_only(orphan):
        return None
    if card_id in references:
        return None
    return orphan


def fold_orphans(
    plan: Any, orphans: Any, *, repo: str = ""
) -> tuple[dict[str, Any], list[str]]:
    """Deep-copy the plan and append one planned slice per unreferenced orphan."""

    references = plan_references(plan)
    folded_plan = copy.deepcopy(dict(plan))
    waves = _folded_waves(folded_plan)
    slices = _orphans_slices(_orphans_target(waves))

    folded: list[str] = []
    for raw in orphans or []:
        orphan = _foldable_orphan(raw, references)
        if orphan is None:
            continue
        card_id = orphan["id"]
        title = orphan.get("title")
        slices.append(
            {
                "id": card_id,
                "board_card": card_id,
                "title": str(title) if title is not None else "",
                "status": "planned",
                "repo": repo,
                "note": f"folded from board card {card_id}",
            }
        )
        references.add(card_id)
        folded.append(card_id)
    return folded_plan, folded


def _result(
    reason: str,
    *,
    reported: list[str] | None = None,
    folded: list[str] | None = None,
) -> dict[str, Any]:
    ok = reason in {REASON_OK, REASON_ORPHANS_REPORTED, REASON_ORPHANS_FOLDED}
    return {
        "schema": SCHEMA,
        "ok": ok,
        "reason": reason,
        "reported": list(reported or []),
        "folded": list(folded or []),
    }


def _write_plan(path: Path, plan: Mapping[str, Any]) -> None:
    fd, temporary = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(dict(plan), handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _board_payload(
    board_reader: Callable[[], Any] | None, board: Any
) -> Any:
    if board_reader is not None:
        try:
            return board_reader()
        except Exception:
            return None
    return board


def check(
    plan_path: Any,
    *,
    board_reader: Callable[[], Any] | None = None,
    fold: bool = False,
    board: Any = None,
    repo: str = "",
    now: Any = None,
) -> dict[str, Any]:
    """Report (and optionally fold) board cards that have no plan slice."""

    path = Path(plan_path)
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return _result(REASON_PLAN_UNREADABLE)

    try:
        flatten_plan_slices(plan)
    except BoardPlanError:
        return _result(REASON_PLAN_INVALID)

    payload = _board_payload(board_reader, board)

    try:
        cards = parse_board_cards(payload)
    except BoardPlanError:
        return _result(REASON_BOARD_UNREADABLE)

    orphans = find_orphans(cards, plan)
    reported = [orphan["id"] for orphan in orphans]

    if not fold:
        reason = REASON_ORPHANS_REPORTED if reported else REASON_OK
        return _result(reason, reported=reported)

    try:
        folded_plan, folded = fold_orphans(plan, orphans, repo=repo)
    except BoardPlanError:
        return _result(REASON_PLAN_INVALID, reported=reported)

    if not folded:
        return _result(REASON_OK, reported=reported)

    try:
        _write_plan(path, folded_plan)
    except OSError:
        return _result(REASON_PLAN_UNWRITABLE, reported=reported)

    return _result(REASON_ORPHANS_FOLDED, reported=reported, folded=folded)


__all__ = [
    "BoardPlanError",
    "CARD_ONLY_MARKER",
    "SCHEMA",
    "actionable",
    "card_only",
    "check",
    "find_orphans",
    "flatten_plan_slices",
    "fold_orphans",
    "parse_board_cards",
    "plan_references",
]
