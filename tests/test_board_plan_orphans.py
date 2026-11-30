"""RED tests for BOARD-PLAN-SYNC: every actionable board card has a plan slice.

The board and plan payloads under ``tests/fixtures/board_plan_orphans/`` are
recorded shapes with every value scrubbed (no URLs, node ids, emails, names or
card bodies).  The product module does not exist at this revision, so each
behavioural test imports it lazily: the RED run reports one failure per cited
node id instead of a single collection error.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import subprocess
from pathlib import Path

FIXTURES = Path(__file__).with_name("fixtures") / "board_plan_orphans"
BOARD_FIXTURE = FIXTURES / "board_snapshot.json"
PLAN_FIXTURE = FIXTURES / "plan_snapshot.json"

WA_IDS = [f"t_wa{index:06d}" for index in range(1, 8)]
BODY_FILLER = "recorded card body scrubbed"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _module():
    """Import the product module lazily so RED is per node id, not collection."""

    from bundlebees_plugin import board_plan_orphans

    return board_plan_orphans


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _board():
    return _load(BOARD_FIXTURE)


def _plan():
    return _load(PLAN_FIXTURE)


def _card(card_id, status="ready", body=BODY_FILLER, title=None):
    return {
        "id": card_id,
        "title": title or f"card {card_id}",
        "status": status,
        "body": body,
    }


def _payload(*cards):
    return {"tasks": list(cards)}


def _plan_doc(*waves):
    return {"schema": "rizzstack.feature-batch/1", "waves": list(waves)}


def _wave(number, *slices):
    return {
        "wave": number,
        "name": f"wave {number}",
        "status": "in-progress",
        "slices": list(slices),
    }


def _slice(slice_id, board_card=None):
    return {
        "id": slice_id,
        "title": f"slice {slice_id}",
        "status": "planned",
        "repo": "bundlebees",
        "board_card": board_card,
    }


def _write(path: Path, plan):
    path.write_text(json.dumps(plan, indent=1, sort_keys=True), encoding="utf-8")
    return path


def _reported(module, plan, board):
    return module.check(plan, board_reader=lambda: board, fold=False)["reported"]


# ---------------------------------------------------------------------------
# AC-001: report every actionable card no slice references
# ---------------------------------------------------------------------------


def test_the_recorded_board_snapshot_reports_exactly_the_seven_wave_a_cards(tmp_path):
    module = _module()
    result = module.check(_write(tmp_path / "plan.json", _plan()), board_reader=_board, fold=False)
    assert result["reason"] == "orphans_reported"
    assert result["ok"] is True
    assert result["reported"] == WA_IDS
    assert result["folded"] == []


def test_a_slice_board_card_reference_keeps_its_card_out_of_the_report(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan_doc(_wave(1, _slice("REF-TWO", "t_ref000002"))))
    assert _reported(module, plan, _payload(_card("t_ref000002"))) == []


def test_a_slice_whose_id_is_the_card_id_references_the_card(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan_doc(_wave(1, _slice("t_idref001"))))
    assert _reported(module, plan, _payload(_card("t_idref001"))) == []


def test_done_cards_are_not_actionable(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan_doc())
    assert _reported(module, plan, _payload(_card("t_done", "done"))) == []


def test_cancelled_and_archived_cards_are_not_actionable(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan_doc())
    board = _payload(
        _card("t_cancelled", "cancelled"),
        _card("t_canceled", "canceled"),
        _card("t_archive", "archive"),
        _card("t_archived", "archived"),
    )
    assert _reported(module, plan, board) == []


def test_a_card_with_a_status_outside_the_terminal_set_is_reported(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan_doc())
    assert _reported(module, plan, _payload(_card("t_odd", "waiting-on-someone"))) == ["t_odd"]


def test_a_body_that_names_a_slice_does_not_reference_the_card(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan_doc(_wave(1, _slice("PLAN-ONLY"))))
    card = _card("t_body", "ready", body=f"Slice: PLAN-ONLY\n{BODY_FILLER}")
    assert _reported(module, plan, _payload(card)) == ["t_body"]


# ---------------------------------------------------------------------------
# AC-002: the card-only marker is respected, never reported, never folded
# ---------------------------------------------------------------------------


def test_a_card_only_marker_line_keeps_the_card_out_of_the_report(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan_doc())
    card = _card("t_only", body="bundlebees-card-only: owner tracks this outside the plan")
    assert module.card_only(card) is True
    assert _reported(module, plan, _payload(card)) == []


def test_the_card_only_marker_must_be_its_own_marker_line(tmp_path):
    module = _module()
    assert module.card_only(_card("t_near", body="note: bundlebees-card-only is handled elsewhere")) is False
    assert module.card_only(_card("t_exact", body="bundlebees-card-only")) is True
    assert module.card_only(_card("t_filler", body=BODY_FILLER)) is False


def test_the_recorded_card_only_card_is_not_reported(tmp_path):
    module = _module()
    result = module.check(_write(tmp_path / "plan.json", _plan()), board_reader=_board, fold=False)
    assert "t_only00001" not in result["reported"]


def test_a_card_only_card_is_never_folded(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan_doc())
    board = _payload(_card("t_wa_only", body="bundlebees-card-only: tracked by the owner"))
    result = module.check(plan, board_reader=lambda: board, fold=True)
    assert result["reported"] == []
    assert result["folded"] == []
    assert module.plan_references(_load(plan)) == set()


# ---------------------------------------------------------------------------
# AC-003: flatten plan.json slices
# ---------------------------------------------------------------------------


def test_flatten_plan_slices_reads_every_wave_and_the_top_level_list():
    module = _module()
    plan = {
        "slices": [{"id": "TOP"}],
        "waves": [
            {"wave": 1, "slices": [{"id": "W1"}]},
            {"wave": 2, "slices": [{"id": "W2"}]},
            {"wave": 3},
        ],
    }
    assert [item["id"] for item in module.flatten_plan_slices(plan)] == ["W1", "W2", "TOP"]


def test_flatten_plan_slices_refuses_a_plan_that_is_not_an_object():
    module = _module()
    try:
        module.flatten_plan_slices([])
    except module.BoardPlanError as exc:
        assert exc.code == "plan_invalid"
    else:
        raise AssertionError("a plan that is not an object must be refused")


def test_flatten_plan_slices_refuses_waves_that_are_not_a_list():
    module = _module()
    try:
        module.flatten_plan_slices({"waves": {}})
    except module.BoardPlanError as exc:
        assert exc.code == "plan_invalid"
    else:
        raise AssertionError("waves that are not a list must be refused")


def test_plan_references_collects_slice_ids_and_board_cards():
    module = _module()
    plan = {
        "waves": [
            {"slices": [{"id": "A", "board_card": "t_1"}, {"id": "B"}, {"board_card": "t_2"}]}
        ]
    }
    assert module.plan_references(plan) == {"A", "t_1", "B", "t_2"}


# ---------------------------------------------------------------------------
# AC-004: folding is idempotent and never duplicates a slice
# ---------------------------------------------------------------------------


def test_folding_appends_one_planned_slice_per_orphan_under_the_orphans_wave(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan())
    before = len(module.flatten_plan_slices(_load(plan)))
    result = module.check(plan, board_reader=_board, fold=True, repo="bundlebees")
    assert result["folded"] == WA_IDS
    after = _load(plan)
    slices = module.flatten_plan_slices(after)
    assert len(slices) == before + len(WA_IDS)
    waves = [wave for wave in after["waves"] if wave.get("name") == "orphans"]
    assert len(waves) == 1
    folded = {item["id"]: item for item in waves[0]["slices"]}
    assert sorted(folded) == WA_IDS
    for card_id in WA_IDS:
        assert folded[card_id]["board_card"] == card_id
        assert folded[card_id]["status"] == "planned"
        assert folded[card_id]["repo"] == "bundlebees"


def test_folding_the_same_orphans_again_is_a_no_op(tmp_path):
    module = _module()
    plan = _plan()
    orphans = module.find_orphans(module.parse_board_cards(_board()), plan)
    first, folded_first = module.fold_orphans(plan, orphans, repo="bundlebees")
    second, folded_second = module.fold_orphans(first, orphans, repo="bundlebees")
    assert folded_first == WA_IDS
    assert folded_second == []
    assert len(module.flatten_plan_slices(second)) == len(module.flatten_plan_slices(first))


def test_a_second_check_after_folding_reports_zero(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan())
    first = module.check(plan, board_reader=_board, fold=True)
    second = module.check(plan, board_reader=_board, fold=True)
    assert first["reported"] == WA_IDS
    assert second["reported"] == []
    assert second["folded"] == []
    assert second["reason"] == "ok"


def test_folding_an_already_present_card_creates_no_duplicate_slice(tmp_path):
    module = _module()
    plan = _plan_doc(_wave(1, _slice("EXISTING", "t_wa000001")))
    orphans = [{"id": "t_wa000001", "status": "ready", "title": "already referenced", "card_only": False}]
    folded_plan, folded = module.fold_orphans(plan, orphans)
    assert folded == []
    matches = [
        item
        for item in module.flatten_plan_slices(folded_plan)
        if item.get("board_card") == "t_wa000001"
    ]
    assert len(matches) == 1


def test_folding_distinct_orphans_reuses_an_existing_orphans_wave(tmp_path):
    module = _module()
    pre_existing = _slice("ORPHAN-PREEXISTING", "t_old000001")
    plan = _write(
        tmp_path / "plan.json",
        _plan_doc(
            _wave(1, _slice("WAVE-ONE")),
            {"wave": 2, "name": "orphans", "status": "open", "slices": [pre_existing]},
        ),
    )
    board = _payload(_card("t_new00001"), _card("t_new00002", "todo"))

    first = module.check(plan, board_reader=lambda: board, fold=True, repo="bundlebees")
    assert first["reported"] == ["t_new00001", "t_new00002"]
    assert first["folded"] == ["t_new00001", "t_new00002"]

    after = _load(plan)
    orphans_waves = [wave for wave in after["waves"] if wave.get("name") == "orphans"]
    assert len(orphans_waves) == 1
    assert len(after["waves"]) == 2
    reused = orphans_waves[0]
    assert reused["wave"] == 2
    assert reused["status"] == "open"
    assert [item.get("id") for item in reused["slices"]] == [
        "ORPHAN-PREEXISTING",
        "t_new00001",
        "t_new00002",
    ]
    assert reused["slices"][0] == pre_existing
    for card_id in ("t_new00001", "t_new00002"):
        item = next(slice_ for slice_ in reused["slices"] if slice_.get("id") == card_id)
        assert item["board_card"] == card_id
        assert item["status"] == "planned"
        assert item["repo"] == "bundlebees"

    second = module.check(plan, board_reader=lambda: board, fold=True, repo="bundlebees")
    assert second["reported"] == []
    assert second["folded"] == []

    again = _load(plan)
    again_waves = [wave for wave in again["waves"] if wave.get("name") == "orphans"]
    assert len(again_waves) == 1
    assert len(again["waves"]) == 2
    assert [item.get("id") for item in again_waves[0]["slices"]] == [
        "ORPHAN-PREEXISTING",
        "t_new00001",
        "t_new00002",
    ]


# ---------------------------------------------------------------------------
# AC-005: the check is beat-callable, structured and fail-soft
# ---------------------------------------------------------------------------


def test_check_returns_reported_folded_and_reason(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan())
    report_only = module.check(plan, board_reader=_board, fold=False)
    assert report_only["schema"] == module.SCHEMA
    assert report_only["reported"] == WA_IDS
    assert report_only["folded"] == []
    assert report_only["reason"] == "orphans_reported"
    folded = module.check(plan, board_reader=_board, fold=True)
    assert folded["reported"] == WA_IDS
    assert folded["folded"] == WA_IDS
    assert folded["reason"] == "orphans_folded"


def test_check_reports_a_clean_plan_as_ok(tmp_path):
    module = _module()
    plan = _write(
        tmp_path / "plan.json",
        _plan_doc(_wave(1, *[_slice(card_id, card_id) for card_id in WA_IDS])),
    )
    board = _payload(*[_card(card_id) for card_id in WA_IDS])
    result = module.check(plan, board_reader=lambda: board)
    assert result["ok"] is True
    assert result["reason"] == "ok"
    assert result["reported"] == []
    assert result["folded"] == []


def test_an_unreadable_board_is_a_reason_not_an_exception(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan())

    def boom():
        raise OSError("the board could not be read")

    result = module.check(plan, board_reader=boom)
    assert result["ok"] is False
    assert result["reason"] == "board_unreadable"
    assert result["reported"] == []
    assert result["folded"] == []


def test_a_board_payload_without_a_task_list_is_unreadable(tmp_path):
    module = _module()
    plan = _write(tmp_path / "plan.json", _plan())
    result = module.check(plan, board_reader=lambda: {"tasks": "not-a-list"})
    assert result["ok"] is False
    assert result["reason"] == "board_unreadable"
    assert result["reported"] == []


def test_an_unreadable_plan_is_a_reason_not_an_exception(tmp_path):
    module = _module()
    result = module.check(tmp_path / "missing-plan.json", board_reader=_board)
    assert result["ok"] is False
    assert result["reason"] == "plan_unreadable"
    assert result["reported"] == []
    assert result["folded"] == []


def test_the_beat_runs_the_plan_orphan_duty(tmp_path):
    from bundlebees_plugin import beat

    module = _module()
    plan = _write(tmp_path / "plan.json", _plan())
    report = beat.beat(
        tmp_path / "state",
        launcher=[],
        origin_branches=[],
        open_prs=[],
        plan_path=plan,
        board_reader=_board,
    )
    duty = report["duties"][beat.DUTY_PLAN_ORPHANS]
    assert duty["status"] == "ok"
    assert duty["reason"] == "orphans_folded"
    assert duty["reported"] == WA_IDS
    assert duty["folded"] == WA_IDS


def test_the_beat_reports_a_failing_check_as_a_duty_error_not_a_crash(tmp_path):
    from bundlebees_plugin import beat

    module = _module()
    plan = _write(tmp_path / "plan.json", _plan())

    def boom():
        raise OSError("the board could not be read")

    report = beat.beat(
        tmp_path / "state",
        launcher=[],
        origin_branches=[],
        open_prs=[],
        plan_path=plan,
        board_reader=boom,
    )
    duty = report["duties"][beat.DUTY_PLAN_ORPHANS]
    assert duty["status"] == "error"
    assert duty["reason"] == "board_unreadable"
    assert report["status"] == "partial"


# ---------------------------------------------------------------------------
# AC-006 (regression): existing beat behaviour and the recorded fixtures
# ---------------------------------------------------------------------------


def test_the_beat_without_a_plan_path_keeps_its_existing_duties(tmp_path):
    from bundlebees_plugin import beat

    report = beat.beat(tmp_path / "state", launcher=[], origin_branches=[], open_prs=[])
    assert report["status"] == "ok"
    assert "board_plan_orphans" not in report["duties"]


def test_the_recorded_board_fixture_keeps_the_task_list_shape():
    payload = _board()
    assert isinstance(payload["tasks"], list)
    assert payload["tasks"]
    for card in payload["tasks"]:
        assert {"id", "title", "status", "body"} <= set(card)


def test_the_recorded_plan_fixture_keeps_the_waves_shape():
    plan = _plan()
    assert plan["schema"] == "rizzstack.feature-batch/1"
    assert isinstance(plan["waves"], list)
    assert plan["waves"]
    for wave in plan["waves"]:
        assert {"wave", "name", "slices"} <= set(wave)
        for item in wave["slices"]:
            assert {"id", "status"} <= set(item)


def test_every_fixture_value_is_scrubbed():
    text = "\n".join(path.read_text(encoding="utf-8") for path in sorted(FIXTURES.glob("*.json")))
    assert "http://" not in text
    assert "https://" not in text
    assert "@" not in text
    assert not re.search(r'"(?:node_id|email|author|author_name|login|user)"\s*:', text)
    assert not re.search(r"\b(?:PR|I|R|MDEx|MDEy|kg|IC)_[A-Za-z0-9_-]{10,}\b", text)
    for card in _board()["tasks"]:
        body = card.get("body")
        assert body == BODY_FILLER or body.startswith("bundlebees-card-only:")


# ---------------------------------------------------------------------------
# BOARD-PLAN-SYNC-2: the default board reader, payload shapes and write truth
# ---------------------------------------------------------------------------

#: The argv the default reader must hand the kanban CLI for DEFAULT_BOARD.
DEFAULT_BOARD_ARGV = ["hermes", "kanban", "--board", "rizzstack-t1634", "list", "--json"]


class _Runner:
    """A recorded kanban runner: keeps each argv and answers like subprocess.run."""

    def __init__(self, stdout: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(
            args=list(argv), returncode=self.returncode, stdout=self.stdout, stderr=""
        )


def _check(module, plan, **kwargs):
    """Call check() only when it accepts every keyword; say which one it lacks."""

    parameters = inspect.signature(module.check).parameters
    for name in kwargs:
        assert name in parameters, f"check() must accept a {name} keyword"
    return module.check(plan, **kwargs)


def _parsed(module, payload):
    """Parse a board payload into card ids, or record the refusal code."""

    try:
        cards = module.parse_board_cards(payload)
    except module.BoardPlanError as exc:
        return {"refused": exc.code}
    return {"cards": [card["id"] for card in cards]}


def _written(path: Path, plan):
    """Write a plan without sorting it, so the recorded key order survives."""

    path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    return path


# --- the default reader: check() with no board_reader ----------------------


def test_check_without_a_board_reader_reads_the_default_board_through_the_runner(tmp_path):
    module = _module()
    plan = _written(tmp_path / "plan.json", _plan_doc())
    assert getattr(module, "DEFAULT_BOARD", None) == "rizzstack-t1634", (
        "the board must default to DEFAULT_BOARD"
    )
    runner = _Runner(stdout=json.dumps({"tasks": []}))
    result = _check(module, plan, runner=runner)
    assert runner.calls == [DEFAULT_BOARD_ARGV]
    assert result["ok"] is True
    assert result["reason"] == "ok"
    assert result["reported"] == []


def test_the_default_board_reader_reads_the_board_named_by_the_caller(tmp_path):
    module = _module()
    plan = _written(tmp_path / "plan.json", _plan_doc())
    runner = _Runner(stdout=json.dumps({"tasks": []}))
    _check(module, plan, board="other-board", runner=runner)
    assert runner.calls == [
        ["hermes", "kanban", "--board", "other-board", "list", "--json"]
    ]


def test_read_board_decodes_the_kanban_payload():
    module = _module()
    assert callable(getattr(module, "read_board", None)), "the module must expose read_board"
    runner = _Runner(stdout=json.dumps({"tasks": [{"id": "t_one"}]}))
    assert module.read_board(runner=runner) == {"tasks": [{"id": "t_one"}]}
    assert runner.calls == [DEFAULT_BOARD_ARGV]


def test_an_explicit_board_reader_wins_over_the_default_reader(tmp_path):
    module = _module()
    plan = _written(tmp_path / "plan.json", _plan_doc())
    runner = _Runner(stdout=json.dumps({"tasks": []}))
    result = _check(module, plan, board_reader=_board, runner=runner)
    assert runner.calls == []
    assert result["reported"] == WA_IDS


def test_a_runner_that_raises_is_board_unreadable(tmp_path):
    module = _module()
    plan = _written(tmp_path / "plan.json", _plan_doc())

    def boom(argv):
        raise OSError("the hermes CLI is missing")

    result = _check(module, plan, runner=boom)
    assert result["ok"] is False
    assert result["reason"] == "board_unreadable"
    assert result["reported"] == []


def test_a_runner_that_exits_non_zero_is_board_unreadable(tmp_path):
    module = _module()
    plan = _written(tmp_path / "plan.json", _plan_doc())
    runner = _Runner(stdout=json.dumps({"tasks": []}), returncode=2)
    result = _check(module, plan, runner=runner)
    assert result["ok"] is False
    assert result["reason"] == "board_unreadable"
    assert result["reported"] == []


def test_a_runner_that_returns_non_json_is_board_unreadable(tmp_path):
    module = _module()
    plan = _written(tmp_path / "plan.json", _plan_doc())
    runner = _Runner(stdout="kanban: no such board")
    result = _check(module, plan, runner=runner)
    assert result["ok"] is False
    assert result["reason"] == "board_unreadable"
    assert result["folded"] == []


# --- board payload shapes --------------------------------------------------


def test_parse_board_cards_accepts_a_bare_list_of_cards():
    module = _module()
    assert _parsed(module, [_card("t_one"), _card("t_two", "todo")]) == {
        "cards": ["t_one", "t_two"]
    }


def test_parse_board_cards_accepts_a_mapping_under_tasks_cards_items_or_data():
    module = _module()
    for key in ("tasks", "cards", "items", "data"):
        assert _parsed(module, {key: [_card("t_key")]}) == {"cards": ["t_key"]}, key


def test_parse_board_cards_refuses_a_payload_that_is_not_a_card_container():
    module = _module()
    assert _parsed(module, "a string") == {"refused": "board_unreadable"}
    assert _parsed(module, 17) == {"refused": "board_unreadable"}
    assert _parsed(module, {"unrelated": []}) == {"refused": "board_unreadable"}
    assert _parsed(module, ["not an object"]) == {"refused": "board_unreadable"}


# --- folding keeps the plan file's mode and key order ----------------------


def test_folding_keeps_a_0644_plan_file_mode(tmp_path):
    module = _module()
    path = _written(tmp_path / "plan.json", _plan())
    os.chmod(path, 0o644)
    result = module.check(path, board_reader=_board, fold=True)
    assert result["folded"] == WA_IDS
    assert path.stat().st_mode & 0o777 == 0o644


def test_folding_keeps_a_0600_plan_file_mode(tmp_path):
    module = _module()
    path = _written(tmp_path / "plan.json", _plan())
    os.chmod(path, 0o600)
    result = module.check(path, board_reader=_board, fold=True)
    assert result["folded"] == WA_IDS
    assert path.stat().st_mode & 0o777 == 0o600


def test_folding_preserves_the_plans_key_order(tmp_path):
    module = _module()
    plan = {
        "schema": "rizzstack.feature-batch/1",
        "batch": "recorded-batch",
        "objective": "recorded objective scrubbed",
        "waves": [{"wave": 1, "name": "wave 1", "status": "closed", "slices": []}],
    }
    path = _written(tmp_path / "plan.json", plan)
    board = _payload(_card("t_new00001"))
    result = module.check(path, board_reader=lambda: board, fold=True)
    assert result["folded"] == ["t_new00001"]
    after = _load(path)
    assert list(after) == ["schema", "batch", "objective", "waves"]
    assert list(after["waves"][0]) == ["wave", "name", "status", "slices"]


# --- status normalisation: hyphens become underscores ----------------------


def test_normalise_status_maps_hyphens_to_underscores():
    module = _module()
    normalise = getattr(module, "normalise_status", None)
    assert callable(normalise), "the module must expose normalise_status"
    recorded = next(wave["status"] for wave in _plan()["waves"] if "-" in wave["status"])
    assert recorded == "in-progress"
    assert normalise(recorded) == "in_progress"
    assert normalise(" In-Progress ") == "in_progress"
    assert normalise("READY") == "ready"


def test_a_reported_orphan_carries_the_normalised_status():
    module = _module()
    cards = module.parse_board_cards(_payload(_card("t_hyphen", "in-progress")))
    orphans = module.find_orphans(cards, _plan_doc())
    assert [item["status"] for item in orphans] == ["in_progress"]

