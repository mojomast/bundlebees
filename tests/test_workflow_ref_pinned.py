"""RED (workflow-ref-pinned; card t_90ada857): a packet-less dispatch records its workflow pin.

``contracts.check_provenance`` resolves the pinned workflow commit only when a
feature packet accompanies the brief. Every contract-mode dispatch without a
packet therefore recorded ``workflow_ref: ""`` (17 such records on the Hermes
host, including three lease-PR dispatches), and a record with an empty pin
cannot prove which workflow revision its contract was validated against.

The rule this RED pins, without a packet:
* when a pin is configured (``WORKFLOW_SRC`` set) or required
  (``REQUIRE_WORKFLOW=1``), ``workflow_ref`` is that checkout's exact HEAD, and a
  pin that cannot be resolved is refused as ``provenance_unavailable`` (fail
  closed, as the packet path already is);
* when no pin is configured and none is required, ``workflow_ref`` is ``None``:
  an explicit "no pin", never an empty string that reads like one.

The packet path is unchanged (regression). Tests that already pass at the RED
are the contract's regression ACs.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from bundlebees_plugin import contracts

BODY = {"contract_version": "acdd/1"}


@pytest.fixture(autouse=True)
def clean_pin_env(monkeypatch):
    monkeypatch.delenv("WORKFLOW_SRC", raising=False)
    monkeypatch.delenv("REQUIRE_WORKFLOW", raising=False)
    contracts._reset_workflow_ref_cache()
    yield
    contracts._reset_workflow_ref_cache()


def pinned_checkout(tmp_path: Path, monkeypatch) -> tuple[Path, str]:
    repo = tmp_path / "workflow"
    (repo / "tools").mkdir(parents=True)
    (repo / "tools" / "feature_packet.py").write_text("# pinned validator\n", encoding="utf-8")

    def run(*argv: str) -> str:
        done = subprocess.run(["git", "-C", str(repo), *argv], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    run("init", "-q")
    run("-c", "user.email=acdd@example.invalid", "-c", "user.name=acdd", "commit", "--allow-empty", "-m", "pin")
    monkeypatch.setenv("WORKFLOW_SRC", str(repo))
    return repo, run("rev-parse", "HEAD")


# ------------------------------------------------------------------ AC-001


@pytest.mark.parametrize("required", [False, True], ids=["configured", "configured-and-required"])
def test_without_a_packet_the_configured_pin_is_recorded(tmp_path, monkeypatch, required):
    _repo, head = pinned_checkout(tmp_path, monkeypatch)
    if required:
        monkeypatch.setenv("REQUIRE_WORKFLOW", "1")
    out = contracts.check_provenance(BODY, packet=None)
    assert out["workflow_ref"] == head
    assert len(out["workflow_ref"]) == 40


# ------------------------------------------------------------------ AC-002


def test_a_configured_pin_that_cannot_be_resolved_is_refused(tmp_path, monkeypatch):
    plain = tmp_path / "not-a-checkout"
    (plain / "tools").mkdir(parents=True)
    (plain / "tools" / "feature_packet.py").write_text("# no git here\n", encoding="utf-8")
    monkeypatch.setenv("WORKFLOW_SRC", str(plain))
    with pytest.raises(contracts.ContractRefusal) as refused:
        contracts.check_provenance(BODY, packet=None)
    assert refused.value.code == "provenance_unavailable"


def test_a_configured_path_without_the_protocol_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("WORKFLOW_SRC", str(tmp_path / "missing"))
    with pytest.raises(contracts.ContractRefusal) as refused:
        contracts.check_provenance(BODY, packet=None)
    assert refused.value.code == "provenance_unavailable"


def test_a_required_pin_that_is_not_configured_is_refused(monkeypatch):
    monkeypatch.setenv("REQUIRE_WORKFLOW", "1")
    with pytest.raises(contracts.ContractRefusal) as refused:
        contracts.check_provenance(BODY, packet=None)
    assert refused.value.code == "provenance_unavailable"


# ------------------------------------------------------------------ AC-003


def test_with_no_pin_configured_or_required_the_ref_is_none_not_empty():
    out = contracts.check_provenance(BODY, packet=None)
    assert out["contract_version"] == "acdd/1"
    assert out["workflow_ref"] is None


# ------------------------------------------------------------------ AC-004 (regression)


def test_a_packet_pinned_to_the_checkout_still_records_its_head(tmp_path, monkeypatch):
    _repo, head = pinned_checkout(tmp_path, monkeypatch)
    out = contracts.check_provenance(BODY, packet={"workflow_ref": head})
    assert out["workflow_ref"] == head


def test_a_packet_pinned_elsewhere_is_still_refused(tmp_path, monkeypatch):
    pinned_checkout(tmp_path, monkeypatch)
    with pytest.raises(contracts.ContractRefusal) as refused:
        contracts.check_provenance(BODY, packet={"workflow_ref": "f" * 40})
    assert refused.value.code == "provenance_mismatch"


def test_an_unknown_contract_version_is_still_refused_first():
    with pytest.raises(contracts.ContractRefusal) as refused:
        contracts.check_provenance({"contract_version": "acdd/0"}, packet=None)
    assert refused.value.code == "contract_invalid"
