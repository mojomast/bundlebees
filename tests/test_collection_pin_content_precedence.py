"""RED (collection-pin-content-precedence): a re-signed collection must not orphan its pin.

``contract freeze`` already records two digests in ``review.test_collection``:
``manifest_sha256`` (the integrity digest of the *stored file*, which hashes ``at``,
``environment`` and the host-local HMAC ``signature``) and ``content_sha256``
(``tdd.content_digest``: only the fields that define *what was collected*).

The verify gate ignores the second one.  ``tdd._frozen_collection_ids`` and
``return_report`` compare ``collection_digest(manifest)`` against ``manifest_sha256``
only, so the moment the stored manifest at ``collections/<contract_id>/<contract_sha>.json``
is rewritten -- a re-freeze of the same contract hash, a re-collection on another host,
any later freeze that touches the file -- the pinned file digest no longer matches and
every verify of that contract refuses ``evidence_tampered`` even though the collected
ids, fingerprints, methods and ``source_rev`` are byte-identical.

That is the live W4 blocker: contract ``d1461c41`` pins
``manifest_sha256 f301eda9`` while the stored manifest hashes ``e5310932``; the worker's
diff touched no test file, the ids are the same 320, and verify still refuses.

This contract makes ``content_sha256`` authoritative when a pin carries it, and keeps
``manifest_sha256`` as the deciding check for older pins that do not (backward
compatibility), so an existing approval keeps verifying exactly as it does today.
"""

from __future__ import annotations

import json

import pytest

from bundlebees_plugin import leases, tdd

CID = "collection-pin"
CONTRACT_SHA = "c" * 64
REV = "b" * 40
A = "tests/test_x.py::test_a"
B = "tests/test_x.py::test_b"


def _manifest(at: str) -> dict:
    return {
        "collection_version": tdd.COLLECTION_VERSION,
        "contract_id": CID,
        "contract_sha256": CONTRACT_SHA,
        "source_rev": REV,
        "test_fingerprints": {"tests/test_x.py": "d" * 64},
        "methods": {"tests/test_x.py": "pytest"},
        "collected_ids": [A, B],
        "resolved": {"AC-001": {A: [A], B: [B]}},
        "environment": {"isolation": "bwrap", "runner": "pytest --collect-only (bundlebees sandbox)"},
        "at": at,
    }


def _key(state):
    return leases.evidence_key(state)


def _pin(state, manifest: dict) -> dict:
    """The pin ``contract freeze`` writes today, for one collected manifest."""
    return {
        "manifest_sha256": tdd.collection_digest(manifest),
        "content_sha256": tdd.content_digest(manifest),
        "source_rev": REV,
        "collected": len(manifest["collected_ids"]),
    }


def _contract(pin: dict) -> dict:
    return {
        "id": CID,
        "contract_version": tdd.COLLECTION_VERSION,
        "source_rev": REV,
        "review": {"status": "approved", "test_collection": pin},
    }


def _preflight(state, contract: dict) -> dict:
    return {"contract": contract, "sha": CONTRACT_SHA, "key": _key(state)}


def _store(state, manifest: dict) -> dict:
    path, digest = tdd.write_collection(state, manifest, _key(state))
    stored = tdd.load_collection(state, CID, CONTRACT_SHA, _key(state))
    assert tdd.collection_digest(stored) == digest
    return stored


# AC-001: a pin that carries content_sha256 survives a re-signed manifest with the same content.
class TestContentDigestIsAuthoritative:
    def test_a_re_signed_manifest_still_matches_its_pin(self, tmp_path):
        state = tmp_path / "state"
        original = _store(state, _manifest("2026-12-03T11:49:52Z"))
        pin = _pin(state, original)
        contract = _contract(pin)

        # Same collection, collected later on another host: same content, new at + signature.
        recollected = _store(state, _manifest("2026-12-10T05:31:47Z"))
        assert tdd.collection_digest(recollected) != pin["manifest_sha256"], "the test needs a re-signed file"
        assert tdd.content_digest(recollected) == pin["content_sha256"]

        ids, _collected = tdd.frozen_approved_selection(state, _preflight(state, contract))
        assert ids == [A, B]

    def test_a_pin_without_content_sha256_keeps_the_file_digest_rule(self, tmp_path):
        state = tmp_path / "state"
        original = _store(state, _manifest("2026-12-03T11:49:52Z"))
        pin = _pin(state, original)
        pin.pop("content_sha256")
        contract = _contract(pin)

        ids, _collected = tdd.frozen_approved_selection(state, _preflight(state, contract))
        assert ids == [A, B]

        _store(state, _manifest("2026-12-10T05:31:47Z"))
        with pytest.raises(tdd.TddError) as excinfo:
            tdd.frozen_approved_selection(state, _preflight(state, contract))
        assert excinfo.value.code == "evidence_tampered"


# AC-002: the content digest must not become a way to swap which tests were collected.
class TestContentDigestStillGuardsContent:
    def test_a_different_id_list_is_still_refused(self, tmp_path):
        state = tmp_path / "state"
        original = _store(state, _manifest("2026-12-03T11:49:52Z"))
        contract = _contract(_pin(state, original))

        tampered = _manifest("2026-12-10T05:31:47Z")
        tampered["collected_ids"] = [A]
        tampered["resolved"] = {"AC-001": {A: [A]}}
        tdd.write_collection(state, tampered, _key(state))

        with pytest.raises(tdd.TddError) as excinfo:
            tdd.frozen_approved_selection(state, _preflight(state, contract))
        assert excinfo.value.code == "evidence_tampered"

    def test_a_different_source_rev_is_still_refused(self, tmp_path):
        state = tmp_path / "state"
        original = _store(state, _manifest("2026-12-03T11:49:52Z"))
        contract = _contract(_pin(state, original))

        moved = _manifest("2026-12-10T05:31:47Z")
        moved["source_rev"] = "e" * 40
        tdd.write_collection(state, moved, _key(state))

        with pytest.raises(tdd.TddError) as excinfo:
            tdd.frozen_approved_selection(state, _preflight(state, contract))
        assert excinfo.value.code in {"evidence_tampered", "tests_not_collected"}

    def test_a_manifest_without_a_recorded_content_digest_is_refused(self, tmp_path):
        state = tmp_path / "state"
        original = _store(state, _manifest("2026-12-03T11:49:52Z"))
        pin = _pin(state, original)
        pin["content_sha256"] = "f" * 64
        contract = _contract(pin)

        with pytest.raises(tdd.TddError) as excinfo:
            tdd.frozen_approved_selection(state, _preflight(state, contract))
        assert excinfo.value.code == "evidence_tampered"
