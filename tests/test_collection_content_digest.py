"""RED (collection-content-digest; card t_2f68ff62): a test collection has a stable identity.

``review.test_collection.manifest_sha256`` hashes the *signed* manifest, which includes the
collection time (``at``), the sandbox backend (``environment``) and a host-local HMAC
``signature``. So three freezes over the same 184 ids produced three digests, and a digest
from one host can never be compared with another's.

This contract adds ``tdd.content_digest(manifest)``: the sha256 of the canonical JSON of only
the fields that define *what was collected*. Those are ``collection_version``, ``contract_id``,
``contract_sha256``, ``source_rev``, ``test_fingerprints``, ``methods``, ``collected_ids``
(sorted and de-duplicated) and ``resolved``. Freeze records it as
``review.test_collection.content_sha256``, beside ``manifest_sha256``, which stays the
integrity digest of the stored file, so existing pins keep verifying.
"""

from __future__ import annotations

import copy
import json

import pytest

from bundlebees_plugin import leases, tdd
from bundlebees_plugin import contract as acdd
from tests.test_cli_acdd import _contract, _repo
from tests.test_collection import _freeze, _manifest

FIELDS = ("collection_version", "contract_id", "contract_sha256", "source_rev",
          "test_fingerprints", "methods", "collected_ids", "resolved")


def sample() -> dict:
    test_a, test_b = "tests/test_x.py::test_a", "tests/test_x.py::test_b"
    return {
        "collection_version": tdd.COLLECTION_VERSION,
        "contract_id": "c",
        "contract_sha256": "a" * 64,
        "source_rev": "b" * 40,
        "test_fingerprints": {"tests/test_x.py": "c" * 64},
        "methods": {"tests/test_x.py": "pytest"},
        "collected_ids": [test_a, test_b],
        "resolved": {"AC-001": {test_a: [test_a]}},
        "environment": {"isolation": "bwrap", "runner": "pytest --collect-only (bundlebees sandbox)"},
        "at": "2026-12-05T00:00:00Z",
    }


def digest(manifest) -> str:
    return tdd.content_digest(manifest)


# AC-001: what was collected decides the digest, and nothing else.
class TestContentDigest:
    def test_the_digest_is_64_lowercase_hex(self):
        value = digest(sample())
        assert len(value) == 64 and value == value.lower() and int(value, 16) >= 0

    def test_time_environment_signature_and_key_do_not_change_it(self):
        first, second = sample(), sample()
        second["at"] = "2027-01-01T12:00:00Z"
        second["environment"] = {"isolation": "firejail", "runner": "another runner"}
        signed_one = tdd.sign_record(first, b"k" * 32)
        signed_two = tdd.sign_record(second, b"z" * 32)
        assert digest(signed_one) == digest(signed_two) == digest(first)
        # The integrity digest of the stored file stays strict.
        assert tdd.collection_digest(signed_one) != tdd.collection_digest(signed_two)

    def test_private_fields_do_not_change_it(self):
        first, second = sample(), sample()
        second["_path"] = "/tmp/anywhere/manifest.json"
        assert digest(first) == digest(second)

    @pytest.mark.parametrize("field", FIELDS)
    def test_every_defining_field_changes_it(self, field):
        changed = sample()
        value = changed[field]
        if isinstance(value, str):
            changed[field] = value + "x" if field != "collection_version" else "test-collection/99"
        elif isinstance(value, list):
            changed[field] = value + ["tests/test_x.py::test_c"]
        else:
            changed[field] = {**value, "extra": value[next(iter(value))]}
        assert digest(changed) != digest(sample())

    def test_collected_id_order_and_duplicates_do_not_change_it(self):
        reordered = sample()
        reordered["collected_ids"] = list(reversed(reordered["collected_ids"])) + [reordered["collected_ids"][0]]
        assert digest(reordered) == digest(sample())

    def test_a_manifest_missing_a_defining_field_is_refused(self):
        for field in FIELDS:
            broken = sample()
            del broken[field]
            with pytest.raises(tdd.TddError) as caught:
                digest(broken)
            assert caught.value.code == "tests_not_collected", field


# AC-002: freeze records the content digest, and it is stable across freezes.
class TestFreezeRecordsContentDigest:
    def test_freeze_records_a_content_digest_matching_the_stored_manifest(self, tmp_path, capsys):
        repo, base = _repo(tmp_path)
        state = tmp_path / "state"
        rc, out = _freeze(tmp_path, _contract(base), "--workdir", str(repo), "--state-dir", str(state))
        assert rc == 0, capsys.readouterr().out
        frozen = json.loads(out.read_text())
        pin = frozen["review"]["test_collection"]
        manifest = _manifest(state, frozen)
        assert pin["content_sha256"] == tdd.content_digest(manifest)
        assert pin["manifest_sha256"] == tdd.collection_digest(manifest)

    def test_two_freezes_with_different_state_dirs_share_the_content_digest(self, tmp_path, capsys):
        repo, base = _repo(tmp_path)
        pins = []
        for name in ("one", "two"):
            where = tmp_path / name
            where.mkdir()
            rc, out = _freeze(where, _contract(base), "--workdir", str(repo), "--state-dir", str(where / "state"))
            assert rc == 0, capsys.readouterr().out
            pins.append(json.loads(out.read_text())["review"]["test_collection"])
        assert pins[0]["content_sha256"] == pins[1]["content_sha256"]
        assert pins[0]["manifest_sha256"] != pins[1]["manifest_sha256"]  # different host keys

    def test_the_frozen_contract_hash_is_unchanged_by_the_new_pin_field(self, tmp_path, capsys):
        repo, base = _repo(tmp_path)
        rc, out = _freeze(tmp_path, _contract(base), "--workdir", str(repo),
                          "--state-dir", str(tmp_path / "state"))
        assert rc == 0, capsys.readouterr().out
        frozen = json.loads(out.read_text())
        assert acdd.check_frozen(frozen) == acdd.contract_sha256(_contract(base))


# AC-003: an existing pin without content_sha256 still verifies (regression).
class TestOlderPinsStillVerify:
    def test_a_manifest_still_loads_and_its_integrity_digest_matches(self, tmp_path, capsys):
        repo, base = _repo(tmp_path)
        state = tmp_path / "state"
        rc, out = _freeze(tmp_path, _contract(base), "--workdir", str(repo), "--state-dir", str(state))
        assert rc == 0, capsys.readouterr().out
        frozen = json.loads(out.read_text())
        manifest = tdd.load_collection(state, str(frozen["id"]), acdd.check_frozen(frozen), leases.evidence_key(state))
        assert tdd.collection_digest(manifest) == frozen["review"]["test_collection"]["manifest_sha256"]
