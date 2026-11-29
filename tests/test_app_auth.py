"""GitHub App identities for the coordinator and the reviewer (r2).

RED for app-identity-r2. The r1 fixture pinned an expires_at before the fake
clock, so passing AC-002 forced the fail-open expiry path. This file pins a
fixture expiry *after* NOW and adds the refusals the r1 contract never named:
a missing/unparseable expiry, an already-expired token (never cached), a
response without a token (AppAuthError, not KeyError), and a non-positive
installation id (refused before any URL is built).

Run: python -m pytest tests/test_app_auth.py -q
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

# 2027-01-15T08:00:00Z. Every fixture expiry below is expressed relative to it.
NOW = 1_800_000_000
#: Later than NOW, so the cache path is exercised with a genuinely live token.
LIVE_EXPIRY = "2027-01-15T09:00:00Z"
#: Earlier than NOW, so the token is already expired when it arrives.
STALE_EXPIRY = "2026-11-27T21:00:00Z"


def _key(tmp_path: Path, mode: int = 0o600) -> Path:
    path = tmp_path / "app.pem"
    # Assembled at runtime so the fixture never carries a key-shaped literal in history.
    header = "-----BEGIN " + "PRIVATE KEY-----"
    footer = "-----END " + "PRIVATE KEY-----"
    path.write_text(header + "\nfake\n" + footer + "\n")
    os.chmod(path, mode)
    return path


def _load():
    import importlib

    return importlib.import_module("bundlebees_plugin.app_auth")


@pytest.fixture(autouse=True)
def _fresh_token_cache():
    """The module keeps a process-global token cache; each test starts empty.

    On the RED commit the module does not exist yet, so the fixture yields
    without clearing: the test bodies then fail on the missing import (an
    assertion-shaped failure), rather than every test erroring in setup.
    """
    try:
        module = _load()
    except ModuleNotFoundError:
        yield
        return
    module._TOKEN_CACHE.clear()
    yield
    module._TOKEN_CACHE.clear()


def test_claims_are_short_lived_and_issued_for_the_app():
    m = _load()
    claims = m.build_claims(1234, NOW)
    assert claims["iss"] == 1234
    assert claims["iat"] == NOW - 60
    assert claims["exp"] == NOW + 540


def test_installation_token_is_cached_until_just_before_expiry():
    m = _load()
    calls = []

    def signer(claims):
        return "jwt"

    def http(url, headers, body):
        calls.append((url, body))
        # A re-mint must receive a live expiry: AC-007 refuses an expired one.
        expires = f"2027-01-15T{9 + len(calls):02d}:00:00Z"
        return {"token": "ghs_abc", "expires_at": expires}

    cache: dict = {}
    first = m.installation_token(1234, 99, signer, http, cache, now=NOW)
    second = m.installation_token(1234, 99, signer, http, cache, now=NOW + 30)
    assert first["token"] == second["token"] == "ghs_abc"
    assert len(calls) == 1
    third = m.installation_token(1234, 99, signer, http, cache, now=NOW + 7200)
    assert len(calls) == 2
    assert third["token"] == "ghs_abc"


def test_group_readable_key_is_refused(tmp_path: Path):
    m = _load()
    path = _key(tmp_path, 0o644)
    with pytest.raises(m.AppAuthError) as caught:
        m.load_private_key(path)
    assert caught.value.code == "app_key_permissions"


def test_token_for_reads_the_configured_app_without_leaking_the_key(tmp_path: Path):
    m = _load()
    config = {
        "github_apps": {
            "coordinator": {
                "app_id": 1234,
                "installation_id": 99,
                "key_path": str(_key(tmp_path)),
            }
        }
    }
    result = m.token_for(config, lambda claims, key: "jwt",
                       lambda url, headers, body: {"token": "ghs_abc", "expires_at": LIVE_EXPIRY},
                       now=NOW)
    assert result["token"] == "ghs_abc"
    assert "private" not in str(result).lower()
    with pytest.raises(m.AppAuthError) as caught:
        m.token_for({}, lambda c, k: "jwt", lambda *a: {}, now=NOW)
    assert caught.value.code == "app_not_configured"


def test_token_for_passes_the_checked_key_bytes_to_the_signer(tmp_path: Path):
    m = _load()
    path = _key(tmp_path)
    seen: dict = {}

    def signer(claims, key):
        seen["key"] = key
        return "jwt"

    config = {
        "github_apps": {
            "coordinator": {"app_id": 1234, "installation_id": 99, "key_path": str(path)}
        }
    }
    m.token_for(config, signer,
                lambda url, headers, body: {"token": "ghs_abc", "expires_at": LIVE_EXPIRY}, now=NOW)
    assert seen["key"] == path.read_bytes()

    seen.clear()
    os.chmod(path, 0o644)
    with pytest.raises(m.AppAuthError) as caught:
        m.token_for(config, signer,
                    lambda url, headers, body: {"token": "ghs_abc", "expires_at": LIVE_EXPIRY}, now=NOW)
    assert caught.value.code == "app_key_permissions"
    assert seen == {}


def test_reviewer_key_mode_must_be_0600(tmp_path: Path):
    m = _load()
    path = _key(tmp_path, 0o600)
    config = {"github_apps": {"reviewer": {"key_path": str(path), "poster_user": "rizzstack-reviewer"}}}
    assert m.reviewer_key_path(config) == path
    os.chmod(path, 0o640)
    with pytest.raises(m.AppAuthError) as caught:
        m.reviewer_key_path(config)
    assert caught.value.code == "app_key_permissions"


@pytest.mark.parametrize("expires_at", [None, "", "not-a-timestamp"])
def test_missing_or_unparseable_expiry_is_refused(expires_at):
    m = _load()
    cache: dict = {}

    def http(url, headers, body):
        return {"token": "ghs_abc", "expires_at": expires_at}

    with pytest.raises(m.AppAuthError) as caught:
        m.installation_token(1234, 99, lambda claims: "jwt", http, cache, now=NOW)
    assert caught.value.code == "app_token_expiry"
    assert cache == {}


def test_expired_token_is_refused():
    m = _load()
    calls = []

    def http(url, headers, body):
        calls.append(url)
        return {"token": "ghs_abc", "expires_at": STALE_EXPIRY}

    cache: dict = {}
    with pytest.raises(m.AppAuthError) as caught:
        m.installation_token(1234, 99, lambda claims: "jwt", http, cache, now=NOW)
    assert caught.value.code == "app_token_expired"
    assert len(calls) == 1
    assert cache == {}


@pytest.mark.parametrize("token", [None, "", 123])
def test_missing_token_is_refused(token):
    m = _load()
    cache: dict = {}

    def http(url, headers, body):
        return {"token": token, "expires_at": LIVE_EXPIRY}

    with pytest.raises(m.AppAuthError) as caught:
        m.installation_token(1234, 99, lambda claims: "jwt", http, cache, now=NOW)
    assert caught.value.code == "app_token_missing"
    assert cache == {}


def test_absent_token_key_is_refused():
    m = _load()
    cache: dict = {}

    def http(url, headers, body):
        return {"expires_at": LIVE_EXPIRY}

    with pytest.raises(m.AppAuthError) as caught:
        m.installation_token(1234, 99, lambda claims: "jwt", http, cache, now=NOW)
    assert caught.value.code == "app_token_missing"
    assert cache == {}


@pytest.mark.parametrize("installation_id", [0, -1, "99", None, True, False])
def test_installation_id_must_be_a_positive_integer(installation_id):
    m = _load()
    calls = []

    def http(url, headers, body):
        calls.append(url)
        return {"token": "ghs_abc", "expires_at": LIVE_EXPIRY}

    with pytest.raises(m.AppAuthError) as caught:
        m.installation_token(1234, installation_id, lambda claims: "jwt", http, {}, now=NOW)
    assert caught.value.code == "app_installation_invalid"
    assert calls == []
