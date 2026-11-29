"""GitHub App identities for the coordinator and the reviewer (r2).

The coordinator signs a short-lived JWT with the app private key, exchanges it
for an installation token, and reuses that token until shortly before it
expires. The reviewer key path is only returned after the key's mode has been
checked, and key bytes never leave this module except as the signer's input.

Run: python -m pytest tests/test_app_auth.py -q
"""

from __future__ import annotations

import datetime
import os
import stat
import time
from pathlib import Path
from typing import Any, Callable, Mapping, MutableMapping

#: Installation tokens live about an hour; refresh with a little room to spare
#: so a token cannot expire while the request it authorized is in flight.
_CACHE_MARGIN_S = 60

#: Process-wide cache of live installation tokens keyed by (app, installation).
_TOKEN_CACHE: dict[tuple[int, int], dict[str, Any]] = {}

_TOKEN_URL = "https://api.github.com/app/installations/{installation_id}/access_tokens"


class AppAuthError(Exception):
    def __init__(self, code: str, message: str, fix: str = "") -> None:
        super().__init__(message)
        self.code, self.message, self.fix = code, message, fix

    def to_dict(self) -> dict[str, str]:
        return {"error": self.code, "message": self.message, "fix": self.fix}


def build_claims(app_id: int, now: int) -> dict[str, int]:
    """The app JWT claims: issued for this app, 60 s back, 540 s ahead."""
    return {"iss": app_id, "iat": now - 60, "exp": now + 540}


def _require_installation_id(installation_id: Any) -> int:
    """A positive integer installation id, refused before any URL is built."""
    if isinstance(installation_id, bool) or not isinstance(installation_id, int) or installation_id <= 0:
        raise AppAuthError(
            "app_installation_invalid",
            "installation_id must be a positive integer",
            "Configure github_apps.<role>.installation_id with the GitHub installation number.",
        )
    return installation_id


def _expiry_epoch(expires_at: Any) -> int:
    """Parse GitHub's ISO-8601 expiry into epoch seconds, or refuse it."""
    if not isinstance(expires_at, str) or not expires_at.strip():
        raise AppAuthError(
            "app_token_expiry",
            "the installation token response has no usable expires_at",
            "Refusing to cache a token whose lifetime cannot be established.",
        )
    text = expires_at.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError as exc:
        raise AppAuthError(
            "app_token_expiry",
            "the installation token expires_at is not an ISO-8601 timestamp",
            "Refusing to cache a token whose lifetime cannot be established.",
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return int(parsed.timestamp())


def _cached_token(
    cache: MutableMapping[tuple[int, int], dict[str, Any]],
    key: tuple[int, int],
    now: int,
) -> dict[str, Any] | None:
    """The cached pair for *key* when it is still comfortably live."""
    cached = cache.get(key)
    if not isinstance(cached, Mapping):
        return None
    try:
        expires_epoch = _expiry_epoch(cached.get("expires_at"))
    except AppAuthError:
        return None
    if expires_epoch <= now + _CACHE_MARGIN_S:
        return None
    return dict(cached)


def _live_token(payload: Any, now: int) -> dict[str, Any]:
    """The token/expiry pair from *payload*, refusing anything not live."""
    data = payload if isinstance(payload, Mapping) else {}
    token = data.get("token")
    if not isinstance(token, str) or not token:
        raise AppAuthError(
            "app_token_missing",
            "the installation token response carries no token",
            "Check the GitHub App credentials and installation; nothing was cached.",
        )
    expires_at = data.get("expires_at")
    expires_epoch = _expiry_epoch(expires_at)
    if expires_epoch <= now:
        raise AppAuthError(
            "app_token_expired",
            "the installation token is already expired",
            "Check the coordinating host clock; nothing was cached.",
        )
    return {"token": token, "expires_at": expires_at}


def _mint(
    app_id: int,
    installation_id: int,
    signer: Callable[[dict[str, int]], str],
    http: Callable[[str, dict[str, str], dict[str, Any]], Any],
    now: int,
) -> dict[str, Any]:
    """Sign an app JWT, exchange it for a live token, and return the pair."""
    jwt = signer(build_claims(app_id, now))
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {jwt}",
    }
    payload = http(_TOKEN_URL.format(installation_id=installation_id), headers, {})
    return _live_token(payload, now)


def installation_token(
    app_id: int,
    installation_id: int,
    signer: Callable[[dict[str, int]], str],
    http: Callable[[str, dict[str, str], dict[str, Any]], Any],
    cache: MutableMapping[tuple[int, int], dict[str, Any]],
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """A live installation token, reusing the cache until just before expiry."""
    installation_id = _require_installation_id(installation_id)
    current = int(time.time()) if now is None else int(now)
    key = (app_id, installation_id)
    cached = _cached_token(cache, key, current)
    if cached is not None:
        return cached
    fresh = _mint(app_id, installation_id, signer, http, current)
    cache[key] = fresh
    return fresh


def load_private_key(path: str | os.PathLike[str]) -> bytes:
    """Read a private key only when it is a regular, non-group/other file."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(Path(path), flags)
    except OSError as exc:
        raise AppAuthError(
            "app_key_unreadable",
            "the private key could not be opened safely",
            "Use a regular file the current user owns, not a symlink.",
        ) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AppAuthError(
                "app_key_invalid",
                "the private key path is not a regular file",
                "Point key_path at the GitHub App private key file.",
            )
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise AppAuthError(
                "app_key_permissions",
                "the private key is readable by group or other",
                "Run: chmod 600 <key_path>",
            )
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read()
    finally:
        os.close(fd)


def _app_entry(config: Mapping[str, Any], role: str) -> Mapping[str, Any]:
    apps = config.get("github_apps") if isinstance(config, Mapping) else None
    entry = apps.get(role) if isinstance(apps, Mapping) else None
    if not isinstance(entry, Mapping):
        raise AppAuthError(
            "app_not_configured",
            f"github_apps.{role} is not configured",
            "Add the app id, installation id and key path to the plugin settings.",
        )
    return entry


def _coordinator_settings(config: Mapping[str, Any]) -> tuple[int, Any, str]:
    entry = _app_entry(config, "coordinator")
    app_id = entry.get("app_id")
    key_path = entry.get("key_path")
    if isinstance(app_id, bool) or not isinstance(app_id, int) or app_id <= 0 or not key_path:
        raise AppAuthError(
            "app_not_configured",
            "github_apps.coordinator needs a positive app_id and a key_path",
            "Add the app id, installation id and key path to the plugin settings.",
        )
    return app_id, entry.get("installation_id"), str(key_path)


def token_for(
    config: Mapping[str, Any],
    signer: Callable[[dict[str, int], bytes], str],
    http: Callable[[str, dict[str, str], dict[str, Any]], Any],
    cache: MutableMapping[tuple[int, int], dict[str, Any]] | None = None,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """Mint (or reuse) the configured coordinator app's installation token."""
    app_id, installation_id, key_path = _coordinator_settings(config)
    key = load_private_key(key_path)

    def _sign(claims: dict[str, int]) -> str:
        return signer(claims, key)

    return installation_token(
        app_id,
        installation_id,
        _sign,
        http,
        _TOKEN_CACHE if cache is None else cache,
        now=now,
    )


def reviewer_key_path(config: Mapping[str, Any]) -> Path:
    """The reviewer key path, returned only after its 0600 mode is verified."""
    entry = _app_entry(config, "reviewer")
    key_path = entry.get("key_path")
    if not key_path:
        raise AppAuthError(
            "app_not_configured",
            "github_apps.reviewer needs a key_path",
            "Add the reviewer key path to the plugin settings.",
        )
    path = Path(str(key_path))
    load_private_key(path)
    return path
