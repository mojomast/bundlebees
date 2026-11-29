"""GitHub App identities: installation tokens and key-permission checks.

The coordinator and the reviewer each act as their own GitHub App. This module
mints short-lived installation tokens from a GitHub App private key. It never
returns key material and refuses a key file that group or other can read.
"""

from __future__ import annotations

import datetime as _dt
import os
import stat
import time
from pathlib import Path
from typing import Any, Callable, Mapping, MutableMapping

#: GitHub's endpoint for one installation's access token.
INSTALLATION_URL = "https://api.github.com/app/installations/{installation_id}/access_tokens"

#: Re-mint this many seconds before the recorded expiry rather than at it.
CACHE_REFRESH_MARGIN = 60

#: Process-global cache used by :func:`token_for`; tests clear it directly.
_TOKEN_CACHE: dict[tuple[int, int], dict[str, Any]] = {}


class AppAuthError(Exception):
    """A refused GitHub App operation, carrying a stable error code."""

    def __init__(self, code: str, message: str, fix: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.fix = fix

    def to_dict(self) -> dict[str, str]:
        return {"error": self.code, "message": self.message, "fix": self.fix}


def build_claims(app_id: int, now: int) -> dict[str, int]:
    """The short-lived JWT claims GitHub expects from an app."""
    return {"iss": app_id, "iat": now - 60, "exp": now + 540}


def load_private_key(path: str | os.PathLike[str]) -> bytes:
    """Read *path* only when group and other have no permission bits.

    The key bytes are returned to the signer and never logged or embedded in a
    result; a group- or other-readable file is refused before it is read.
    """
    key_path = Path(path)
    try:
        info = key_path.stat()
    except FileNotFoundError:
        raise AppAuthError(
            "app_key_missing",
            "the GitHub App private key does not exist",
            "Point github_apps.*.key_path at the installed key file.",
        ) from None
    except OSError:
        raise AppAuthError(
            "app_key_unreadable",
            "the GitHub App private key could not be inspected",
            "Check the key file's path and owner.",
        ) from None
    if not stat.S_ISREG(info.st_mode):
        raise AppAuthError(
            "app_key_invalid",
            "the GitHub App private key is not a regular file",
            "Point github_apps.*.key_path at a regular key file.",
        )
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise AppAuthError(
            "app_key_permissions",
            "the GitHub App private key is readable by group or other",
            "Run chmod 600 on the key file.",
        )
    try:
        return key_path.read_bytes()
    except OSError:
        raise AppAuthError(
            "app_key_unreadable",
            "the GitHub App private key could not be read",
            "Check the key file's owner and permissions.",
        ) from None


def installation_token(
    app_id: int,
    installation_id: int,
    signer: Callable[[Mapping[str, int]], str],
    http: Callable[[str, Mapping[str, str], Mapping[str, Any]], Any],
    cache: MutableMapping[tuple[int, int], dict[str, Any]] | None,
    now: int | None = None,
) -> dict[str, Any]:
    """Mint (or reuse) one installation token.

    A live cached token is returned without calling *signer* or *http*. A
    response token is refused unless it is a non-empty string with a parseable,
    not-yet-expired ``expires_at``; only a live token is cached.
    """
    if now is None:
        now = int(time.time())
    if (
        isinstance(installation_id, bool)
        or not isinstance(installation_id, int)
        or installation_id <= 0
    ):
        raise AppAuthError(
            "app_installation_invalid",
            "the installation id must be a positive integer",
            "Configure github_apps.*.installation_id as the numeric installation id.",
        )

    store = _TOKEN_CACHE if cache is None else cache
    key = (app_id, installation_id)
    cached = store.get(key)
    if cached is not None:
        expiry_epoch = cached.get("expires_at_epoch")
        if isinstance(expiry_epoch, (int, float)) and not isinstance(expiry_epoch, bool):
            if now < float(expiry_epoch) - CACHE_REFRESH_MARGIN:
                return {
                    "token": cached.get("token"),
                    "expires_at": cached.get("expires_at"),
                }

    jwt = signer(build_claims(app_id, now))
    url = INSTALLATION_URL.format(installation_id=installation_id)
    headers = {
        "Authorization": f"Bearer {jwt}",
        "Accept": "application/vnd.github+json",
    }
    payload = _payload(http(url, headers, {}))

    token = payload.get("token")
    if not isinstance(token, str) or not token:
        raise AppAuthError(
            "app_token_missing",
            "GitHub's response did not contain an installation token",
            "Check the app id, installation id and private key.",
        )

    expires_at = payload.get("expires_at")
    expiry_epoch = _parse_expiry(expires_at)
    if expiry_epoch <= now:
        raise AppAuthError(
            "app_token_expired",
            "GitHub returned an installation token that is already expired",
            "Check the coordinator clock and try again.",
        )

    store[key] = {
        "token": token,
        "expires_at": expires_at,
        "expires_at_epoch": expiry_epoch,
    }
    return {"token": token, "expires_at": expires_at}


def token_for(
    config: Mapping[str, Any],
    signer: Callable[[Mapping[str, int], bytes], str],
    http: Callable[[str, Mapping[str, str], Mapping[str, Any]], Any],
    now: int | None = None,
) -> dict[str, Any]:
    """Mint the ``github_apps.coordinator`` installation token.

    The permission-checked key bytes are handed to *signer* as its second
    argument. An absent app section is refused with ``app_not_configured``.
    """
    app = _app_config(config, "coordinator")
    try:
        app_id = app["app_id"]
        installation_id = app["installation_id"]
        key_path = app["key_path"]
    except (KeyError, TypeError):
        raise AppAuthError(
            "app_not_configured",
            "github_apps.coordinator needs app_id, installation_id and key_path",
            "Configure those three values under github_apps.coordinator.",
        ) from None
    key = load_private_key(key_path)
    return installation_token(
        app_id,
        installation_id,
        lambda claims: signer(claims, key),
        http,
        _TOKEN_CACHE,
        now=now,
    )


def reviewer_key_path(config: Mapping[str, Any]) -> Path:
    """The reviewer key path, accepted only while the file is mode 0600."""
    app = _app_config(config, "reviewer")
    key_path = app.get("key_path")
    if not isinstance(key_path, (str, os.PathLike)) or not str(key_path):
        raise AppAuthError(
            "app_not_configured",
            "github_apps.reviewer needs a key_path",
            "Configure github_apps.reviewer.key_path.",
        )
    path = Path(key_path)
    load_private_key(path)
    return path


def _app_config(config: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    if not isinstance(config, Mapping):
        raise _not_configured(name)
    apps = config.get("github_apps")
    if not isinstance(apps, Mapping):
        raise _not_configured(name)
    app = apps.get(name)
    if not isinstance(app, Mapping):
        raise _not_configured(name)
    return app


def _not_configured(name: str) -> AppAuthError:
    return AppAuthError(
        "app_not_configured",
        f"github_apps.{name} is not configured",
        f"Configure github_apps.{name} with the app id, installation id and key path.",
    )


def _payload(response: Any) -> Mapping[str, Any]:
    if isinstance(response, Mapping):
        return response
    if response is None:
        return {}
    reader = getattr(response, "json", None)
    if callable(reader):
        try:
            data = reader()
        except Exception:
            return {}
        if isinstance(data, Mapping):
            return data
    return {}


def _parse_expiry(value: Any) -> float:
    """GitHub's ``expires_at`` as a unix timestamp, or ``app_token_expiry``."""
    if isinstance(value, bool) or value is None:
        raise _expiry_error()
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        raise _expiry_error()
    text = value.strip()
    if not text:
        raise _expiry_error()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        raise _expiry_error() from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    try:
        return parsed.timestamp()
    except (OverflowError, OSError, ValueError):
        raise _expiry_error() from None


def _expiry_error() -> AppAuthError:
    return AppAuthError(
        "app_token_expiry",
        "GitHub's response had a missing or unparseable token expiry",
        "Check the installation token response's expires_at value.",
    )
