"""Security helpers: scrubbing, child environments, URL guards, path confinement.

Nothing here reads ambient environment variables for credentials. ``child_env``
builds a fresh exact-name environment instead of copying ``os.environ``.

URL guards treat RFC 6598 carrier-grade NAT space (100.64.0.0/10) as a private
bind class: it is allowed only when private binds are explicitly enabled.

Secret-scan boundary for assignment lines: the assignment rule watches names
that themselves carry a secret keyword (api_key, token, secret, password,
passwd, pwd, authorization) but trips only on credential-shaped literal
values. Code references and non-credential literals are exempt:

- a quoted literal is credential-shaped when it is non-empty and is not exactly
  one angle-bracket placeholder (``"<token>"``). Empty strings and placeholder
  fixtures carry no literal credential and stay exempt; an unterminated quote,
  an escaped quote, or a value carrying more than one bracketed segment is a
  literal and trips;
- an unquoted value is a code reference, and stays exempt, only when the WHOLE
  value parses as one: an identifier, a dotted identifier chain, or such a
  chain followed by balanced subscript/call/object groups, an arrow function
  with a body, a ``function`` expression, or the closing bracket of an
  enclosing construct whose opener appears earlier on the same line. Balanced
  groups are tracked with a stack, so a mismatched or missing closer, an
  unclosed opener, or a closer with no opener is not a reference and trips;
- a value is delimited by ONE span function shared by detection and scrubbing:
  whitespace, comma and semicolon end a run, a colon does not, and a quote is
  scanned with escapes. A value that trips is redacted whole, and redaction
  spans are merged, never overlapping;
- the bare-identifier exemption with whitespace after the separator preserves
  source-style code references. In the tight separator position used by
  logfmt, dotenv/ini, and dense JSON, a bare identifier is instead carried
  literal data and trips. Dotted chains, calls, arrows, and object-literal
  closers keep their code-reference exemption under both spacings;
- digit-led and punctuation-bearing unquoted literals still trip, as does an
  unquoted 32+ character run containing both digits and letters. The
  standalone prefix, bearer, and structured-token rules are unchanged and
  trip anywhere in the line.

Thus naming a runtime secret without carrying one does not trip, while
literal credential material remains covered by the assignment, prefix,
bearer, and high-entropy arms. The accepted residual risk is a short unquoted
identifier-shaped literal written with whitespace after the separator; its
tight-separator form still trips.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit


class UnsafeURLError(ValueError):
    """Raised when a URL is not allowed by the loopback/public address policy."""


# ---------------------------------------------------------------------------
# Scrubbing
# ---------------------------------------------------------------------------

# Assignment rule: a name carrying a secret keyword trips only on a
# credential-shaped literal value. The rule locates the secret-named target and
# its separator; the value's shape is decided by the single span/parse path in
# ``_assignment_hits`` below, which BOTH the predicate and the scrub use, so
# detection and redaction can never disagree about where a value ends. See the
# module docstring for the boundary.
_ASSIGNMENT_TARGET_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]*?"
    r"(?:api[_-]?key|token|secret|password|passwd|pwd|authorization))"
    r"(\s*[:=]\s*)"
)

_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_OPENERS = {"(": ")", "[": "]", "{": "}"}
_CLOSERS = {closer: opener for opener, closer in _OPENERS.items()}
_QUOTE_CHARS = "\"'"
# One value boundary for both paths: whitespace, comma and semicolon end a
# value run; a colon does NOT (round 2 ended a reference at a colon but not a
# literal, which is how `token = abc:def` came out exempt while the tight form
# was redacted only at the head).
_VALUE_PUNCT_TERMINATORS = frozenset(",;")
_HIGH_ENTROPY_MIN = 32
_REDACTION_MARKER = "[redacted]"


def _ends_value(char: str) -> bool:
    """A value run ends at any whitespace (newlines included) or at ``,``/``;``."""
    return char.isspace() or char in _VALUE_PUNCT_TERMINATORS


def _scan_quoted(text: str, start: int) -> tuple[int, bool]:
    """Return ``(end, terminated)`` for the quote that opens at ``start``.

    Escapes are honoured (``"a\\"b"`` ends at the final quote). An unterminated
    quote runs to the end of the text and reports ``terminated=False``, so the
    caller fails closed instead of slicing the value short.
    """
    quote = text[start]
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == quote:
            return index + 1, True
        index += 1
    return len(text), False


def _value_end(text: str, start: int) -> int:
    """The single value boundary used by detection and scrubbing.

    A quoted segment inside the run is consumed whole (escapes honoured), so a
    literal that merely contains a quote is covered by ONE span: detection and
    scrubbing can never disagree about how much of it to redact.
    """
    index = start
    while index < len(text):
        char = text[index]
        if char in _QUOTE_CHARS:
            end, terminated = _scan_quoted(text, index)
            if not terminated:
                return len(text)
            index = end
            continue
        if _ends_value(char):
            break
        index += 1
    return index


def _match_group(text: str, start: int) -> tuple[int, bool]:
    """Return ``(end, ok)`` for the balanced group opening at ``start``.

    A mismatched inner closer (``f(a]b)``) or a missing closer (``f(a``) makes
    ``ok`` false; the caller then treats the value as literal data.
    """
    expected = [_OPENERS[text[start]]]
    index = start + 1
    while index < len(text):
        char = text[index]
        if char in _QUOTE_CHARS:
            index, terminated = _scan_quoted(text, index)
            if not terminated:
                return len(text), False
            continue
        if char in _OPENERS:
            expected.append(_OPENERS[char])
        elif char in _CLOSERS:
            if not expected or expected[-1] != char:
                return index, False
            expected.pop()
            if not expected:
                return index + 1, True
        index += 1
    return len(text), False


def _is_single_placeholder(value: str) -> bool:
    if not (value.startswith("<") and value.endswith(">")):
        return False
    body = value[1:-1]
    return "<" not in body and ">" not in body and "\n" not in body


def _is_high_entropy_identifier(value: str) -> bool:
    return (
        len(value) >= _HIGH_ENTROPY_MIN
        and any(char.isdigit() for char in value)
        and any(char.isalpha() for char in value)
    )


def _arrow_no_body(text: str, start: int) -> bool:
    """True when the value at ``start`` is an arrow function with no body."""
    if text[start] != "(":
        return False
    end, ok = _match_group(text, start)
    if not ok:
        return False
    rest = text[end:].lstrip()
    if not rest.startswith("=>"):
        return False
    return not rest[2:].strip()


def _arrow_with_body(text: str, start: int) -> bool:
    """True for an arrow whose body actually starts before the statement ends.

    ``() => ;`` and ``() =>)`` are not bodies: a terminator or a closer there
    means the arrow is incomplete, and incomplete shapes fail closed.
    """
    if text[start] != "(":
        return False
    end, ok = _match_group(text, start)
    if not ok:
        return False
    rest = text[end:].lstrip()
    if not rest.startswith("=>"):
        return False
    body = rest[2:].lstrip()
    return bool(body) and body[0] not in ";,)]}"


def _consume_reference_chain(
    text: str, index: int, expected: list[str]
) -> tuple[int, int] | None:
    """Walk the ``.chain``/``(group)``/``[subscript]`` tail of a reference.

    ``expected`` is consumed in place, so an enclosing closer is popped exactly
    once. ``None`` means the tail is malformed (a mismatched or missing closer,
    a dot with no identifier after it) and the value is therefore literal data.
    """
    chain_end = index
    while index < len(text):
        char = text[index]
        if char == ".":
            match = _IDENTIFIER_RE.match(text, index + 1)
            if not match:
                return None
            index = match.end()
            chain_end = index
            continue
        if char in _OPENERS:
            index, ok = _match_group(text, index)
            if not ok:
                return None
            chain_end = index
            continue
        if char in _CLOSERS:
            if not expected or expected[-1] != char:
                return None
            expected.pop()
            index += 1
            continue
        break
    return index, chain_end


def _ends_reference(text: str, index: int) -> bool:
    """True when ``index`` is a legitimate end for a code reference."""
    if index >= len(text):
        return True
    if _ends_value(text[index]) or text[index] in _QUOTE_CHARS:
        return True
    # A statement colon that ends the line (``def relay(*, token=None):``) is
    # not part of the value; a colon followed by more text is (``abc:def``).
    return text[index] == ":" and (
        index + 1 >= len(text) or _ends_value(text[index + 1])
    )


def _parse_reference_end(text: str, start: int, enclosing: list[str]) -> tuple[int, int] | None:
    """``(value_end, chain_end)`` when the value at ``start`` is a code reference.

    The parse runs over the whole line, so a balanced group whose interior
    carries quotes (``minted["token"]``) is consumed whole instead of being cut
    at the quote by the raw value boundary. ``chain_end`` is the end of the
    identifier/chain/groups part BEFORE any enclosing closer is consumed, so the
    bare-identifier and long-key checks look at the value itself and not at the
    punctuation that closes an enclosing construct. ``None`` means the value is
    not a reference and is therefore literal data.
    """
    match = _IDENTIFIER_RE.match(text, start)
    if not match:
        return None
    tail = _consume_reference_chain(text, match.end(), list(enclosing))
    if tail is None:
        return None
    index, chain_end = tail
    if not _ends_reference(text, index):
        return None
    return index, chain_end


def _is_call_context(text: str, position: int) -> bool:
    """True when the opener at ``position`` follows a callee or a subscript.

    ``post(url, token=x)`` and ``items[token=x]`` open a call/subscript context;
    a paren that starts a prose parenthetical (``(token=abc``) does not, which is
    what keeps a credential written in an evidence message from being read as a
    keyword argument.
    """
    index = position - 1
    while index >= 0 and text[index].isspace():
        index -= 1
    return index >= 0 and (text[index].isalnum() or text[index] in "_$)]")


def _advance_delimiter_state(
    text: str, position: int, end: int, stack: list[tuple[str, bool]]
) -> int:
    """Advance the shared opener stack from ``position`` to ``end``.

    Called once per assignment in line order, so the whole line is walked once:
    enclosing contexts cost linear time, not a rescan per assignment.
    """
    while position < end:
        char = text[position]
        if char in _QUOTE_CHARS:
            position = _scan_quoted(text, position)[0]
            continue
        if char in _OPENERS:
            stack.append((char, _is_call_context(text, position)))
        elif char in _CLOSERS and stack and stack[-1][0] == _CLOSERS[char]:
            stack.pop()
        position += 1
    return position


def _quoted_value_span(text: str, start: int) -> tuple[int, int] | None:
    """Span of a quoted value that carries literal credential material."""
    end, terminated = _scan_quoted(text, start)
    if not terminated:
        return (start, end) if end > start else None
    inner = text[start + 1 : end - 1]
    if inner and not _is_single_placeholder(inner):
        return start, end
    return None


def _reference_value_span(
    text: str, start: int, stack: list[tuple[str, bool]], tight: bool
) -> tuple[bool, tuple[int, int] | None]:
    """``(is_reference, span)`` for the value at ``start``.

    ``span`` is set only when a genuine code reference still trips: the
    tight-separator data style (logfmt/dotenv) outside any call or dict, or the
    high-entropy long-key class.
    """
    enclosing = [_OPENERS[opener] for opener, _ in stack]
    parsed = _parse_reference_end(text, start, enclosing)
    if parsed is None:
        return False, None
    reference_end, chain_end = parsed
    value = text[start:chain_end]
    bare = _IDENTIFIER_RE.fullmatch(value) is not None
    # The tight-separator arm is the logfmt/dotenv data style. Inside an
    # enclosing call or dict the tight form is a keyword argument, so it
    # keeps the code-reference exemption.
    in_call = any(is_call for _, is_call in stack)
    if not (tight and bare and not in_call) and not (
        bare and _is_high_entropy_identifier(value)
    ):
        return True, None
    return True, (start, reference_end)


def _assignment_value_span(
    text: str, start: int, stack: list[tuple[str, bool]], tight: bool
) -> tuple[int, int] | None:
    """The ``(start, end)`` span the assignment rule trips at ``start``."""
    if text[start] in _QUOTE_CHARS:
        return _quoted_value_span(text, start)
    if _arrow_with_body(text, start):
        return None
    if _arrow_no_body(text, start):
        return start, len(text)
    if text.startswith(_REDACTION_MARKER, start):
        # The scrub is idempotent: an existing marker is not credential
        # material, so re-scrubbing already-masked evidence (the refusal
        # message quotes its own excerpt) cannot grow a span past it.
        return None
    is_reference, span = _reference_value_span(text, start, stack, tight)
    if is_reference:
        return span
    end = _value_end(text, start)
    return (start, end) if end > start else None


def _assignment_hits(text: str) -> list[tuple[int, int]]:
    """Return the ``(start, end)`` span of every value the assignment rule trips.

    The same call decides the predicate and drives the scrub, and the spans are
    emitted in order with the cursor advanced past each one, so redaction spans
    never overlap (round 2 rendered ``"token=ZZZ"`` as two adjacent markers).
    """
    hits: list[tuple[int, int]] = []
    cursor = 0
    scan_from = 0
    stack: list[tuple[str, bool]] = []
    for match in _ASSIGNMENT_TARGET_RE.finditer(text):
        start = match.end()
        if match.start() < cursor or start >= len(text):
            continue
        scan_from = _advance_delimiter_state(text, scan_from, start, stack)
        tight = not match.group(2)[-1].isspace()
        span = _assignment_value_span(text, start, stack, tight)
        if span is None:
            continue
        hits.append(span)
        cursor = span[1]
        scan_from = span[1]
    return hits


class _AssignmentMatch:
    """Truthy stand-in for a regex match on the assignment rule."""

    def __bool__(self) -> bool:
        return True


class _AssignmentRule:
    """Assignment secret rule: a secret-named target bound to literal data.

    Duck-types the two regex methods the scrub and predicate paths use, so the
    rule keeps one identity in ``_SECRET_PATTERNS`` while its value
    classification is a stack-checked syntax parse rather than a regular
    expression.
    """

    def search(self, text: object) -> _AssignmentMatch | None:
        if not isinstance(text, str) or not _assignment_hits(text):
            return None
        return _AssignmentMatch()

    def sub(self, replacement: str, text: object) -> object:
        if not isinstance(text, str):
            return text
        hits = _assignment_hits(text)
        if not hits:
            return text
        parts: list[str] = []
        cursor = 0
        for start, end in hits:
            parts.append(text[cursor:start])
            parts.append("[redacted]")
            cursor = end
        parts.append(text[cursor:])
        return "".join(parts)


_ASSIGNMENT_RULE = _AssignmentRule()

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}"), r"\1[redacted]"),
    (_ASSIGNMENT_RULE, r"\1\2[redacted]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), "[redacted]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}"), "[redacted]"),
    # The literal is split so repository secret scanners do not flag the
    # rule's own definition; adjacent string literals compile identically.
    (re.compile(r"\bgithub_" "pat_[A-Za-z0-9_]{20,}"), "[redacted]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "[redacted]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[redacted]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"), "[redacted]"),
    (
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
        ),
        "[redacted]",
    ),
)

# Additive rule identity, parallel to ``_SECRET_PATTERNS``: rule i names the
# pattern family of pattern i. Purely a read-only view for evidence reporting;
# no predicate's matching behavior depends on it.
_SECRET_RULE_IDS: tuple[str, ...] = (
    "bearer",
    "assignment",
    "openai_key",
    "github_token",
    "github_pat",
    "slack_token",
    "aws_access_key",
    "google_api_key",
    "jwt",
)


def first_secret_rule(text: Any) -> str | None:
    """Return the rule id of the first secret pattern family matching *text*.

    Same iteration over the same patterns as :func:`looks_like_secret`, so the
    first matching family is exactly the one that flags the text. Returns
    ``None`` when nothing matches or the input is not a string.
    """
    if not isinstance(text, str):
        return None
    for rule_id, (pattern, _) in zip(_SECRET_RULE_IDS, _SECRET_PATTERNS):
        if pattern.search(text):
            return rule_id
    return None

_URL_RE = re.compile(r"(?i)\b(?:https?|ssh|git|ftp)://[^\s\"'<>]+")
_SCP_RE = re.compile(r"\b[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\S+)?")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(
    r"(?<![:.\w])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?![:.\w])"
    r"|\[[0-9A-Fa-f:]{2,}\]"
)
_HOSTPORT_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}:\d{2,5}\b")
_LONG_KEY_RE = re.compile(
    r"\b(?=[A-Za-z0-9+/=_-]{32,}\b)(?=[^\s]*[0-9])(?=[^\s]*[A-Za-z])"
    r"[A-Za-z0-9+/=_-]{32,}\b"
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(token|secret|passw|auth|api[_-]?key|private[_-]?key|credential|"
    r"bind|address|host|hostname|token_file|key_file|ssh|url|uri|local_path)"
)


def _scrub_str(text: str) -> str:
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = _URL_RE.sub("[redacted-url]", text)
    text = _SCP_RE.sub("[redacted-host]", text)
    text = _IPV4_RE.sub("[redacted-ip]", text)
    text = _IPV6_RE.sub("[redacted-ip]", text)
    text = _HOSTPORT_RE.sub("[redacted-host]", text)
    text = _LONG_KEY_RE.sub("[redacted]", text)
    return text


def scrub(value: Any) -> Any:
    """Recursively redact secrets, URLs, IPs, and host-shaped strings.

    Non-string scalars are returned unchanged. Untrusted text keeps its shape so
    callers can still show it as quoted third-party data.
    """
    if isinstance(value, str):
        return _scrub_str(value)
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and _SENSITIVE_KEY_RE.search(key):
                out[key] = "[redacted]"
            else:
                out[key] = scrub(item)
        return out
    if isinstance(value, (list, tuple)):
        return [scrub(item) for item in value]
    if isinstance(value, set):
        return {scrub(item) for item in value}
    return value


def looks_like_secret(text: Any) -> bool:
    if not isinstance(text, str):
        return False
    return any(pattern.search(text) for pattern, _ in _SECRET_PATTERNS)


def contains_address(text: Any) -> bool:
    if not isinstance(text, str):
        return False
    return bool(
        _URL_RE.search(text)
        or _SCP_RE.search(text)
        or _IPV4_RE.search(text)
        or _IPV6_RE.search(text)
        or _HOSTPORT_RE.search(text)
    )


# ---------------------------------------------------------------------------
# Child environment
# ---------------------------------------------------------------------------

# Exact-name allowlist. Anything else is rejected rather than silently copied.
_SAFE_ENV_NAMES = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TMPDIR",
        "GIT_TERMINAL_PROMPT",
        "GIT_ASKPASS",
        "GIT_SSH_COMMAND",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
    }
)
_SAFE_BASE_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
}
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# Non-secret names copied from the user's environment so a user-run
# ``git push`` finds ~/.gitconfig, its credential helper and the user's PATH.
_INHERITED_ENV_NAMES = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "TZ", "TMPDIR")


def child_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a fresh minimal environment for a subprocess.

    Starts from a fixed base, then copies only the exact non-secret names in
    ``_INHERITED_ENV_NAMES`` (PATH, HOME, USER, LOGNAME, LANG, TZ, TMPDIR) so
    git's credential helper and config still work. Nothing else from
    ``os.environ`` is copied: no provider keys, no tokens, no prefix matches.
    ``extra`` may only set names from the exact-name allowlist.
    """
    env = dict(_SAFE_BASE_ENV)
    for name in _INHERITED_ENV_NAMES:
        value = os.environ.get(name)
        if isinstance(value, str) and value and "\x00" not in value:
            env[name] = value
    if not extra:
        return env
    for name, value in extra.items():
        if not isinstance(name, str) or not _ENV_NAME_RE.match(name):
            raise ValueError(f"invalid environment variable name: {name!r}")
        if name not in _SAFE_ENV_NAMES:
            raise ValueError(f"environment variable is not allowed: {name}")
        if value is None:
            continue
        env[name] = str(value)
    return env


# ---------------------------------------------------------------------------
# Path confinement
# ---------------------------------------------------------------------------


def contain_path(path: str, root: str) -> str:
    """Resolve *path* (following symlinks) and ensure it stays under *root*.

    Relative paths are interpreted relative to *root*. Raises ``ValueError`` on
    a NUL byte, an unreadable root, or any escape including a symlink escape.
    """
    if not isinstance(path, str) or not isinstance(root, str):
        raise ValueError("path and root must be strings")
    if "\x00" in path or "\x00" in root:
        raise ValueError("path contains a NUL byte")
    root_path = Path(root).expanduser().resolve()
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = root_path / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root_path)
    except ValueError:
        raise ValueError("path escapes the configured root") from None
    return str(resolved)


# ---------------------------------------------------------------------------
# URL / SSRF guards
# ---------------------------------------------------------------------------

_METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.google.internal.",
        "instance-data",
        "metadata.azure.internal",
    }
)
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _check_ip(
    address: ipaddress._BaseAddress,
    *,
    allow_loopback: bool,
    allow_private: bool,
) -> None:
    if getattr(address, "ipv4_mapped", None) is not None:
        address = address.ipv4_mapped
    if address in _METADATA_IPS:
        raise UnsafeURLError("metadata service addresses are never allowed")
    if address.is_loopback:
        if not allow_loopback:
            raise UnsafeURLError("loopback addresses are not allowed here")
        return
    if address.is_link_local or address.is_multicast or address.is_unspecified:
        raise UnsafeURLError("link-local, multicast, and unspecified addresses are not allowed")
    if address.version == 4 and address in _CGNAT_NETWORK:
        if not allow_private:
            raise UnsafeURLError("carrier-grade NAT addresses require explicit configuration")
        return
    if address.is_global:
        return
    if address.is_private or address.is_reserved:
        if not allow_private:
            raise UnsafeURLError("private or reserved addresses require explicit configuration")
        return
    raise UnsafeURLError("address is not a public unicast address")


def validate_url(
    url: str,
    *,
    allow_loopback: bool = True,
    allow_private: bool = False,
    resolve: bool = True,
) -> str:
    """Validate a launcher/fetch URL against the address policy.

    Loopback is allowed by default (the Orbit adapter is loopback-only). Private
    binds, including RFC 6598 carrier-grade NAT space (100.64.0.0/10), must be
    opted into from explicit user configuration, never from tool arguments.
    Metadata, link-local, multicast, credentials, and non-HTTP schemes are
    always rejected.
    """
    if not isinstance(url, str) or not url:
        raise UnsafeURLError("URL must be a non-empty string")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise UnsafeURLError("URL could not be parsed") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise UnsafeURLError("only http and https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise UnsafeURLError("URLs with embedded credentials are not allowed")
    if not parts.hostname:
        raise UnsafeURLError("URL is missing a host")
    if parts.fragment:
        raise UnsafeURLError("URL fragments are not allowed")
    try:
        port = parts.port
    except ValueError as exc:
        raise UnsafeURLError("URL has an invalid port") from exc

    host = parts.hostname.lower()
    if host in _METADATA_HOSTS:
        raise UnsafeURLError("metadata service hostnames are never allowed")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if literal is not None:
        _check_ip(literal, allow_loopback=allow_loopback, allow_private=allow_private)
    elif resolve:
        try:
            infos = socket.getaddrinfo(
                host,
                port or _DEFAULT_PORTS[parts.scheme.lower()],
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise UnsafeURLError("endpoint host could not be resolved") from exc
        addresses = set()
        for info in infos:
            raw = str(info[4][0]).split("%", 1)[0]
            try:
                addresses.add(ipaddress.ip_address(raw))
            except ValueError:
                raise UnsafeURLError("endpoint resolved to an invalid address") from None
        if not addresses:
            raise UnsafeURLError("endpoint host did not resolve to an address")
        for address in addresses:
            _check_ip(address, allow_loopback=allow_loopback, allow_private=allow_private)
    return url


def loopback_guard(url: str) -> str:
    return validate_url(url, allow_loopback=True, allow_private=False)


def public_fetch_guard(url: str) -> str:
    return validate_url(url, allow_loopback=False, allow_private=False)


def resolve_pinned_endpoint(
    url: str,
    *,
    allow_loopback: bool = True,
    allow_private: bool = False,
) -> tuple[str, int, str, str]:
    """Validate ``url`` and return ``(hostname, port, pinned_ip, scheme)``.

    Every address from a single ``getaddrinfo`` call is checked, and the first
    allowed address is the one the caller must connect to. A later DNS lookup
    cannot steer the socket (DNS rebinding).
    """
    if not isinstance(url, str) or not url:
        raise UnsafeURLError("URL must be a non-empty string")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise UnsafeURLError("URL could not be parsed") from exc
    # Reuse the scheme/credentials/metadata policy checks without a second DNS
    # pass; we resolve once below and pin to a checked address.
    validate_url(
        url,
        allow_loopback=allow_loopback,
        allow_private=allow_private,
        resolve=False,
    )
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port or _DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise UnsafeURLError("URL has an invalid port") from exc

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        _check_ip(literal, allow_loopback=allow_loopback, allow_private=allow_private)
        return host, port, str(literal), scheme

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError("endpoint host could not be resolved") from exc
    chosen: ipaddress._BaseAddress | None = None
    addresses: set[ipaddress._BaseAddress] = set()
    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            raise UnsafeURLError("endpoint resolved to an invalid address") from None
        addresses.add(address)
        _check_ip(address, allow_loopback=allow_loopback, allow_private=allow_private)
        if chosen is None:
            chosen = address
    if chosen is None or not addresses:
        raise UnsafeURLError("endpoint host did not resolve to an address")
    return host, port, str(chosen), scheme


def config_flag(value: object, default: bool = False) -> bool:
    """Parse a config boolean without treating the string ``'false'`` as true."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    return default


def is_public_git_url(url: str) -> bool:
    """True only for a public-looking HTTPS git URL with no credentials.

    DNS is deliberately not resolved here so validation works offline and does
    not turn a prompt builder into a network oracle.
    """
    if not isinstance(url, str) or not url:
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() != "https":
        return False
    if parts.username is not None or parts.password is not None:
        return False
    if parts.query or parts.fragment:
        return False
    host = (parts.hostname or "").lower()
    if not host or host in _METADATA_HOSTS:
        return False
    if host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        return False
    if "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    try:
        port = parts.port
    except ValueError:
        return False
    if port not in (None, 443):
        return False
    path = parts.path.strip("/")
    return bool(path)
