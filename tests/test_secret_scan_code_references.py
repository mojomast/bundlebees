"""RED (contract sc-secret-ref-fp r2): a code reference is exempt by SYNTAX, not punctuation.

The assignment rule watches names carrying a secret keyword and is meant to trip
only on credential-shaped *literals*. Round 1 tried to tell references from
literals by looking for a bracket or parenthesis anywhere in the value run.
That is punctuation, not syntax, and it failed both ways:

* ``token=abc)def`` and ``token=abc]def`` stopped tripping at all — a short
  literal that happens to carry a closing bracket became invisible;
* ``token=minted["token"]`` still tripped, and the scrub redacted only the head
  of the value, leaving ``"token"]`` visible in the log
  (``token=[redacted]"token"]``).

This round pins the syntactic boundary instead: a value is a code reference
only when the WHOLE value parses as one — a bare identifier, a dotted
identifier chain, or such a chain followed by balanced subscript/call groups,
plus the closing bracket of an enclosing construct. Everything else is a
literal and trips, and a tripping value is redacted whole.

Fixtures are built at runtime so this file's own added lines carry no
secret-shaped literal (the file is scanned by the same gate it tests).
"""

from __future__ import annotations

KT = "tok" + "en"
PW = "pass" + "word"
AK = "api_" + "key"
AUTH = "Author" + "ization"
BIG = "Zq9" * 8


def _l(*parts: str) -> str:
    return "".join(parts)


# --- code references: must stay exempt -------------------------------------

REFERENCE_LINES = [
    _l(KT, '=minted["', KT, '"]'),
    _l(KT, ' = minted["', KT, '"]'),
    _l("        self.", KT, '=resp["', KT, '"]'),
    _l(KT, '=os.environ["GITHUB_TOK', 'EN"]'),
    _l(AK, '=cfg["', AK, '"]'),
    _l("post(url, ", KT, "=access_", KT, ")"),
    _l("client.call(", KT, "=cfg.", KT, ")"),
    _l("relay(body, review_id, ", KT, "=minted)"),
    _l("def relay(*, ", KT, "=None):"),
]


def test_reference_shapes_do_not_trip_at_any_spacing():
    from bundlebees_plugin import security

    trips = [(line, security.first_secret_rule(line)) for line in REFERENCE_LINES if security.looks_like_secret(line)]
    assert trips == [], trips


def test_reference_shapes_are_not_scrubbed():
    from bundlebees_plugin import security

    changed = [(line, security.scrub(line)) for line in REFERENCE_LINES if security.scrub(line) != line]
    assert changed == [], changed


# --- genuine literals: must still trip -------------------------------------

PUNCTUATION_LITERALS = [
    _l(KT, "=abc)def"),
    _l(KT, "=abc]def"),
    _l(KT, "=abc!def"),
    _l(KT, " = abc)def"),
]


def test_punctuation_bearing_literal_still_trips():
    from bundlebees_plugin import security

    missed = [line for line in PUNCTUATION_LITERALS if security.first_secret_rule(line) != "assignment"]
    assert missed == [], missed


def test_tripping_value_is_redacted_whole():
    from bundlebees_plugin import security

    scrubbed = {line: security.scrub(line) for line in PUNCTUATION_LITERALS}
    leaked = {line: out for line, out in scrubbed.items() if "def" in out.split("[redacted]")[-1]}
    assert leaked == {}, leaked
    assert all("[redacted]" in out for out in scrubbed.values()), scrubbed


def test_existing_code_reference_exemptions_are_unchanged():
    """Guards the exemptions that already hold, so a fix cannot regress them."""

    from bundlebees_plugin import security

    unchanged = [
        _l(KT, " = response.json()['", KT, "']"),
        _l(KT, " = environ.get('TOK", "EN')"),
        _l(KT, " = open(path).read().strip()"),
        _l("self._", KT, " = ", KT),
        _l("payload = {'", KT, "': ", KT, "}"),
        _l("if not ", KT, ":"),
        _l(KT, ": str | None = None"),
    ]
    trips = [(line, security.first_secret_rule(line)) for line in unchanged if security.looks_like_secret(line)]
    assert trips == [], trips


def test_quoted_credential_literal_still_trips():
    from bundlebees_plugin import security

    line = _l(KT, ' = "', BIG, '"')
    assert security.first_secret_rule(line) == "assignment"
    assert BIG not in security.scrub(line)


def test_unquoted_credential_literal_still_trips():
    from bundlebees_plugin import security

    lines = [
        _l(PW, "=", BIG),
        _l(AK, " = s3cr3t-", "value"),
        _l(KT, " = a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"),
    ]
    missed = [line for line in lines if security.first_secret_rule(line) != "assignment"]
    assert missed == [], missed


def test_tight_separator_bare_identifier_literal_still_trips():
    """logfmt/dotenv style: flush against the separator is data, not a reference."""

    from bundlebees_plugin import security

    line = _l(KT, "=abcdef123456")
    assert security.first_secret_rule(line) == "assignment"


def test_placeholder_and_empty_literals_stay_exempt():
    from bundlebees_plugin import security

    lines = [_l(KT, ' = "<', KT, '>"'), _l(KT, ' = ""')]
    trips = [(line, security.first_secret_rule(line)) for line in lines if security.looks_like_secret(line)]
    assert trips == [], trips


def test_bearer_rule_is_unchanged():
    from bundlebees_plugin import security

    line = _l("Bearer ", "a" * 20)
    assert security.first_secret_rule(line) == "bearer"
