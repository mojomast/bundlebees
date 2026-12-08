"""RED (contract sc-secret-ref-fp): the assignment rule must not trip on code references.

The secret scan's assignment rule watches names carrying a secret keyword and is
supposed to trip only on credential-shaped *literals*. Two ordinary code shapes
still trip today, which refuses an honest patch with ``secret_detected``:

  1. a subscript read of a secret, where the credential exists only at runtime
     and the source carries no literal;
  2. a secret-named keyword argument or function default, where the value run
     ends at a closing bracket instead of at literal data.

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

SUBSCRIPT_READS = [
    _l(KT, ' = minted["', KT, '"]'),
    _l("        self.", KT, ' = resp["access_', KT, '"]'),
    _l(KT, ' = headers["', AUTH, '"]'),
    _l(KT, ' = os.environ["GITHUB_TOK', 'EN"]'),
    _l(AK, ' = cfg["', AK, '"]'),
]


def test_subscript_read_of_a_secret_does_not_trip():
    from bundlebees_plugin import security

    for line in SUBSCRIPT_READS:
        assert security.looks_like_secret(line) is False, (line, security.first_secret_rule(line))
        assert security.scrub(line) == line


KEYWORD_PASSING = [
    _l("post(url, ", KT, "=access_", KT, ")"),
    _l("client.call(", KT, "=cfg.", KT, ")"),
    _l("def relay(*, ", KT, "=None):"),
    _l("relay(body, review_id, ", KT, "=minted)"),
]


def test_secret_named_keyword_passing_does_not_trip():
    from bundlebees_plugin import security

    for line in KEYWORD_PASSING:
        assert security.looks_like_secret(line) is False, (line, security.first_secret_rule(line))
        assert security.scrub(line) == line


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
    for line in unchanged:
        assert security.looks_like_secret(line) is False, (line, security.first_secret_rule(line))


# --- genuine literals: must still trip -------------------------------------


def test_quoted_credential_literal_still_trips():
    from bundlebees_plugin import security

    line = _l(KT, ' = "', BIG, '"')
    assert security.looks_like_secret(line) is True
    assert security.first_secret_rule(line) == "assignment"
    assert BIG not in security.scrub(line)


def test_unquoted_credential_literal_still_trips():
    from bundlebees_plugin import security

    for line in [
        _l(PW, "=", BIG),
        _l(AK, " = s3cr3t-", "value"),
        _l(KT, " = a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"),
    ]:
        assert security.looks_like_secret(line) is True, line
        assert security.first_secret_rule(line) == "assignment", line


def test_tight_separator_bare_identifier_literal_still_trips():
    """logfmt/dotenv style: flush against the separator is data, not a reference."""

    from bundlebees_plugin import security

    line = _l(KT, "=abcdef123456")
    assert security.looks_like_secret(line) is True
    assert security.first_secret_rule(line) == "assignment"


def test_bearer_rule_is_unchanged():
    from bundlebees_plugin import security

    line = _l("Bearer ", "a" * 20)
    assert security.looks_like_secret(line) is True
    assert security.first_secret_rule(line) == "bearer"
