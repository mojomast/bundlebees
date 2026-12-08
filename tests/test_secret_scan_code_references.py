"""RED (contract secret-scan-code-ref-fp-r3): one fail-closed value boundary.

Round 1 told code references from literals by punctuation; round 2 by a
hand-rolled parse that still failed open in four ways (design review
6238778223 on bundlebees#395):

1. an *incomplete* group was accepted — ``f(a]b)`` passed because only the
   outer pair was counted, ``abc}`` passed with no opener at all, and
   ``() => `` passed with no body;
2. detection and scrubbing disagreed on where a value ends — a colon ended a
   reference but not a literal, so ``abc:def`` was exempt when spaced and was
   scrubbed only at the head when tight;
3. quoted scanning was not escape-aware — an unterminated ``"`` was exempt
   (the value slice dropped its last character), ``"a\\"b"`` scrubbed to a
   visible fragment, and ``"<a><b>"`` passed as one placeholder;
4. spans could overlap — ``"token=ZZZ"`` rendered as two adjacent markers.

This round pins the replacement boundary: ONE value-span function, shared by
detection and scrubbing; quotes scanned with escapes; balanced groups tracked
with a stack so a mismatched, unclosed, or orphan closer fails closed; a
placeholder is exactly one angle-bracket segment; and spans are merged, never
overlapping.

Fixtures are built at runtime so this file's own added lines carry no
secret-shaped literal (the file is scanned by the same gate it tests).
"""

from __future__ import annotations

KT = "tok" + "en"
PW = "pass" + "word"
AK = "api_" + "key"
BIG = "Zq9" * 8


def _l(*parts: str) -> str:
    return "".join(parts)


# --- AC-001: incomplete or unbalanced code shapes fail CLOSED --------------

UNBALANCED_LINES = [
    _l(KT, " = f(a]b)"),      # mismatched inner delimiter
    _l(KT, " = abc}"),         # closer with no opener
    _l(KT, " = () => "),       # arrow with no body
    _l(KT, " = f(a"),          # unclosed group
    _l(KT, " = [a)"),          # reversed pair
    _l(KT, " = f(a)b)"),       # extra closer after a closed group
]


def test_unbalanced_code_shapes_trip():
    from bundlebees_plugin import security

    missed = [(line, security.first_secret_rule(line)) for line in UNBALANCED_LINES if security.first_secret_rule(line) != "assignment"]
    assert missed == [], missed


def test_unbalanced_code_shapes_are_redacted_whole():
    from bundlebees_plugin import security

    leaks = {}
    for line in UNBALANCED_LINES:
        out = security.scrub(line)
        if "[redacted]" not in out:
            leaks[line] = out
            continue
        tail = out.split("[redacted]", 1)[1]
        if tail.strip():
            leaks[line] = out
    assert leaks == {}, leaks


# --- AC-002: one value boundary, shared by detection and scrubbing ---------

COLON_LITERALS = [
    _l(KT, " = abc:def"),   # spaced
    _l(KT, "=abc:def"),     # tight
]


def test_colon_does_not_split_a_value_run():
    from bundlebees_plugin import security

    missed = [line for line in COLON_LITERALS if security.first_secret_rule(line) != "assignment"]
    assert missed == [], missed
    for line in COLON_LITERALS:
        out = security.scrub(line)
        assert "def" not in out.split("[redacted]", 1)[-1], out


BOUNDARY_CORPUS = [
    _l(KT, " = minted[", '"', KT, '"', "]"),
    _l(KT, " = cfg[", '"', AK, '"', "]"),
    _l("post(url, ", KT, "=minted)"),
    _l(KT, " = abc:def"),
    _l(KT, " = abc123"),
    _l(KT, "=leakedvalue"),
    _l(KT, " = ", BIG),
    _l(KT, ' = "', BIG, '"'),
    _l(PW, "=", BIG),
    _l("normal progress message", ""),
]


def test_detection_and_scrub_share_one_boundary():
    """A line is refused by the assignment rule exactly when scrub changes it."""

    from bundlebees_plugin import security

    disagreements = []
    for line in BOUNDARY_CORPUS:
        tripped = security.first_secret_rule(line) == "assignment"
        scrubbed = security.scrub(line) != line
        if tripped != scrubbed:
            disagreements.append((line, tripped, security.scrub(line)))
    assert disagreements == [], disagreements


# --- AC-003: escape-aware quote scan, exactly one placeholder --------------

UNTERMINATED_QUOTE = _l(KT, ' = "')
ESCAPED_QUOTE = _l(KT, ' = "a\\"b"')
TWO_PLACEHOLDERS = _l(KT, ' = "<a><b>"')
ONE_PLACEHOLDER = _l(KT, ' = "<a>"')


def test_unterminated_and_multi_placeholder_quotes_trip():
    from bundlebees_plugin import security

    missed = [line for line in (UNTERMINATED_QUOTE, ESCAPED_QUOTE, TWO_PLACEHOLDERS) if security.first_secret_rule(line) != "assignment"]
    assert missed == [], missed


def test_escaped_quote_literal_is_redacted_whole():
    from bundlebees_plugin import security

    out = security.scrub(ESCAPED_QUOTE)
    assert out == _l(KT, " = [redacted]"), out
    assert "b" not in out.split("[redacted]", 1)[-1], out


def test_single_placeholder_stays_exempt_and_unscrubbed():
    from bundlebees_plugin import security

    assert security.first_secret_rule(ONE_PLACEHOLDER) is None
    assert security.scrub(ONE_PLACEHOLDER) == ONE_PLACEHOLDER


# --- AC-004: spans are merged, never overlapping ---------------------------

NESTED_LITERAL = _l(KT, ' = "', KT, '=ZZZ"')


def test_nested_assignment_inside_a_quoted_value_is_redacted_once():
    from bundlebees_plugin import security

    out = security.scrub(NESTED_LITERAL)
    assert out.count("[redacted]") == 1, out
    assert out == _l(KT, " = [redacted]"), out


def test_two_assignments_on_one_line_each_redact_once():
    from bundlebees_plugin import security

    line = _l(AK, '="', BIG, '" ', PW, '="', BIG, '"')
    out = security.scrub(line)
    assert out.count("[redacted]") == 2, out


# --- AC-005: the reference exemptions that already hold --------------------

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
        _l(AK, " = loadSecret(env)"),
        _l("const signing", "Secret", " = () => {"),
        _l("signing", "Secret", " = function () {"),
        _l("api_", "key = placeholder"),
        _l("pass", "wd = None"),
        _l("tok", "en = abc123"),
    ]
    trips = [(line, security.first_secret_rule(line)) for line in unchanged if security.looks_like_secret(line)]
    assert trips == [], trips


# --- AC-006: literals still trip, redacted whole ---------------------------

PUNCTUATION_LITERALS = [
    _l(KT, "=abc)def"),
    _l(KT, "=abc]def"),
    _l(KT, "=abc!def"),
    _l(KT, " = abc)def"),
    _l(PW, " = p@ssw0rd!x"),
    _l(KT, " = abc-def-ghi"),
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
        _l(PW, " = 123456"),
        _l(KT, " = c2VjcmV0dmFsdWU="),
    ]
    missed = [line for line in lines if security.first_secret_rule(line) != "assignment"]
    assert missed == [], missed


# --- AC-007: the arms that must not move --------------------------------


def test_tight_separator_bare_identifier_literal_still_trips():
    """logfmt/dotenv style: flush against the separator is data, not a reference."""

    from bundlebees_plugin import security

    for line in (_l(KT, "=abcdef123456"), _l(PW, ":leaked", "value")):
        assert security.first_secret_rule(line) == "assignment", line


def test_tight_code_references_stay_exempt():
    from bundlebees_plugin import security

    lines = [
        _l(AK, "=loadSecret(env)"),
        _l("auth", "orization=config.", KT),
        _l("sec", "ret=()=>{"),
        _l("auth", "orization: Bear", "er ***"),
    ]
    trips = [(line, security.first_secret_rule(line)) for line in lines if security.looks_like_secret(line)]
    assert trips == [], trips


def test_placeholder_and_empty_literals_stay_exempt():
    from bundlebees_plugin import security

    lines = [_l(KT, ' = "<', KT, '>"'), _l(KT, ' = ""'), _l(KT, " = ''")]
    trips = [(line, security.first_secret_rule(line)) for line in lines if security.looks_like_secret(line)]
    assert trips == [], trips


def test_bearer_and_prefix_rules_are_unchanged():
    from bundlebees_plugin import security

    assert security.first_secret_rule(_l("Bearer ", "a" * 20)) == "bearer"
    assert security.first_secret_rule("ghp_" + "a" * 30) == "github_token"
    assert security.first_secret_rule("key = sk-" + "a" * 24) == "openai_key"
