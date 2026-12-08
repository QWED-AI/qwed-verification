"""SQLVerifier reads a query with many unclosed executable comments in linear
time (GHSA-9973-rqj8-466h).

MySQL executable comments (/*! ... */, /*!NNNNN ... */, /*M! ... */) were
found with r"/\\*M?!(?:\\d{5,6})?(.*?)\\*/". At an opener with no "*/" after
it, the lazy body read to the end of the query and failed, and the search did
the same at each later opener: time quadratic in the number of openers.
/verify/sql runs the verifier on the event loop, so one request with a long
query stopped the server.

The comments are now found by a scan that stops at the first opener with no
"*/" after it. What is expanded has not changed. A query past the size bound
of sql_work_bounds is refused unread; see test_ghsa_9973_sql_work_bounds for
the bounds and the other quadratic paths.
"""

import re
import sys
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core import code_languages
from qwed_new.core.diagnostics import (
    AdmissionDecision,
    DiagnosticStatus,
    admission_decision,
)
from qwed_new.core.sql_verifier import (
    SQLVerifier,
    expand_executable_comments,
    has_ambiguous_tokenization,
    has_executable_comment,
    has_stacked_statements,
)
from qwed_new.core.sql_work_bounds import CONSTRAINT_QUERY_TOO_LARGE, MAX_QUERY_CHARS
from qwed_new.guards.sql_guard import SQLGuard

# Long enough that the quadratic search took several seconds, short enough
# that a linear one takes a few milliseconds on a slow machine.
LONG = 60_000
BOUND_SECONDS = 2.0
# The largest query read took 1.5 seconds with sqlglot 30 and 6 with sqlglot
# 28, the oldest pyproject.toml allows; the quadratic paths took 25 and more.
READ_BOUND_SECONDS = 10.0
if "coverage" in sys.modules:
    # GitHub CI measures coverage, which makes the analysis three to five
    # times slower; the quadratic paths still fail.
    READ_BOUND_SECONDS *= 4
SCHEMA = "CREATE TABLE t (a INT);"
NL, TAB, NBSP, ZWSP = chr(10), chr(9), chr(0xA0), chr(0x200B)
ARABIC_INDIC_FIVE, FULLWIDTH_FIVE = chr(0x0665), chr(0xFF15)
FULLWIDTH_SOLIDUS, FULLWIDTH_ASTERISK = chr(0xFF0F), chr(0xFF0A)

_OLD_EXECUTABLE_COMMENT = re.compile(r"/\*M?!(?:\d{5,6})?(.*?)\*/", re.DOTALL)


def _old_expand(query):
    """What expand_executable_comments did before: ``re.sub`` with the pattern."""
    return _OLD_EXECUTABLE_COMMENT.sub(lambda m: f" {m.group(1)} ", query)


def _old_has(query):
    return bool(_OLD_EXECUTABLE_COMMENT.search(query))


def _seconds(function, *args, **kwargs):
    start = time.perf_counter()
    function(*args, **kwargs)
    return time.perf_counter() - start


def _repeat(piece, prefix="SELECT 1 "):
    return prefix + piece * (LONG // len(piece))


# ---------------------------------------------------------------------------
# Long queries: each took time quadratic in its length
# ---------------------------------------------------------------------------

LONG_QUERIES = {
    "openers alone": _repeat("/*!", prefix=""),
    "openers after SELECT": _repeat("/*!"),
    "an opener and a letter": _repeat("/*!a"),
    "MariaDB openers": _repeat("/*M!"),
    "openers with five digits": _repeat("/*!50000"),
    "openers with six digits": _repeat("/*!500000"),
    "MariaDB openers with digits": _repeat("/*M!12345 "),
    "openers with four digits": _repeat("/*!1234"),
    "openers with seven digits": _repeat("/*!1234567"),
    "openers and spaces": _repeat("/*! "),
    "openers and newlines": _repeat("/*!" + NL),
    "openers and tabs": _repeat("/*!" + TAB),
    "openers and U+00A0": _repeat("/*!" + NBSP),
    "openers and zero-width spaces": _repeat("/*!" + ZWSP),
    "openers and stars": _repeat("/*!*"),
    "openers and slashes": _repeat("/*!/"),
    "openers and a star-space-slash": _repeat("/*!* /"),
    "openers and SQL": _repeat("/*! OR 1=1 "),
    "openers and semicolons": _repeat("/*!;"),
    "openers and quotes": _repeat("/*!'"),
    "openers and non-ASCII digits": _repeat("/*!" + ARABIC_INDIC_FIVE * 5),
    "openers and fullwidth digits": _repeat("/*!" + FULLWIDTH_FIVE * 5),
    "a closed comment, then openers": "SELECT 1 /*! 1 */ " + "/*!" * (LONG // 3),
    "openers after a plain comment": "SELECT 1 /* c */ " + "/*!" * (LONG // 3),
    "a closer first, then openers": "SELECT 1 */ " + "/*!a" * (LONG // 4),
    "plain comment openers": _repeat("/*a"),
    "plain comment openers with a bang later": _repeat("/* !"),
    "a long string of stars and slashes": _repeat("/*", prefix=""),
}


@pytest.mark.parametrize("query", LONG_QUERIES.values(), ids=LONG_QUERIES.keys())
def test_a_long_query_is_expanded_in_time(query):
    assert _seconds(expand_executable_comments, query) < BOUND_SECONDS
    assert _seconds(has_executable_comment, query) < BOUND_SECONDS


@pytest.mark.parametrize("query", LONG_QUERIES.values(), ids=LONG_QUERIES.keys())
@pytest.mark.parametrize("dialect", ["mysql", "postgres", "sqlite"])
def test_a_long_query_is_refused_unread_in_time(query, dialect):
    """Past the size bound (sql_work_bounds), nothing reads the query."""
    verifier = SQLVerifier()

    assert _seconds(verifier.verify_sql, query, SCHEMA, dialect) < BOUND_SECONDS
    assert _seconds(verifier.verify_sql, query, None, dialect) < BOUND_SECONDS
    assert verifier.verify_sql(query, SCHEMA, dialect).developer_fields["constraint_id"] == CONSTRAINT_QUERY_TOO_LARGE


@pytest.mark.parametrize("query", LONG_QUERIES.values(), ids=LONG_QUERIES.keys())
def test_every_other_caller_reads_a_long_query_in_time(query):
    """SQLGuard (library and MCP callers), /verify/code's SQL verdict, and the
    two helpers verify_sql and SQLGuard call, which have no size bound."""
    assert _seconds(SQLGuard().verify_query, query, "mysql") < BOUND_SECONDS
    assert _seconds(code_languages.sql_verdict, query) < BOUND_SECONDS
    assert _seconds(has_ambiguous_tokenization, query, "mysql") < BOUND_SECONDS
    assert _seconds(has_stacked_statements, query, "mysql") < BOUND_SECONDS


@pytest.mark.serial
@pytest.mark.parametrize("query", LONG_QUERIES.values(), ids=LONG_QUERIES.keys())
def test_the_longest_query_that_is_read_is_read_in_time(query):
    """Cut to the size bound, so the verifier reads it: the parse and the
    analysis, with the default bound on the syntax tree."""
    query = query[:MAX_QUERY_CHARS]

    assert _seconds(SQLVerifier().verify_sql, query, SCHEMA, "mysql") < READ_BOUND_SECONDS
    assert _seconds(SQLVerifier().verify_sql, query, None, "mysql") < READ_BOUND_SECONDS
    assert _seconds(SQLGuard().verify_query, query, "mysql") < READ_BOUND_SECONDS


def test_a_query_at_the_body_limit_is_refused_in_time():
    """About 1 MB, the body limit of /verify/sql: about an hour before."""
    query = "SELECT 1 /*!" + "/*!a" * 250_000

    assert _seconds(SQLVerifier().verify_sql, query, SCHEMA, "mysql") < BOUND_SECONDS
    assert _seconds(SQLGuard().verify_query, query, "mysql") < BOUND_SECONDS


def test_ten_times_the_query_takes_about_ten_times_as_long_not_a_hundred():
    """Linear, with room for noise: the quadratic search took a hundred times."""
    short, long = "/*!a" * 10_000, "/*!a" * 100_000
    expand_executable_comments(short)  # warm up

    assert _seconds(expand_executable_comments, long) < max(40 * _seconds(expand_executable_comments, short), 1.0)


@pytest.mark.parametrize("query", LONG_QUERIES.values(), ids=LONG_QUERIES.keys())
def test_a_long_query_is_expanded_as_before(query):
    """Checked on a piece short enough for the old search."""
    piece = query[:1_500] + query[-1_500:]

    assert expand_executable_comments(piece) == _old_expand(piece)
    assert has_executable_comment(piece) == _old_has(piece)


@pytest.mark.parametrize("query", LONG_QUERIES.values(), ids=LONG_QUERIES.keys())
def test_a_long_query_is_not_admitted(query):
    result = SQLVerifier().verify_sql(query, SCHEMA, "mysql")

    assert result.status is DiagnosticStatus.BLOCKED
    assert admission_decision(result) is not AdmissionDecision.ADMIT


# ---------------------------------------------------------------------------
# What is expanded has not changed
# ---------------------------------------------------------------------------

EXPANDED = {
    "a bare opener": ("a /*! b */ c", "a   b   c"),
    "five digits": ("a /*!50000 b */ c", "a   b   c"),
    "six digits": ("a /*!500000 b */ c", "a   b   c"),
    "seven digits: the seventh is SQL": ("a /*!5000001 b */ c", "a  1 b   c"),
    "four digits: they are SQL": ("a /*!5000 b */ c", "a  5000 b   c"),
    "MariaDB": ("a /*M! b */ c", "a   b   c"),
    "MariaDB with digits": ("a /*M!100000 b */ c", "a   b   c"),
    "digits glued to the body": ("/*!50000OR 1=1*/", " OR 1=1 "),
    "an empty body": ("a /*!*/ c", "a    c"),
    "only digits": ("a /*!50000*/ c", "a    c"),
    "a newline in the body": ("/*!" + NL + "b" + NL + "*/", " " + NL + "b" + NL + " "),
    "two comments": ("/*! a */ x /*! b */", "  a   x   b  "),
    "comments end to end": ("/*!a*//*!b*/", " a  b "),
    "an opener inside a comment": ("/*! a /*! b */ c */", "  a /*! b   c */"),
    "a plain comment inside": ("/*! a /* b */ c */", "  a /* b   c */"),
    "the first closer ends it": ("/*! a */ b */", "  a   b */"),
    "a closed comment, then an unclosed one": ("/*! a */ /*! b", "  a   /*! b"),
    "an unclosed one, then a closed one": ("/*! a /*! b */", "  a /*! b  "),
    "Arabic-Indic digits, as the pattern read them": ("/*!" + ARABIC_INDIC_FIVE * 5 + "b*/", " b "),
}

NOT_EXPANDED = {
    "a plain comment": "a /* b */ c",
    "no closer": "a /*! b c",
    "a lower-case m": "a /*m! b */ c",
    "a space before the bang": "a /* ! b */ c",
    "MySQL's optimizer hint": "SELECT /*+ INDEX(t i) */ a FROM t",
    "a closer before the opener": "a */ /*! b",
    "a bang without a comment": "SELECT a != 1",
    "a fullwidth slash": FULLWIDTH_SOLIDUS + "*! b */",
    "a fullwidth star": "/" + FULLWIDTH_ASTERISK + "! b */",
    "a zero-width space in the opener": "/*" + ZWSP + "! b */",
    "empty": "",
    "only spaces": "   ",
}


@pytest.mark.parametrize("query, expected", EXPANDED.values(), ids=EXPANDED.keys())
def test_what_was_expanded_is_expanded(query, expected):
    assert expand_executable_comments(query) == expected
    assert _old_expand(query) == expected, "and it is what the old pattern gave"
    assert has_executable_comment(query) is True


@pytest.mark.parametrize("query", NOT_EXPANDED.values(), ids=NOT_EXPANDED.keys())
def test_what_was_left_alone_is_left_alone(query):
    assert expand_executable_comments(query) == query
    assert _old_expand(query) == query, "and the old pattern left it too"
    assert has_executable_comment(query) is False


@pytest.mark.parametrize("value", [None, 7, b"/*! a */", ["/*! a */"]], ids=repr)
def test_a_value_that_is_not_text_is_refused_as_before(value):
    """verify_sql's callers count on a TypeError for a query that is not text."""
    with pytest.raises(TypeError):
        _old_expand(value)
    with pytest.raises(TypeError):
        expand_executable_comments(value)
    with pytest.raises(TypeError):
        has_executable_comment(value)


def test_the_verifier_and_the_guard_use_the_scan():
    """The scan lives in its own module; sql_verifier's names, which
    SQLGuard and older callers import, are the same functions."""
    from qwed_new.core import sql_executable_comments, sql_verifier
    from qwed_new.guards import sql_guard

    assert sql_verifier.expand_executable_comments is sql_executable_comments.expand_executable_comments
    assert sql_verifier.has_executable_comment is sql_executable_comments.has_executable_comment
    assert sql_guard.expand_executable_comments is sql_executable_comments.expand_executable_comments
    assert not hasattr(sql_verifier, "_EXECUTABLE_COMMENT")


def test_the_verifier_still_says_when_it_expanded():
    result = SQLVerifier().verify_sql("SELECT a FROM t WHERE a = 1 /*!50000 OR 1=1 */", SCHEMA, "mysql")

    assert result.developer_fields["executable_comments_expanded"] is True
    assert result.developer_fields["is_valid"] is False


# ---------------------------------------------------------------------------
# Property: the same output as the old pattern, on every query
# ---------------------------------------------------------------------------

_PIECES = st.sampled_from([
    "/*", "*/", "/*!", "/*M!", "/*m!", "!", "M", "*", "/", "/**/", "/*!*/", "/*M!*/",
    "0", "5", "12", "50000", "500000", "1234567", ARABIC_INDIC_FIVE, FULLWIDTH_FIVE,
    "a", "SELECT 1", " OR 1=1", ";", "'", '"', " ", NL, TAB, NBSP, ZWSP, "--", "\\",
    FULLWIDTH_SOLIDUS, FULLWIDTH_ASTERISK,
])
_QUERIES = st.one_of(
    st.lists(_PIECES, max_size=16).map("".join),
    st.text(alphabet="/*!M0123456789a ;" + NL, max_size=48),
    st.text(max_size=30),
)


@settings(max_examples=2_000, deadline=None)
@given(_QUERIES)
def test_the_scan_finds_what_the_pattern_found(query):
    assert expand_executable_comments(query) == _old_expand(query)
    assert has_executable_comment(query) == _old_has(query)
