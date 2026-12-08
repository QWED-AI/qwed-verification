"""MySQL and MariaDB executable comments: /*! ... */, /*!NNNNN ... */ and
MariaDB's /*M! ... */.

Those servers run the body of such a comment; other engines, and SQLGlot,
treat it as a comment (GHSA-q5g6-6cw2-cjm3). SQLVerifier and SQLGuard expand
them before analysis.

Each comment is the opener and the text up to the first "*/" after it. They
were found with r"/\\*M?!(?:\\d{5,6})?(.*?)\\*/", which at an opener with no
"*/" after it read to the end of the query, and again at each later opener:
time quadratic in the number of openers (GHSA-9973-rqj8-466h). With no "*/"
after one opener there is none after a later one, so the scan stops there.
"""

import re
from collections.abc import Iterator

# A digit is never part of "*/", so the opener takes all its digits first, as
# the old pattern's greedy \d{5,6} did, and the body is the same.
_OPENER = re.compile(r"/\*M?!(?:\d{5,6})?")


def _executable_comments(query: str) -> Iterator[tuple[int, int, str]]:
    """Yield (start, end, body) for each executable comment, left to right."""
    position = 0
    while opener := _OPENER.search(query, position):
        close = query.find("*/", opener.end())
        if close < 0:
            return
        yield opener.start(), close + 2, query[opener.end():close]
        position = close + 2


def has_executable_comment(query: str) -> bool:
    """Whether *query* holds a MySQL/MariaDB executable comment."""
    return next(_executable_comments(query), None) is not None


def expand_executable_comments(query: str) -> str:
    """Replace each MySQL/MariaDB executable comment with the SQL inside it."""
    parts, last = [], 0
    for start, end, body in _executable_comments(query):
        parts += [query[last:start], f" {body} "]
        last = end
    return "".join(parts) + query[last:] if parts else query
