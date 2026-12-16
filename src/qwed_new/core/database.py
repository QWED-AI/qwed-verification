import functools
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy.exc import ArgumentError
from sqlalchemy.engine.url import make_url
from sqlmodel import SQLModel, create_engine, Session

from qwed_new.core.schema_migrations import add_missing_columns
from qwed_new.core.url_safety import sanitize_url

logger = logging.getLogger(__name__)

# SQLite for Dev, Postgres for Prod
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./qwed.db")

# check_same_thread=False is needed for SQLite with FastAPI
connect_args = {"check_same_thread": False} if "sqlite" in DATABASE_URL else {}

parsed_db_url = None
engine = create_engine(DATABASE_URL, connect_args=connect_args)
try:
    parsed_db_url = make_url(DATABASE_URL)
except (ArgumentError, ValueError, TypeError):
    parsed_db_url = None
# Redact the password before logging (#228): shared with redis_config so the
# rule lives in one place.
logger.debug("DATABASE_URL=%s", sanitize_url(DATABASE_URL))
if parsed_db_url is not None and parsed_db_url.drivername.startswith("sqlite"):
    logger.debug("SQLite database file=%s", Path(parsed_db_url.database or "").name)

def create_db_and_tables():
    SQLModel.metadata.create_all(engine)
    # create_all leaves existing tables as they are; add the columns newer
    # releases expect (#484).
    add_missing_columns(engine)

def get_session():
    with Session(engine) as session:
        yield session


def release_connection(session: Session, *keep: SQLModel) -> None:
    """Give the request's connection back to the pool; ``session`` can be used
    again and takes another when it is.

    A session keeps the connection of its first query until the request ends.
    The pool is small (15 by default), so a request must not keep one while it
    waits for an engine, a model or a password hash: that many slow requests
    would leave none for any other.

    It ends the transaction, so call it with nothing left to commit. Reading
    what the session loaded then queries again; ``keep`` is taken out of the
    session with the values it has, for a caller that reads it afterwards on
    the event loop.
    """
    for row in keep:
        if row in session:
            session.expunge(row)
    session.rollback()


def gives_connection_back(route: Callable[..., Any]) -> Callable[..., Any]:
    """For a plain ``def`` route that uses ``session``: give its connection
    back when it returns.

    FastAPI takes another worker thread to build such a route's response. If
    the connection were still held, and every thread waited for one, neither
    would ever come. Return plain values, not rows: a row would be read again.
    """

    @functools.wraps(route)
    def run(*args: Any, session: Session, **kwargs: Any) -> Any:
        try:
            return route(*args, session=session, **kwargs)
        finally:
            release_connection(session)

    return run
