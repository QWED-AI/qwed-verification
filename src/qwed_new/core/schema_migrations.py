"""Column additions for tables that already exist (#484).

``SQLModel.metadata.create_all`` creates missing tables but never changes an
existing one, so a database made by an older release would lack the columns
added since. ``add_missing_columns`` adds them, nullable, with
``ALTER TABLE ... ADD COLUMN``. It only adds; it never drops, renames or
rewrites data, and it is a no-op once every column is there.
"""

import logging

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger(__name__)

# table -> [(column, SQL type)]. Only nullable columns belong here: rows that
# already exist get NULL, which every reader treats as "not recorded".
ADDED_COLUMNS: dict[str, list[tuple[str, str]]] = {
    "verificationlog": [
        ("api_key_id", "INTEGER"),
        ("verifier_version", "VARCHAR"),
        ("admission", "VARCHAR"),  # #307
        ("latency_ms", "INTEGER"),  # #528
        ("engine_versions", "VARCHAR"),  # #578
        ("proof_evidence", "TEXT"),  # #578
        ("proof_evidence_chars", "INTEGER"),  # #578
    ],
}


def _columns(engine: Engine, table: str) -> set[str]:
    return {column["name"] for column in inspect(engine).get_columns(table)}


def _add_column(engine: Engine, table: str, name: str, sql_type: str) -> bool:
    """Add one column in a transaction of its own; False if another process
    added it first.

    Two processes starting against the same database can both see a column
    missing; the second ALTER then fails, and is not an error when the
    column is there after it. Any other failure raises.
    """
    try:
        with engine.begin() as connection:
            # Names come from ADDED_COLUMNS above, never from input.
            connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {sql_type}"))
    except SQLAlchemyError:
        if name not in _columns(engine, table):
            raise
        return False
    return True


def add_missing_columns(engine: Engine) -> list[str]:
    """Add any listed column a table lacks; return the ones added as table.column."""
    tables = set(inspect(engine).get_table_names())
    added: list[str] = []
    for table, columns in ADDED_COLUMNS.items():
        if table not in tables:
            continue  # create_all makes it with every column
        present = _columns(engine, table)
        for name, sql_type in columns:
            if name not in present and _add_column(engine, table, name, sql_type):
                added.append(f"{table}.{name}")
    if added:
        logger.info("Added columns to existing tables: %s", ", ".join(added))
    return added
