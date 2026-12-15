"""Statements shared between PostgreSQL and the legacy SQLite workspace."""

from sqlalchemy import String, func, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import GenericFunction

__all__ = ["insert", "inserted_count", "serial_write", "least", "greatest", "json_items", "web_domain_value", "web_server_value"]


def serial_write(conn):
    if conn.dialect.name == "postgresql":
        # The import worker allocates packet IDs in batches, and destructive jobs
        # validate their snapshots before writing. Serialize both with other writers.
        conn.exec_driver_sql("SELECT pg_advisory_xact_lock(572338731950782110)")
    else:
        conn.exec_driver_sql("BEGIN IMMEDIATE")


def inserted_count(conn, statement):
    if conn.dialect.name == "postgresql":
        changed = statement.returning(literal(1).label("inserted")).cte("inserted_rows")
        return conn.scalar(select(func.count()).select_from(changed))
    result = conn.execute(statement)
    return result.rowcount if result.rowcount >= 0 else conn.scalar(select(func.changes()))


class least(GenericFunction):
    inherit_cache = True


class greatest(GenericFunction):
    inherit_cache = True


@compiles(least, "sqlite")
def _sqlite_min(element, compiler, **kwargs):
    return "min" + compiler.process(element.clause_expr, **kwargs)


@compiles(greatest, "sqlite")
def _sqlite_max(element, compiler, **kwargs):
    return "max" + compiler.process(element.clause_expr, **kwargs)


class json_items(GenericFunction):
    inherit_cache = True


@compiles(json_items, "sqlite")
def _sqlite_json_items(element, compiler, **kwargs):
    return "json_each" + compiler.process(element.clause_expr, **kwargs)


@compiles(json_items, "postgresql")
def _postgres_json_items(element, compiler, **kwargs):
    value, = element.clauses
    return f"json_array_elements_text(CAST({compiler.process(value, **kwargs)} AS JSON))"


class web_domain_value(GenericFunction):
    type = String()
    inherit_cache = True


class web_server_value(GenericFunction):
    type = String()
    inherit_cache = True


@compiles(web_domain_value, "sqlite")
def _sqlite_web_domain(element, compiler, **kwargs):
    _, *values = element.clauses
    return "wire_web_domain(" + ", ".join(compiler.process(value, **kwargs) for value in values) + ")"


@compiles(web_server_value, "sqlite")
def _sqlite_web_server(element, compiler, **kwargs):
    _, *values = element.clauses
    return "wire_web_server(" + ", ".join(compiler.process(value, **kwargs) for value in values) + ")"


@compiles(web_domain_value, "postgresql")
@compiles(web_server_value, "postgresql")
def _postgres_stored_web_value(element, compiler, **kwargs):
    stored, *_ = element.clauses
    return compiler.process(stored, **kwargs)
