"""The migrations on Postgres 18: they create exactly the mapped schema, they go down and up again, 0004 keeps the rows
that are there, and the rules refuse an approved row without an answer, a partial answer, another principal's wait, a
push subscription of the wrong shape, a negative cursor and a dead letter for no event."""

import uuid
from collections.abc import Iterator, Mapping
from types import MappingProxyType
from typing import Any

import psycopg
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from psycopg import errors
from sqlalchemy import create_engine

from tests.approvals.store.postgres import postgres_dsn
from tool_approvals.approvals.infra.store.engine import connect_kwargs
from tool_approvals.approvals.infra.store.migrate import HEAD, alembic_config, migrate
from tool_approvals.approvals.infra.store.tables import metadata

FINGERPRINT = b"\x01" * 32
REQUIREMENT = '{"v": 1}'


def test_the_migrations_create_exactly_the_mapped_schema(dsn: str) -> None:
    engine = create_engine("postgresql+psycopg://", creator=lambda: psycopg.connect(dsn, **connect_kwargs(dsn)))
    try:
        with engine.connect() as connection:
            assert compare_metadata(MigrationContext.configure(connection), metadata) == []
    finally:
        engine.dispose()


async def test_migrate_upgrades_an_empty_database_and_is_idempotent() -> None:
    name = f"fresh_{uuid.uuid4().hex}"
    with psycopg.connect(postgres_dsn(), autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {name}")
    fresh = psycopg.conninfo.make_conninfo(postgres_dsn(), dbname=name)
    await migrate(fresh)
    await migrate(fresh)
    with psycopg.connect(fresh) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchall() == [("0004_other_params",)]
        tables = connection.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1")
        assert [row[0] for row in tables] == [
            "alembic_version",
            "approval_events",
            "approvals",
            "channel_cursors",
            "dead_letters",
            "push_subscriptions",
            "waits",
        ]


def _columns(connection: psycopg.Connection[Any]) -> list[str]:
    found = connection.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'approvals' ORDER BY 1"
    )
    return [row[0] for row in found]


async def test_answered_at_goes_down_and_up_again() -> None:
    name = f"round_{uuid.uuid4().hex}"
    with psycopg.connect(postgres_dsn(), autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {name}")
    fresh = psycopg.conninfo.make_conninfo(postgres_dsn(), dbname=name)
    await migrate(fresh)
    engine = create_engine("postgresql+psycopg://", creator=lambda: psycopg.connect(fresh, **connect_kwargs(fresh)))
    try:
        with engine.begin() as connection:
            command.downgrade(alembic_config(connection), "0001_initial")
        with psycopg.connect(fresh) as connection:
            assert "answered_at" not in _columns(connection)
            assert connection.execute("SELECT version_num FROM alembic_version").fetchall() == [("0001_initial",)]
        with engine.begin() as connection:
            command.upgrade(alembic_config(connection), HEAD)
            assert compare_metadata(MigrationContext.configure(connection), metadata) == []
        with psycopg.connect(fresh) as connection:
            assert "answered_at" in _columns(connection)
    finally:
        engine.dispose()


async def test_other_params_come_to_a_populated_table_empty() -> None:
    """0004 on a table with rows, and an insert by a replica that does not know the column yet: both empty."""
    name = f"populated_{uuid.uuid4().hex}"
    with psycopg.connect(postgres_dsn(), autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {name}")
    fresh = psycopg.conninfo.make_conninfo(postgres_dsn(), dbname=name)
    engine = create_engine("postgresql+psycopg://", creator=lambda: psycopg.connect(fresh, **connect_kwargs(fresh)))
    try:
        with engine.begin() as connection:
            command.upgrade(alembic_config(connection), "0003_delivery")
        with psycopg.connect(fresh, autocommit=True) as sql:
            assert "other_params_json" not in _columns(sql)
            _insert(sql)
        await migrate(fresh)
        with psycopg.connect(fresh, autocommit=True) as sql:
            _insert(sql, "t2")
            rows = sql.execute("SELECT ticket, other_params_json FROM approvals ORDER BY ticket").fetchall()
            assert rows == [("t1", b""), ("t2", b"")]
        with engine.begin() as connection:
            command.downgrade(alembic_config(connection), "0003_delivery")
        with psycopg.connect(fresh) as sql:
            assert "other_params_json" not in _columns(sql)
    finally:
        engine.dispose()


@pytest.fixture
def sql(dsn: str) -> Iterator[psycopg.Connection[Any]]:
    with psycopg.connect(dsn, autocommit=True) as connection:
        yield connection


def _insert(
    sql: psycopg.Connection[Any], ticket: str = "t1", columns: Mapping[str, object] = MappingProxyType({})
) -> None:
    row: dict[str, object] = {
        "ticket": ticket,
        "principal": "agent-1",
        "server": "files",
        "tool": "delete",
        "arguments_json": b"{}",
        "fingerprint": FINGERPRINT if ticket == "t1" else b"\x02" * 32,
        "requirement_name": "human",
        "requirement": REQUIREMENT,
        "state": "waiting",
        "answer_deadline": "2026-01-01T13:00:00Z",
        "version": 1,
        "created_at": "2026-01-01T12:00:00Z",
        "created_by": "test",
        "updated_at": "2026-01-01T12:00:00Z",
        "updated_by": "test",
        **columns,
    }
    names = ", ".join(row)
    values = ", ".join(f"%({name})s" for name in row)
    insert = f"INSERT INTO approvals ({names}) VALUES ({values})"  # noqa: S608 (the test's own column names)
    sql.execute(insert, row)


ANSWER: dict[str, object] = {
    "answer_verdict": "approve",
    "answer_digest": b"\x03" * 32,
    "answer_approver": "subject-1",
    "answer_group_claim": "groups",
    "answer_group_value": "approvers",
    "answer_surface": "desk",
    "answer_assurance": "passkey",
    "answer_sign_in_moment": "2026-01-01T12:00:00Z",
}
APPROVED: dict[str, object] = {"state": "approved", "use_deadline": "2026-01-01T12:10:00Z"}


def test_the_rows_the_schema_takes(sql: psycopg.Connection[Any]) -> None:
    _insert(sql)
    _insert(sql, "t2", APPROVED | ANSWER)  # a yes stored before 0002: no answered_at
    due = sql.execute(
        "SELECT ticket, next_due_at = answer_deadline, next_due_at = use_deadline FROM approvals ORDER BY ticket"
    ).fetchall()
    assert due == [("t1", True, None), ("t2", False, True)]  # the generated due column follows the state


def test_an_approved_row_needs_its_answer(sql: psycopg.Connection[Any]) -> None:
    with pytest.raises(errors.CheckViolation):
        _insert(sql, columns=APPROVED)


def test_an_approved_row_needs_a_yes(sql: psycopg.Connection[Any]) -> None:
    with pytest.raises(errors.CheckViolation):
        _insert(sql, columns=APPROVED | ANSWER | {"answer_verdict": "refuse"})


@pytest.mark.parametrize("missing", ["answer_digest", "answer_approver", "answer_surface", "answer_assurance"])
def test_a_partial_answer_is_refused(sql: psycopg.Connection[Any], missing: str) -> None:
    with pytest.raises(errors.CheckViolation):
        _insert(sql, columns=APPROVED | ANSWER | {missing: None})


def test_a_wait_is_only_ever_the_owners(sql: psycopg.Connection[Any]) -> None:
    _insert(sql)
    wait = "INSERT INTO waits VALUES (%s, 't1', %s, NULL, now(), 'test', now(), 'test')"
    sql.execute(wait, (b"\x04" * 32, "agent-1"))
    with pytest.raises(errors.ForeignKeyViolation):
        sql.execute(wait, (b"\x05" * 32, "agent-2"))


def test_one_live_wait_per_principal_and_ticket(sql: psycopg.Connection[Any]) -> None:
    _insert(sql)
    wait = "INSERT INTO waits VALUES (%s, 't1', 'agent-1', NULL, now(), 'test', now(), 'test')"
    sql.execute(wait, (b"\x04" * 32,))
    with pytest.raises(errors.UniqueViolation):
        sql.execute(wait, (b"\x05" * 32,))


_SUBSCRIPTION: dict[str, object] = {
    "endpoint_hash": b"\x05" * 32,
    "endpoint": "https://push.example.com/a",
    "p256dh": b"\x04" + b"k" * 64,
    "auth": b"a" * 16,
    "approver": "subject-1",
    "approver_groups": '[{"claim": "groups", "value": "approvers"}]',
    "created_at": "2026-01-01T12:00:00Z",
    "created_by": "test",
    "updated_at": "2026-01-01T12:00:00Z",
    "updated_by": "test",
}


def _insert_subscription(sql: psycopg.Connection[Any], columns: Mapping[str, object]) -> None:
    row = {**_SUBSCRIPTION, **columns}
    names = ", ".join(row)
    values = ", ".join(f"%({name})s" for name in row)
    sql.execute(f"INSERT INTO push_subscriptions ({names}) VALUES ({values})", row)  # noqa: S608 (the test's own)


def test_a_well_formed_push_subscription_is_taken(sql: psycopg.Connection[Any]) -> None:
    _insert_subscription(sql, {})


@pytest.mark.parametrize(
    "columns",
    [
        {"endpoint_hash": b"\x05" * 31},
        {"p256dh": b"\x04" * 64},
        {"auth": b"a" * 15},
        {"endpoint": "https://push.example.com/" + "a" * 2048},
    ],
    ids=["endpoint_hash", "p256dh", "auth", "endpoint"],
)
def test_a_push_subscription_of_the_wrong_shape_is_refused(
    sql: psycopg.Connection[Any], columns: Mapping[str, object]
) -> None:
    with pytest.raises(errors.CheckViolation):
        _insert_subscription(sql, columns)


def test_a_cursor_never_holds_a_negative_event_id(sql: psycopg.Connection[Any]) -> None:
    with pytest.raises(errors.CheckViolation):
        sql.execute(
            "INSERT INTO channel_cursors (channel, last_event_id, created_at, created_by, updated_at, updated_by) "
            "VALUES ('hooks', -1, now(), 'test', now(), 'test')"
        )


def test_a_dead_letter_names_an_existing_event(sql: psycopg.Connection[Any]) -> None:
    with pytest.raises(errors.ForeignKeyViolation):
        sql.execute(
            "INSERT INTO dead_letters (channel, event_id, reason, created_at, created_by, updated_at, updated_by) "
            "VALUES ('hooks', 999999999, 'http 400', now(), 'test', now(), 'test')"
        )
