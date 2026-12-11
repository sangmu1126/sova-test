"""Exercise platform role retirement on an explicitly owned PostgreSQL server."""

from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from platform_exit_support import retain_postgres_session, revoke_postgres
from sova.adapters.platform_lockout import postgres_role, postgres_sessions

pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls]


def test_platform_sessions_remain_after_nologin_and_close_after_targeted_retirement(
    postgres_database, business, request
):
    dsn, customer_role = postgres_database
    database = business["names"]["tgt"]
    platform_role = "sova_platform_" + uuid4().hex
    with psycopg.connect(dsn, autocommit=True) as admin:
        control_database, = admin.execute("SELECT current_database()").fetchone()
        assert control_database != database
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT").format(sql.Identifier(platform_role)))
        admin.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database),
                                                                          sql.Identifier(platform_role)))
    old = retain_postgres_session(request, dsn, database, platform_role)
    outside = retain_postgres_session(request, dsn, control_database, platform_role)
    customer = retain_postgres_session(request, dsn, database, customer_role)
    with psycopg.connect(dsn, autocommit=True) as admin:
        assert admin.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=%s", (old.info.backend_pid,)).fetchone() == (True,)
        admin.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(platform_role)))
    assert postgres_role(lambda: psycopg.connect(dsn, user=platform_role))[0] is True
    assert old.execute("SELECT 1").fetchone() == (1,)

    def audit():
        return psycopg.connect(dsn, dbname=database)

    assert postgres_sessions(audit, database=database, role=platform_role) == (
        False, {"surface": "postgresql-sessions", "outcome": "still_connected", "remaining_sessions": 1},
    )
    assert postgres_sessions(audit, database="different-target", role=platform_role)[0] is None
    revoke_postgres(dsn, database, platform_role)
    assert postgres_sessions(audit, database=database, role=platform_role)[0] is True
    with pytest.raises(psycopg.OperationalError):
        old.execute("SELECT 1")
    assert outside.execute("SELECT 1").fetchone() == (1,)
    assert customer.execute("SELECT 1").fetchone() == (1,)
