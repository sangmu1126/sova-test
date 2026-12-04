"""The PostgreSQL offline-copy adapter against the provider-neutral conformance kit."""

from adapter_conformance import HandoffAdapterConformance
from adapter_conformance import apply, readback, SEQUENCES
from postgres_world import PostgresWorld
import pytest
from psycopg import sql

from sova.domain.contracts import ContractError, EffectStatus

pytestmark = pytest.mark.postgres


class TestPostgresOfflineCopyConformance(HandoffAdapterConformance):
    @pytest.fixture
    def world(self, business):
        return PostgresWorld(business)

    def test_activation_refuses_nologin_even_when_database_grants_exist(self, world):
        for action in SEQUENCES["offline-copy"]:
            if action == "commit_route":
                break
            apply(world.adapter(), action)
        with world.b["connect"](world.names["tgt"]) as conn:
            conn.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(world.b["app"])))
        assert readback(world.adapter(), "activate_target") == EffectStatus.UNKNOWN
        assert not world.can_write("target", "app")
        # An observer must never silently make a cluster-wide role LOGIN.
        with world.b["connect"](world.names["tgt"]) as conn:
            assert conn.execute("SELECT rolcanlogin FROM pg_roles WHERE rolname=%s",
                                (world.b["app"],)).fetchone() == (False,)


    @pytest.mark.parametrize("grant", [
        "GRANT UPDATE (amount) ON orders TO {}",
        "GRANT USAGE ON SEQUENCE order_number_seq TO {}",
        "GRANT CONNECT ON DATABASE {} TO {}",
    ])
    def test_activation_requires_current_source_fence(self, world, grant):
        self._run(world, "verify_final_state")
        adapter = world.adapter()
        role = sql.Identifier(world.b["batch"])
        args = (sql.Identifier(world.names["src"]), role) if "DATABASE" in grant else (role,)
        with world.b["connect"](world.names["src"]) as conn:
            conn.execute(sql.SQL(grant).format(*args))

        with pytest.raises(ContractError, match="Source write fence"):
            apply(adapter, "activate_target")
        assert not world.can_write("target", "app")
        assert world.route() == world.route_of("source")

    def test_route_change_requires_target_writer_still_ready(self, world):
        self._run(world, "activate_target")
        with world.b["connect"](world.names["tgt"]) as conn:
            conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(
                sql.Identifier(world.names["tgt"]), sql.Identifier(world.b["app"])))
        with pytest.raises(ContractError, match="Single writer"):
            apply(world.adapter(), "commit_route")
        assert world.route() == world.route_of("source")
