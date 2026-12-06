"""PostgreSQL barriers acquired on the very sessions that dispatch mutations."""

from dataclasses import asdict
from hashlib import sha256

from sova.domain.contracts import ContractError, canonical_json


def _key(channel, resource):
    raw = canonical_json({"channel": channel, "resource": resource}).encode()
    return int.from_bytes(sha256(raw).digest()[:8], "big", signed=True)


def promotion_key(binding):
    return _key("physical-recovery-promotion-v1", binding.system_identifier)


def route_key(scope):
    return _key("physical-recovery-route-v1", asdict(scope))


def publisher_key(scope):
    return _key("physical-recovery-observer-v1", asdict(scope))


def try_barrier(connection, key, *, transaction=True):
    if type(key) is not int or not -(2**63) <= key < 2**63:
        raise ContractError("Invalid recovery barrier key")
    if transaction:
        return connection.execute("SELECT pg_catalog.pg_try_advisory_xact_lock(%s::bigint)", (key,)).fetchone() == (True,)
    return connection.execute("SELECT pg_catalog.pg_try_advisory_lock(%s::bigint)", (key,)).fetchone() == (True,)
