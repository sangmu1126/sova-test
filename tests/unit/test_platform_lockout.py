"""Platform lockout decisions without any service."""

from unittest.mock import Mock

from botocore.exceptions import ClientError
import psycopg
import pytest

from sova.adapters import platform_lockout as lockout
from sova.adapters.kubernetes.https import KubernetesRequestRefused
from sova.domain.contracts import ContractError


class Controls:
    def __init__(self, outcome):
        self.outcome = outcome

    def service(self, name):
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return {}


@pytest.mark.parametrize("outcome,expected", [
    (None, False), (KubernetesRequestRefused(401), True), (KubernetesRequestRefused(403), True),
    (KubernetesRequestRefused(500), None), (ContractError("transport"), None)])
def test_kubernetes_token(outcome, expected):
    controls = Controls(outcome)
    assert lockout.kubernetes_token(lambda: controls.service("x"))[0] is expected


@pytest.mark.parametrize("message,expected", [
    ('FATAL: role "sova_platform" is not permitted to log in', True),
    ('FATAL: role "sova_platform" does not exist', True),
    ("FATAL: password authentication failed for user", True),
    ('FATAL: database "orders" does not exist', None),
    ("connection refused", None)])
def test_postgres_role(message, expected):
    def connect():
        raise psycopg.OperationalError(message)
    assert lockout.postgres_role(connect)[0] is expected


class Http:
    def __init__(self, status, error):
        self.status = status
        self.error = error

    def post(self, url, data):
        if self.status is None:
            raise ConnectionError("unreachable")
        return Mock(status_code=self.status, json=Mock(return_value={"error": self.error}))


@pytest.mark.parametrize("status,error,expected", [(200, None, False), (401, "invalid_grant", True),
    (400, "unsupported_grant_type", None), (401, "invalid_client", None), (403, "access_denied", True),
    (503, None, None), (None, None, None)])
def test_oidc_admin(status, error, expected):
    assert lockout.oidc_admin(Http(status, error), "u", username="a", password="p")[0] is expected


@pytest.mark.parametrize("code,expected", [("AccessDenied", True), ("InvalidAccessKeyId", True),
    ("SignatureDoesNotMatch", None), ("SlowDown", None)])
def test_s3_account_requires_authorization_denial(code, expected):
    client = Mock()
    client.list_objects_v2.side_effect = ClientError({"Error": {"Code": code}}, "ListObjectsV2")
    assert lockout.s3_account(client, "target")[0] is expected


def test_complete_profile_required_and_one_undecided_lockout_withholds_the_pass():
    ok = lambda: (True, {})  # noqa: E731
    undecided = lambda: (None, {})  # noqa: E731
    credentials = dict.fromkeys(("kubernetes", "postgresql", "postgresql-sessions",
                                 "identity-provider", "object-storage"), ok)
    operations = dict.fromkeys(("deploy_with_rotated_secret", "new_connection_stores_data", "backup_and_restore",
                                "reset_a_users_password"), ok)
    assert lockout.platform_exit(credentials, operations)[0]
    assert not lockout.platform_exit(credentials | {"postgresql": undecided}, operations)[0]
    assert not lockout.platform_exit(credentials, operations | {"backup_and_restore": lambda: (False, {})})[0]
    with pytest.raises(ContractError):
        lockout.platform_exit({key: value for key, value in credentials.items() if key != "object-storage"}, operations)
    with pytest.raises(ContractError):
        lockout.platform_exit(credentials, {"deploy_with_rotated_secret": ok})


def test_customer_operations_wait_for_lockout_and_backup_includes_the_new_write():
    steps = []
    checks = ("kubernetes", "postgresql", "postgresql-sessions", "identity-provider", "object-storage")
    orders = ("deploy_with_rotated_secret", "new_connection_stores_data", "backup_and_restore", "reset_a_users_password")
    credentials = {name: Mock(return_value=(True, {})) for name in checks}

    def operation(name):
        steps.append(name)
        return True, {}

    operations = {name: lambda name=name: operation(name) for name in reversed(orders)}
    blocked = credentials | {"postgresql-sessions": lambda: (False, {})}
    assert not lockout.platform_exit(blocked, operations)[0] and steps == []
    credentials["postgresql"].side_effect = [(True, {}), (False, {})]
    passed, report = lockout.platform_exit(credentials, operations)
    assert tuple(steps) == orders
    assert not passed and report["platform_rechecked"]
