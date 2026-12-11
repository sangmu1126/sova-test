import pytest

from sova.adapters.ai_text_routes import LlamaCppTextRoute, VLLMTextRoute
from sova.domain.contracts import ContractError


def route(kind, origin, network_address):
    return kind(origin, "test-model", "/test/model-ca.pem", "a" * 64,
                "/test/model-token", 16, network_address)


@pytest.mark.parametrize("kind", [VLLMTextRoute, LlamaCppTextRoute])
@pytest.mark.parametrize("origin,address,expected", [
    ("https://localhost", None, "127.0.0.1"),
    ("https://localhost", "::1", "::1"),
    ("https://127.0.0.1", None, "127.0.0.1"),
    ("https://[fd11::2]:8443", None, "fd11::2"),
    ("https://inference.example", "192.168.5.5", "192.168.5.5"),
    ("https://inference.example", "100.100.2.4", "100.100.2.4"),
])
def test_local_model_keeps_only_the_registered_address(kind, origin, address, expected):
    assert route(kind, origin, address).network_address == expected


@pytest.mark.parametrize("origin,address", [
    ("https://inference.example", None),
    ("https://inference.example", "inference.example"),
    ("https://inference.example", "8.8.8.8"),
    ("https://8.8.8.8", None),
    ("https://169.254.169.254", None),
    ("https://[fe80::1]", None),
    ("https://0.0.0.0", None),
    ("https://127.0.0.1", "127.0.0.2"),
    ("https://localhost", "10.0.0.2"),
])
def test_local_model_refuses_unpinned_public_link_local_or_redirected_address(origin, address):
    with pytest.raises(ContractError):
        route(VLLMTextRoute, origin, address)
