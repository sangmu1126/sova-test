"""Bind a private HTTPS connection separately from its TLS server identity."""

from ipaddress import ip_address, ip_network

from sova.domain.contracts import ContractError


_NETWORKS = tuple(map(ip_network, (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7",
)))


def checked_private_address(hostname, selected):
    try:
        literal = ip_address(hostname)
    except ValueError:
        literal = None
    if selected is None and literal is not None:
        selected = str(literal)
    elif selected is None and hostname == "localhost":
        selected = "127.0.0.1"
    if type(selected) is not str or "%" in selected:
        raise ContractError("Registered private address required")
    try:
        address = ip_address(selected)
    except ValueError:
        raise ContractError("Registered private address required") from None
    if ((literal is not None and literal != address)
            or (hostname == "localhost" and not address.is_loopback)
            or not any(address in network for network in _NETWORKS)):
        raise ContractError("Address differs from the private network registration")
    return str(address)


def address_origin(origin, address):
    authority = f"[{address}]" if ":" in address else address
    if origin.port is not None:
        authority += f":{origin.port}"
    return f"https://{authority}"
