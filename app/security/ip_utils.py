import ipaddress
from typing import List, Tuple
from fastapi import Request


def _parse_trusted_proxies(trusted_proxies_str: str) -> Tuple[set, List[ipaddress._BaseNetwork]]:
    exact_hosts = set()
    networks: List[ipaddress._BaseNetwork] = []
    for entry in (trusted_proxies_str or "").split(","):
        item = entry.strip()
        if not item:
            continue
        if "/" in item:
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
                continue
            except ValueError:
                pass
        try:
            # Validate canonical IP or keep non-IP hostname (e.g. "testclient")
            ipaddress.ip_address(item)
            exact_hosts.add(item)
        except ValueError:
            exact_hosts.add(item)
    return exact_hosts, networks


def _is_trusted_host(host: str, exact_hosts: set, networks: List[ipaddress._BaseNetwork]) -> bool:
    if not host:
        return False
    if host in exact_hosts:
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip_obj in net for net in networks)


def resolve_client_ip(request: Request, trusted_proxies: str = "") -> str:
    """Resolve client IP safely by honoring X-Forwarded-For only from trusted proxies."""
    peer_host = request.client.host if (request.client and request.client.host) else "127.0.0.1"
    exact_hosts, networks = _parse_trusted_proxies(trusted_proxies)

    if not exact_hosts and not networks:
        return peer_host

    if not _is_trusted_host(peer_host, exact_hosts, networks):
        return peer_host

    xff = request.headers.get("x-forwarded-for", "")
    if not xff:
        return peer_host

    hops = [h.strip() for h in xff.split(",") if h.strip()]
    if not hops:
        return peer_host

    # Walk right-to-left and pick the rightmost untrusted hop to defeat client spoofing
    for hop in reversed(hops):
        if not _is_trusted_host(hop, exact_hosts, networks):
            return hop

    return hops[0]
