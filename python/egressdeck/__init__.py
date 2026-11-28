"""Discover EgressDeck nodes and send HTTP requests through a selected exit."""

from __future__ import annotations

import os
import re
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx
from httpx_socks import SyncProxyTransport
from python_socks import ProxyType

__all__ = ["Client", "Grant", "Node"]


@dataclass(frozen=True)
class Node:
    """A ready proxy node and its TLS certificate, as advertised by EgressDeck."""

    id: str
    address: str
    protocol: str
    certificate_pem: str = field(repr=False)


@dataclass(frozen=True)
class Grant:
    """SOCKS5 credentials reusable until the Unix timestamp in expires_at."""

    username: str = field(repr=False)
    password: str = field(repr=False)
    expires_at: int


def _https_context(ca: str | os.PathLike[str] | None) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if ca is not None:
        context.load_verify_locations(cafile=ca)
    return context


class Client:
    """Synchronous client for the HTTPS management API and SOCKS5-over-TLS exits."""

    def __init__(
        self,
        server: str,
        *,
        list_token: str | None = None,
        issue_token: str | None = None,
        ca: str | os.PathLike[str] | None = None,
        timeout: float = 8.0,
    ) -> None:
        origin = httpx.URL(server)
        if (
            origin.scheme != "https"
            or not origin.host
            or origin.userinfo
            or origin.raw_path != b"/"
            or origin.fragment
        ):
            raise ValueError("server must be an HTTPS origin")
        self._list_token = list_token
        self._issue_token = issue_token
        self._timeout = timeout
        self._management = httpx.Client(
            base_url=origin,
            verify=_https_context(ca),
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        )

    @classmethod
    def from_env(cls, *, timeout: float = 8.0) -> Client:
        """Use the same EGRESSDECK_* settings as the Rust CLI."""
        return cls(
            os.environ["EGRESSDECK_SERVER"],
            list_token=os.environ.get("EGRESSDECK_LIST_TOKEN"),
            issue_token=os.environ.get("EGRESSDECK_ISSUE_TOKEN"),
            ca=os.environ.get("EGRESSDECK_CA"),
            timeout=timeout,
        )

    def list_nodes(self) -> list[Node]:
        """Return ready nodes in the order provided by the management server."""
        if not self._list_token:
            raise ValueError("list_nodes requires a list token")
        response = self._management.get(
            "/v1/nodes", headers={"Authorization": f"Bearer {self._list_token}"}
        )
        return [
            Node(node["id"], node["address"], node["protocol"], node["certificate_pem"])
            for node in response.raise_for_status().json()
        ]

    def issue_grant(self, node_id: str) -> Grant:
        """Request a short-lived grant for the specified node."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", node_id):
            raise ValueError("invalid node ID")
        if not self._issue_token:
            raise ValueError("issue_grant requires an issue token")
        response = self._management.post(
            f"/v1/nodes/{node_id}/grants",
            headers={"Authorization": f"Bearer {self._issue_token}"},
        )
        grant = response.raise_for_status().json()
        return Grant(grant["username"], grant["password"], grant["expires_at"])

    def http_client(
        self,
        node: Node,
        *,
        grant: Grant | None = None,
        target_ca: str | os.PathLike[str] | None = None,
    ) -> httpx.Client:
        """Open an HTTPX client through this node, using one grant per client."""
        if node.protocol != "socks5+tls":
            raise ValueError("unsupported node protocol")
        endpoint = urlsplit(f"//{node.address}")
        host, port = endpoint.hostname, endpoint.port
        if (
            not host
            or not port
            or endpoint.netloc != node.address
            or endpoint.username is not None
        ):
            raise ValueError("node address must be a host and port")

        proxy_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        proxy_tls.load_verify_locations(cadata=node.certificate_pem)
        target_tls = _https_context(target_ca)
        if grant is None:
            grant = self.issue_grant(node.id)
        if grant.expires_at <= time.time():
            raise ValueError("proxy credentials have expired")

        transport = SyncProxyTransport(
            proxy_type=ProxyType.SOCKS5,
            proxy_host=host,
            proxy_port=port,
            username=grant.username,
            password=grant.password,
            rdns=True,
            proxy_ssl=proxy_tls,
            verify=target_tls,
            trust_env=False,
        )
        return httpx.Client(transport=transport, timeout=self._timeout, trust_env=False)

    def close(self) -> None:
        self._management.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
