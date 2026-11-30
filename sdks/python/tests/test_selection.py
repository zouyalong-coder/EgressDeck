import os
import ssl
import time
import unittest
from unittest.mock import patch

import httpx

from egressdeck import Client, Grant, Node


class NodeSelectionTests(unittest.TestCase):
    def setUp(self):
        self.pool = Client("https://pool.example.com")
        self.addCleanup(self.pool.close)
        self.east = Node("east", "east.example.com:1080", "socks5+tls", "cert")
        self.west = Node("west", "west.example.com:1080", "socks5+tls", "cert")

    def test_default_strategy_randomly_selects_from_ready_nodes(self):
        nodes = [self.east, self.west]
        with (
            patch.object(self.pool, "list_nodes", return_value=nodes),
            patch("random.choice", return_value=self.west) as choose,
        ):
            self.assertEqual(self.pool.select_node(), self.west)
        choose.assert_called_once_with(nodes)

    def test_round_robin_wraps_and_uses_the_latest_ready_nodes(self):
        north = Node("north", "north.example.com:1080", "socks5+tls", "cert")
        nodes = [self.west, north, self.east]
        env = {"EGRESSDECK_SERVER": "https://pool.example.com"}
        with (
            patch.dict(os.environ, env, clear=True),
            Client.from_env(strategy="round_robin") as pool,
            patch.object(pool, "list_nodes", return_value=nodes) as discover,
        ):
            self.assertEqual(
                [pool.select_node() for _ in range(4)],
                [self.east, north, self.west, self.east],
            )
            discover.return_value = [self.west, north]
            self.assertEqual(pool.select_node(), north)
            self.assertEqual(pool.select_node(), self.west)
        self.assertEqual(discover.call_count, 6)

    def test_empty_pool_reports_no_ready_nodes(self):
        with patch.object(self.pool, "list_nodes", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "no ready nodes"):
                self.pool.select_node()

    def test_one_env_token_authenticates_discovery_and_grants(self):
        requests = []

        def respond(request):
            requests.append((request.method, request.url.path))
            self.assertEqual(request.headers["Authorization"], "Bearer test-client-token")
            if request.url.path == "/v1/nodes":
                return httpx.Response(200, json=[vars(self.east)])
            return httpx.Response(
                200, json={"username": "user", "password": "pass", "expires_at": 123}
            )

        env = {
            "EGRESSDECK_SERVER": "https://pool.example.com",
            "EGRESSDECK_CLIENT_TOKEN": "test-client-token",
        }
        with (
            httpx.Client(
                base_url=env["EGRESSDECK_SERVER"], transport=httpx.MockTransport(respond)
            ) as management,
            patch.dict(os.environ, env, clear=True),
            patch("egressdeck.httpx.Client", return_value=management),
            Client.from_env() as pool,
        ):
            self.assertEqual(pool.list_nodes(), [self.east])
            self.assertEqual(pool.issue_grant("east"), Grant("user", "pass", 123))
        self.assertEqual(
            requests, [("GET", "/v1/nodes"), ("POST", "/v1/nodes/east/grants")]
        )

    def test_unknown_strategy_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown selection strategy"):
            Client("https://pool.example.com", strategy="invalid")

    def test_http_client_can_select_a_node_or_use_an_explicit_node(self):
        expires_at = int(time.time()) + 60
        west_grant = Grant("west-user", "pass", expires_at)
        east_grant = Grant("east-user", "pass", expires_at)
        with (
            patch.object(self.pool, "list_nodes", return_value=[self.west]) as discover,
            patch.object(self.pool, "issue_grant", return_value=west_grant) as issue,
            patch.object(ssl.SSLContext, "load_verify_locations"),
        ):
            with self.pool.http_client():
                issue.assert_called_once_with("west")
            with self.pool.http_client(self.east, grant=east_grant):
                pass
        discover.assert_called_once_with()
        issue.assert_called_once_with("west")

    def test_http_client_requires_explicit_node_for_existing_grant(self):
        grant = Grant("user", "pass", int(time.time()) + 60)
        with patch.object(self.pool, "list_nodes") as discover:
            with self.assertRaisesRegex(ValueError, "grant requires an explicit node"):
                self.pool.http_client(grant=grant)
        discover.assert_not_called()
