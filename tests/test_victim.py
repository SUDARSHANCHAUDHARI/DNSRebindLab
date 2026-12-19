import http.client
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rebindlab.victim import (Defenses, VictimServer, check_host, check_request,  # noqa: E402
                              check_token, parse_host)

PORT = 8081


class ParseHostTests(unittest.TestCase):
    def test_valid_forms(self):
        self.assertEqual(parse_host("127.0.0.1:8081"), ("127.0.0.1", 8081))
        self.assertEqual(parse_host("LocalHost"), ("localhost", None))
        self.assertEqual(parse_host("[::1]:80"), ("[::1]", 80))
        self.assertEqual(parse_host(" example.com:9 "), ("example.com", 9))

    def test_invalid_forms(self):
        for bad in (None, "", "  ", ":80", "host:abc", "host:0", "host:70000", "[::1", "[::1]x", "[::1]:x"):
            self.assertIsNone(parse_host(bad), repr(bad))

    def test_trailing_colon_means_no_port(self):
        self.assertEqual(parse_host("host:"), ("host", None))


class HostCheckTests(unittest.TestCase):
    def test_legitimate_local_hosts_pass(self):
        for host in ("127.0.0.1:8081", "localhost:8081", "LOCALHOST:8081"):
            self.assertTrue(check_host(host, PORT).allowed, host)

    def test_default_port_means_80(self):
        self.assertTrue(check_host("localhost", 80).allowed)
        self.assertFalse(check_host("localhost", PORT).allowed)

    def test_rebound_name_is_refused(self):
        decision = check_host("rebind.lab.test:8081", PORT)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, 403)

    def test_lookalike_names_are_refused(self):
        for host in ("127.0.0.1.evil.test:8081", "localhost.evil.test:8081", "evil-localhost:8081",
                     "127.0.0.2:8081", "0.0.0.0:8081", "[::1]:8081"):
            self.assertFalse(check_host(host, PORT).allowed, host)

    def test_wrong_port_is_refused(self):
        self.assertEqual(check_host("127.0.0.1:9999", PORT).status, 403)

    def test_missing_or_broken_host_is_400(self):
        for host in (None, "", "   ", "host:abc"):
            self.assertEqual(check_host(host, PORT).status, 400, repr(host))


class TokenTests(unittest.TestCase):
    def test_right_and_wrong(self):
        self.assertTrue(check_token("Bearer s3cret", "s3cret").allowed)
        self.assertTrue(check_token("bearer  s3cret ", "s3cret").allowed)
        for bad in (None, "", "s3cret", "Basic s3cret", "Bearer nope", "Bearer "):
            decision = check_token(bad, "s3cret")
            self.assertFalse(decision.allowed, repr(bad))
            self.assertEqual(decision.status, 401)


class CheckRequestTests(unittest.TestCase):
    def test_no_defenses_allows_everything(self):
        self.assertTrue(check_request("rebind.lab.test:8081", None, Defenses(), PORT).allowed)

    def test_host_check_only(self):
        defenses = Defenses(host_check=True)
        self.assertFalse(check_request("rebind.lab.test:8081", None, defenses, PORT).allowed)
        self.assertTrue(check_request("127.0.0.1:8081", None, defenses, PORT).allowed)

    def test_token_only_ignores_host(self):
        defenses = Defenses(token="t")
        self.assertFalse(check_request("127.0.0.1:8081", None, defenses, PORT).allowed)
        self.assertTrue(check_request("rebind.lab.test:8081", "Bearer t", defenses, PORT).allowed)

    def test_host_check_runs_before_token(self):
        defenses = Defenses(host_check=True, token="t")
        self.assertEqual(check_request("rebind.lab.test:8081", "Bearer t", defenses, PORT).status, 403)
        self.assertEqual(check_request("127.0.0.1:8081", None, defenses, PORT).status, 401)
        self.assertTrue(check_request("127.0.0.1:8081", "Bearer t", defenses, PORT).allowed)

    def test_describe(self):
        self.assertEqual(Defenses().describe(), "none")
        self.assertEqual(Defenses(host_check=True, token="t").describe(), "Host header allowlist + auth token")


class ServerTests(unittest.TestCase):
    def get(self, server, path, host=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=2)
        try:
            conn.putrequest("GET", path, skip_host=True)
            conn.putheader("Host", host or "127.0.0.1:%d" % server.port)
            for key, value in (headers or {}).items():
                conn.putheader(key, value)
            conn.endheaders()
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_binds_to_loopback_only(self):
        with VictimServer(port=0) as server:
            self.assertEqual(server._httpd.server_address[0], "127.0.0.1")
        with self.assertRaises(ValueError):
            VictimServer(port=0, host="0.0.0.0")

    def test_open_victim_leaks_to_any_host_name(self):
        with VictimServer(port=0) as server:
            status, body = self.get(server, "/secret", host="rebind.lab.test:%d" % server.port)
        self.assertEqual(status, 200)
        self.assertIn("secret", body)

    def test_host_check_blocks_the_rebound_name_but_not_local_use(self):
        with VictimServer(port=0, defenses=Defenses(host_check=True)) as server:
            blocked = self.get(server, "/secret", host="rebind.lab.test:%d" % server.port)
            allowed = self.get(server, "/secret")
        self.assertEqual(blocked[0], 403)
        self.assertNotIn("secret", blocked[1])
        self.assertEqual(allowed[0], 200)

    def test_token_and_runtime_toggle(self):
        with VictimServer(port=0) as server:
            self.assertEqual(self.get(server, "/secret")[0], 200)
            server.defenses = Defenses(token="tok")
            self.assertEqual(self.get(server, "/secret")[0], 401)
            self.assertEqual(self.get(server, "/secret", headers={"Authorization": "Bearer tok"})[0], 200)
            self.assertEqual([entry[2] for entry in server.log], [200, 401, 200])

    def test_unknown_path_is_404(self):
        with VictimServer(port=0) as server:
            self.assertEqual(self.get(server, "/nope")[0], 404)


if __name__ == "__main__":
    unittest.main()
