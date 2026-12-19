import contextlib
import io
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import lab  # noqa: E402
from rebindlab import LAB_HOSTNAME  # noqa: E402
from rebindlab.browser import Refused, SimBrowser  # noqa: E402
from rebindlab.dnsserver import RebindDNSServer, RebindResponder  # noqa: E402
from rebindlab.victim import Defenses, VictimServer  # noqa: E402


class BrowserTests(unittest.TestCase):
    def test_zero_ttl_is_never_cached_and_positive_ttl_is(self):
        with RebindDNSServer(port=0) as dns:
            browser = SimBrowser(("127.0.0.1", dns.port))
            first = browser.resolve(LAB_HOSTNAME)
            self.assertEqual(first, ("192.0.2.10", 1))
            self.assertEqual(browser.resolve(LAB_HOSTNAME), first)  # served from cache, no second query
            self.assertEqual(len(dns.log), 1)
            browser.wait_for_expiry(LAB_HOSTNAME)
            self.assertEqual(browser.resolve(LAB_HOSTNAME), ("127.0.0.1", 0))
            self.assertEqual(browser.resolve(LAB_HOSTNAME), ("127.0.0.1", 0))
            self.assertEqual(len(dns.log), 3)

    def test_refuses_to_connect_outside_loopback(self):
        with RebindDNSServer(port=0) as dns:
            browser = SimBrowser(("127.0.0.1", dns.port))
            with self.assertRaises(Refused):
                browser.fetch("http://%s:9/" % LAB_HOSTNAME)  # first answer is 192.0.2.10
            with self.assertRaises(Refused):
                browser.fetch("http://203.0.113.5:80/")
            with self.assertRaises(Refused):
                browser.fetch("https://127.0.0.1/")

    def test_dns_address_must_be_loopback(self):
        with self.assertRaises(ValueError):
            SimBrowser(("8.8.8.8", 53))

    def test_unknown_name_is_refused(self):
        with RebindDNSServer(port=0) as dns:
            with self.assertRaises(Refused):
                SimBrowser(("127.0.0.1", dns.port)).fetch("http://example.com/")

    def test_fetch_sends_the_name_in_host(self):
        with VictimServer(port=0) as victim:
            browser = SimBrowser(("127.0.0.1", 9))
            browser.fetch("http://127.0.0.1:%d/" % victim.port)
            self.assertEqual(victim.log[0][1], "127.0.0.1:%d" % victim.port)


class DemoTests(unittest.TestCase):
    def test_demo_outcomes(self):
        lines = []
        results, ok = lab.run_demo(lines.append)
        self.assertTrue(ok, "\n".join(lines))
        by_title = {r["title"]: r for r in results}
        self.assertTrue(by_title["1. No defenses"]["leaked"])
        self.assertEqual(by_title["1. No defenses"]["status"], 200)
        self.assertFalse(by_title["2. Host header allowlist"]["leaked"])
        self.assertEqual(by_title["2. Host header allowlist"]["status"], 403)
        self.assertFalse(by_title["3. Auth token only"]["leaked"])
        self.assertEqual(by_title["3. Auth token only"]["status"], 401)
        for result in results:
            self.assertEqual(result["legit_status"], 200)  # defenses do not break normal local use
        self.assertTrue(any("ATTACK SUCCEEDED" in line for line in lines))
        self.assertTrue(any("ATTACK FAILED" in line for line in lines))


class SafetyTests(unittest.TestCase):
    def test_no_command_line_option_changes_the_bind_address(self):
        parser = lab.build_parser()
        for argv in (["dns", "--host", "0.0.0.0"], ["victim", "--bind", "0.0.0.0"], ["attacker", "--host", "0.0.0.0"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit, msg=argv):
                parser.parse_args(argv)

    def test_sources_never_bind_to_all_interfaces(self):
        for path in list((ROOT / "rebindlab").glob("*.py")) + [ROOT / "lab.py"]:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("0.0.0.0", text, path.name)
            self.assertNotIn("INADDR_ANY", text, path.name)

    def test_responder_never_answers_outside_the_lab_zone(self):
        self.assertEqual(RebindResponder().answer("example.org", 1)[1], [])


if __name__ == "__main__":
    unittest.main()
