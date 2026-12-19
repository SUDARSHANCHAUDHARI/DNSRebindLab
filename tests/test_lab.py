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


class CliTests(unittest.TestCase):
    def test_bad_ports_are_argparse_errors(self):
        for port in ("-1", "65536", "99999", "abc"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                lab.build_parser().parse_args(["dns", "--port", port])
            self.assertEqual(cm.exception.code, 2, port)

    def test_valid_ports_are_accepted(self):
        for port in ("0", "5380", "65535"):
            self.assertEqual(lab.build_parser().parse_args(["victim", "--port", port]).port, int(port))

    def test_port_in_use_names_the_port_and_exits_1(self):
        import socket
        blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        blocker.bind(("127.0.0.1", 0))
        port = blocker.getsockname()[1]
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = lab.main(["dns", "--port", str(port)])
        finally:
            blocker.close()
        self.assertEqual(code, 1)
        self.assertIn("already in use", err.getvalue())
        self.assertIn("port %d on 127.0.0.1" % port, err.getvalue())

    def test_ctrl_c_during_a_command_exits_130(self):
        def interrupted(_args):
            raise KeyboardInterrupt
        original = lab.cmd_demo
        parser_args = ["demo"]
        err = io.StringIO()
        try:
            lab.cmd_demo = interrupted
            # build_parser binds cmd_demo at call time, so patching the module attribute is enough
            with contextlib.redirect_stderr(err):
                code = lab.main(parser_args)
        finally:
            lab.cmd_demo = original
        self.assertEqual(code, 130)
        self.assertIn("interrupted", err.getvalue())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as cm:
            lab.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn(lab.VERSION, out.getvalue())

    def test_demo_twice_in_a_row_gives_the_same_result(self):
        first, ok_first = lab.run_demo(out=lambda _line: None)
        second, ok_second = lab.run_demo(out=lambda _line: None)
        self.assertTrue(ok_first and ok_second)
        self.assertEqual([r["leaked"] for r in first], [r["leaked"] for r in second])


if __name__ == "__main__":
    unittest.main()
