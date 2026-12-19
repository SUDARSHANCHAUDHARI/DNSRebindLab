#!/usr/bin/env python3
"""DNSRebindLab: a local-only lab for DNS rebinding and its defenses.

Everything binds to 127.0.0.1. There is no option to change that.

  python3 lab.py demo        scripted attack, with and without defenses
  python3 lab.py dns         run only the rebinding DNS server
  python3 lab.py victim      run only the victim service
  python3 lab.py attacker    serve the attacker explainer page
"""

import argparse
import functools
import http.server
import sys
import threading
from pathlib import Path

from rebindlab import LAB_HOSTNAME, LOOPBACK, require_loopback
from rebindlab import dnsserver, victim
from rebindlab.browser import Refused, SimBrowser
from rebindlab.dnsserver import RebindDNSServer
from rebindlab.victim import Defenses, VictimServer

ROOT = Path(__file__).resolve().parent
ATTACKER_PORT = 8082
DEMO_TOKEN = "lab-token-1234"

# (title, defenses, what a correct run looks like)
SCENARIOS = (
    ("1. No defenses", Defenses(), True),
    ("2. Host header allowlist", Defenses(host_check=True), False),
    ("3. Auth token only", Defenses(token=DEMO_TOKEN), False),
)


def run_scenario(title, defenses, out):
    """Run one attack against a fresh DNS server and victim. Returns a result dict."""
    with RebindDNSServer(port=0) as dns, VictimServer(port=0, defenses=defenses) as target:
        browser = SimBrowser((LOOPBACK, dns.port))
        url = "http://%s:%d/secret" % (LAB_HOSTNAME, target.port)
        out("")
        out("== %s  (victim defenses: %s)" % (title, defenses.describe()))
        out("  step 1  a user opens the attacker's page. The browser resolves %s." % LAB_HOSTNAME)
        ip, ttl = browser.resolve(LAB_HOSTNAME)
        out("          DNS answer: %s, TTL %d. This is the attacker's server (a documentation address)." % (ip, ttl))
        out("          The lab never contacts it. Pretend the attacker's script is now running in the page.")
        waited = browser.wait_for_expiry(LAB_HOSTNAME)
        out("  step 2  the cached answer expires (waited %.1fs)." % waited)
        out("  step 3  the script requests %s" % url)
        try:
            response = browser.fetch(url)
        except Refused as exc:
            out("          refused by the lab: %s" % exc)
            return {"title": title, "status": None, "leaked": False, "legit_status": None}
        again, again_ttl = browser.resolve(LAB_HOSTNAME)
        out("          DNS now answers %s, TTL %d, so the browser connects to the local victim." % (again, again_ttl))
        out("          Request carries  Host: %s:%d" % (LAB_HOSTNAME, target.port))
        leaked = response.status == 200 and "secret" in response.body
        out("          victim replied %d: %s" % (response.status, response.body))
        out("  result  ATTACK %s" % ("SUCCEEDED: the attacker's script can read the private data." if leaked
                                       else "FAILED: the victim refused the request."))
        legit_headers = {"Authorization": "Bearer %s" % defenses.token} if defenses.token else {}
        legit = browser.fetch("http://%s:%d/secret" % (LOOPBACK, target.port), legit_headers)
        out("  control a normal local request (Host: 127.0.0.1:%d%s) gets %d" % (
            target.port, ", with the token" if defenses.token else "", legit.status))
        return {"title": title, "status": response.status, "leaked": leaked, "legit_status": legit.status}


def run_demo(out=print):
    """Run every scenario. Returns (results, ok) where ok means each ended as expected."""
    results = []
    ok = True
    for title, defenses, expect_leak in SCENARIOS:
        result = run_scenario(title, defenses, out)
        results.append(result)
        ok = ok and result["leaked"] == expect_leak and result["legit_status"] == 200
    out("")
    out("== Summary")
    for result, (_title, _defenses, expect_leak) in zip(results, SCENARIOS):
        out("  %-28s attack %-9s (victim answered %s)" % (
            result["title"], "succeeded" if result["leaked"] else "blocked", result["status"]))
    out("  expected: succeeds with no defenses, blocked by the Host check and by the token")
    out("  demo %s" % ("OK" if ok else "UNEXPECTED RESULT"))
    return results, ok


def wait_forever():
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nstopped")


def cmd_demo(_args):
    _results, ok = run_demo()
    return 0 if ok else 1


def cmd_dns(args):
    with RebindDNSServer(port=args.port) as server:
        print("rebinding DNS server on %s:%d (UDP). Ctrl-C to stop." % (LOOPBACK, server.port))
        print("try:  dig +norecurse -p %d @%s %s   (run it twice)" % (server.port, LOOPBACK, LAB_HOSTNAME))
        print("1st answer %s TTL %d, then %s TTL %d" % (
            dnsserver.ATTACKER_IP, dnsserver.FIRST_TTL, LOOPBACK, dnsserver.REBOUND_TTL))
        wait_forever()
    return 0


def cmd_victim(args):
    defenses = Defenses(host_check=args.host_check, token=args.token)
    with VictimServer(port=args.port, defenses=defenses) as server:
        print("victim service on http://%s:%d/  defenses: %s. Ctrl-C to stop." % (LOOPBACK, server.port, defenses.describe()))
        print("private data at /secret")
        wait_forever()
    return 0


def cmd_attacker(args):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(ROOT / "attacker"))
    httpd = http.server.ThreadingHTTPServer((require_loopback(LOOPBACK), args.port), handler)
    print("attacker explainer page on http://%s:%d/ . Ctrl-C to stop." % (LOOPBACK, httpd.server_port))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="Local-only DNS rebinding lab. Binds to 127.0.0.1 only.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="scripted attack, without and with defenses").set_defaults(func=cmd_demo)
    dns = sub.add_parser("dns", help="run the rebinding DNS server")
    dns.add_argument("--port", type=int, default=dnsserver.DEFAULT_PORT)
    dns.set_defaults(func=cmd_dns)
    vic = sub.add_parser("victim", help="run the victim HTTP service")
    vic.add_argument("--port", type=int, default=victim.DEFAULT_PORT)
    vic.add_argument("--host-check", action="store_true", help="only accept Host: 127.0.0.1 or localhost")
    vic.add_argument("--token", help="require 'Authorization: Bearer <token>'")
    vic.set_defaults(func=cmd_victim)
    att = sub.add_parser("attacker", help="serve the attacker explainer page")
    att.add_argument("--port", type=int, default=ATTACKER_PORT)
    att.set_defaults(func=cmd_attacker)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
