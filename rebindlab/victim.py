"""The "victim": a small local HTTP service with switchable defenses.

It binds to 127.0.0.1 only. It stands in for the kind of service people run on
localhost and assume is private: a dev server, a local admin page, a device API.
"""

import hmac
import json
import threading
from collections import namedtuple
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import LOOPBACK, require_loopback

DEFAULT_PORT = 8081
ALLOWED_HOSTNAMES = ("127.0.0.1", "localhost")
SECRET_BODY = {"note": "private data held by the lab victim service", "secret": "lab-demo-secret-1234"}

Decision = namedtuple("Decision", "allowed status reason")


class Defenses:
    """Which protections the victim applies. Both are off by default."""

    def __init__(self, host_check=False, token=None):
        self.host_check = host_check
        self.token = token

    def describe(self):
        parts = []
        if self.host_check:
            parts.append("Host header allowlist")
        if self.token:
            parts.append("auth token")
        return " + ".join(parts) or "none"


def parse_host(value):
    """Split a Host header into (hostname, port). port is None when absent. Returns None if invalid."""
    text = (value or "").strip().lower()
    if not text:
        return None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        host, rest = text[:end + 1], text[end + 1:]
        if rest and not rest.startswith(":"):
            return None
        port_text = rest[1:]
    elif ":" in text:
        host, port_text = text.rsplit(":", 1)
    else:
        host, port_text = text, ""
    if not host:
        return None
    if port_text == "":
        return host, None
    if not port_text.isdigit() or not 0 < int(port_text) < 65536:
        return None
    return host, int(port_text)


def check_host(host_header, server_port):
    """Allow only the names a legitimate local client uses, on the port we listen on."""
    if not (host_header or "").strip():
        return Decision(False, 400, "missing Host header")
    parsed = parse_host(host_header)
    if parsed is None:
        return Decision(False, 400, "unreadable Host header %r" % host_header)
    hostname, port = parsed
    if hostname not in ALLOWED_HOSTNAMES:
        return Decision(False, 403, "Host %r is not in the allowlist" % hostname)
    if (port if port is not None else 80) != server_port:
        return Decision(False, 403, "Host port %s does not match %d" % (port, server_port))
    return Decision(True, 200, "host ok")


def check_token(auth_header, token):
    """Require 'Authorization: Bearer <token>', compared in constant time."""
    prefix = "bearer "
    given = (auth_header or "").strip()
    if not given.lower().startswith(prefix):
        return Decision(False, 401, "missing bearer token")
    if not hmac.compare_digest(given[len(prefix):].strip().encode("utf-8"), token.encode("utf-8")):
        return Decision(False, 401, "wrong token")
    return Decision(True, 200, "token ok")


def check_request(host_header, auth_header, defenses, server_port):
    """Apply the enabled defenses. The Host check runs first."""
    if defenses.host_check:
        decision = check_host(host_header, server_port)
        if not decision.allowed:
            return decision
    if defenses.token:
        decision = check_token(auth_header, defenses.token)
        if not decision.allowed:
            return decision
    return Decision(True, 200, "allowed")


class VictimHandler(BaseHTTPRequestHandler):
    server_version = "LabVictim/1.0"

    def _send(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        server = self.server
        host = self.headers.get("Host")
        decision = check_request(host, self.headers.get("Authorization"), server.defenses, server.server_port)
        server.log.append((self.path, host, decision.status, decision.reason))
        if not decision.allowed:
            self._send(decision.status, {"error": decision.reason})
        elif self.path == "/secret":
            self._send(200, SECRET_BODY)
        elif self.path == "/":
            self._send(200, {"service": "lab victim", "defenses": server.defenses.describe()})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        pass  # the lab keeps its own log list


class VictimServer:
    """The victim HTTP service running in a background thread."""

    def __init__(self, port=DEFAULT_PORT, host=LOOPBACK, defenses=None):
        self.host = require_loopback(host)
        self._httpd = ThreadingHTTPServer((self.host, port), VictimHandler)
        self._httpd.daemon_threads = True
        self._httpd.defenses = defenses or Defenses()
        self._httpd.log = []
        self.port = self._httpd.server_port
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    @property
    def defenses(self):
        return self._httpd.defenses

    @defenses.setter
    def defenses(self, value):
        self._httpd.defenses = value

    @property
    def log(self):
        return self._httpd.log

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2)

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
