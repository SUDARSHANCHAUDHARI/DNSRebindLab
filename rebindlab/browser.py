"""A very small stand-in for a browser, used by the scripted demo.

It does the two things that matter for rebinding: it asks DNS for a name and
honors the TTL, and it sends the name in the Host header of its HTTP request.
It only ever connects to 127.0.0.1.
"""

import http.client
import socket
import time
from collections import namedtuple
from urllib.parse import urlsplit

from . import LOOPBACK, require_loopback
from . import dnsmsg

Response = namedtuple("Response", "status body ip")


class Refused(RuntimeError):
    """The lab will not connect to this address."""


def is_ipv4_literal(text):
    try:
        socket.inet_aton(text)
        return text.count(".") == 3
    except OSError:
        return False


class SimBrowser:
    def __init__(self, dns_addr, timeout=2.0):
        self.dns_host, self.dns_port = require_loopback(dns_addr[0]), dns_addr[1]
        self.timeout = timeout
        self._cache = {}  # name -> (ip, ttl, expires_at)

    def _query(self, name):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.sendto(dnsmsg.build_query(name), (self.dns_host, self.dns_port))
            reply = dnsmsg.parse_response(sock.recvfrom(512)[0])
        finally:
            sock.close()
        for answer in reply["answers"]:
            if answer["ip"]:
                return answer["ip"], answer["ttl"]
        raise Refused("DNS gave no address for %s (rcode %d)" % (name, reply["rcode"]))

    def resolve(self, name):
        """Return (ip, ttl). A cached answer is used until its TTL runs out. TTL 0 is never cached."""
        if is_ipv4_literal(name):
            return name, 0
        cached = self._cache.get(name)
        if cached and time.monotonic() < cached[2]:
            return cached[0], cached[1]
        ip, ttl = self._query(name)
        if ttl > 0:
            self._cache[name] = (ip, ttl, time.monotonic() + ttl)
        return ip, ttl

    def wait_for_expiry(self, name):
        """Sleep until the cached answer for name has expired. Returns the seconds waited."""
        cached = self._cache.get(name)
        if not cached:
            return 0.0
        wait = max(0.0, cached[2] - time.monotonic()) + 0.05
        time.sleep(wait)
        return wait

    def fetch(self, url, headers=None):
        """GET url over plain HTTP. Resolves the host, connects to the address, sends the name as Host."""
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.hostname:
            raise Refused("only plain http URLs are supported")
        port = parts.port or 80
        ip, _ttl = self.resolve(parts.hostname)
        if ip != LOOPBACK:
            raise Refused("the lab only connects to %s, not %s" % (LOOPBACK, ip))
        conn = http.client.HTTPConnection(ip, port, timeout=self.timeout)
        try:
            conn.putrequest("GET", parts.path or "/", skip_host=True)
            conn.putheader("Host", parts.netloc)
            for key, value in (headers or {}).items():
                conn.putheader(key, value)
            conn.endheaders()
            response = conn.getresponse()
            return Response(response.status, response.read().decode("utf-8", errors="replace"), ip)
        finally:
            conn.close()
