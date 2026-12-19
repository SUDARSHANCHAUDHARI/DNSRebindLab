"""The rebinding DNS server: a tiny UDP responder bound to 127.0.0.1 only.

It never forwards a query and never contacts another host. For the lab name it
gives one address first and then 127.0.0.1 with a TTL of 0.
"""

import socket
import struct
import threading

from . import LAB_HOSTNAME, LOOPBACK, require_loopback
from . import dnsmsg

# 192.0.2.0/24 is TEST-NET-1, reserved for documentation. The lab never connects to it.
ATTACKER_IP = "192.0.2.10"
FIRST_TTL = 1
REBOUND_TTL = 0
DEFAULT_PORT = 5380


class RebindResponder:
    """Decides what to answer. Pure logic, no sockets, so it is easy to test."""

    def __init__(self, hostname=LAB_HOSTNAME, first_ip=ATTACKER_IP, first_answers=1):
        self.hostname = hostname.lower().rstrip(".")
        self.first_ip = first_ip
        self.first_answers = first_answers
        self._counts = {}
        self._lock = threading.Lock()

    def reset(self):
        with self._lock:
            self._counts.clear()

    def in_zone(self, name):
        name = name.lower().rstrip(".")
        return name == self.hostname or name.endswith("." + self.hostname)

    def answer(self, name, qtype):
        """Return (rcode, [(ip, ttl)]) for one question."""
        if not self.in_zone(name):
            return dnsmsg.RCODE_NXDOMAIN, []
        if qtype != dnsmsg.TYPE_A:
            return dnsmsg.RCODE_OK, []
        key = name.lower().rstrip(".")
        with self._lock:
            seen = self._counts.get(key, 0)
            self._counts[key] = seen + 1
        if seen < self.first_answers:
            return dnsmsg.RCODE_OK, [(self.first_ip, FIRST_TTL)]
        return dnsmsg.RCODE_OK, [(LOOPBACK, REBOUND_TTL)]

    def handle(self, packet):
        """Turn one request packet into a response packet, or None to stay silent."""
        try:
            query = dnsmsg.parse_query(packet)
        except dnsmsg.DNSError:
            return None
        name, qtype, qclass = query["questions"][0]
        if qclass != dnsmsg.CLASS_IN:
            return dnsmsg.build_response(query, rcode=dnsmsg.RCODE_NOTIMP)
        try:
            rcode, answers = self.answer(name, qtype)
            return dnsmsg.build_response(query, answers, rcode)
        except (dnsmsg.DNSError, UnicodeError, ValueError, struct.error):
            return None


class RebindDNSServer:
    """UDP server thread around a RebindResponder."""

    def __init__(self, port=DEFAULT_PORT, host=LOOPBACK, responder=None):
        self.host = require_loopback(host)
        self.responder = responder or RebindResponder()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.host, port))
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self.log = []

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                packet, addr = self._sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                response = self.responder.handle(packet)
                if response is not None:
                    self._sock.sendto(response, addr)
                    reply = dnsmsg.parse_response(response)
                    asked = dnsmsg.parse_query(packet)["questions"][0][0]
                    self.log.append((asked, reply["rcode"], [(a["ip"], a["ttl"]) for a in reply["answers"]]))
            except Exception:  # one bad packet must never stop the loop
                continue

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
