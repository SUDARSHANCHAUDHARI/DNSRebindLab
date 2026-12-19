"""Minimal DNS message encode and decode (RFC 1035), enough for A queries.

Hand written on purpose so the lab shows exactly what goes over the wire.
"""

import random
import socket
import struct

TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1

RCODE_OK = 0
RCODE_FORMERR = 1
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4

FLAG_QR = 0x8000
FLAG_AA = 0x0400
FLAG_RD = 0x0100
FLAG_RA = 0x0080

MAX_LABEL = 63
MAX_NAME = 255
MAX_POINTER_HOPS = 10
HEADER = struct.Struct("!HHHHHH")


class DNSError(ValueError):
    """The packet is malformed or unsupported."""


def encode_name(name):
    """Turn 'a.b.test' into length-prefixed labels ending in a zero byte."""
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii")
        if not raw:
            raise DNSError("empty label in %r" % name)
        if len(raw) > MAX_LABEL:
            raise DNSError("label longer than %d bytes" % MAX_LABEL)
        out.append(len(raw))
        out += raw
    out.append(0)
    if len(out) > MAX_NAME:
        raise DNSError("name longer than %d bytes" % MAX_NAME)
    return bytes(out)


def decode_name(data, offset):
    """Read a name at offset. Returns (name, offset after the name). Follows compression pointers."""
    labels = []
    hops = 0
    end = None
    total = 0
    while True:
        if offset >= len(data):
            raise DNSError("name runs past the end of the packet")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DNSError("truncated compression pointer")
            if end is None:
                end = offset + 2
            hops += 1
            if hops > MAX_POINTER_HOPS:
                raise DNSError("too many compression pointers")
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        if length & 0xC0:
            raise DNSError("unsupported label type")
        offset += 1
        if length == 0:
            break
        if offset + length > len(data):
            raise DNSError("label runs past the end of the packet")
        total += length + 1
        if total > MAX_NAME:
            raise DNSError("name too long")
        raw = data[offset:offset + length]
        if any(byte > 0x7F or byte == 0x2E for byte in raw):
            raise DNSError("label has a non-ASCII byte or a dot")
        labels.append(raw.decode("ascii"))
        offset += length
    return ".".join(labels), (end if end is not None else offset)


def build_query(name, qtype=TYPE_A, qid=None):
    """Build a standard recursive-desired query for one name."""
    if qid is None:
        qid = random.randint(0, 0xFFFF)
    return HEADER.pack(qid, FLAG_RD, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)


def parse_query(data):
    """Parse a query. Returns {'id', 'flags', 'questions': [(name, qtype, qclass)]}."""
    if len(data) < HEADER.size:
        raise DNSError("packet shorter than the 12 byte header")
    qid, flags, qdcount, _an, _ns, _ar = HEADER.unpack_from(data, 0)
    if flags & FLAG_QR:
        raise DNSError("this is a response, not a query")
    if qdcount < 1 or qdcount > 8:
        raise DNSError("unexpected question count %d" % qdcount)
    offset = HEADER.size
    questions = []
    for _ in range(qdcount):
        name, offset = decode_name(data, offset)
        if offset + 4 > len(data):
            raise DNSError("question is cut short")
        qtype, qclass = struct.unpack_from("!HH", data, offset)
        offset += 4
        questions.append((name, qtype, qclass))
    return {"id": qid, "flags": flags, "questions": questions}


def build_response(query, answers=(), rcode=RCODE_OK):
    """Build a response to a parsed query.

    answers is a list of (ipv4_text, ttl). Each one is an A record for the first question.
    """
    name, qtype, qclass = query["questions"][0]
    flags = FLAG_QR | FLAG_AA | FLAG_RA | (query["flags"] & FLAG_RD) | (rcode & 0xF)
    out = bytearray(HEADER.pack(query["id"], flags, 1, len(answers), 0, 0))
    out += encode_name(name) + struct.pack("!HH", qtype, qclass)
    for ip, ttl in answers:
        out += b"\xc0\x0c"  # pointer back to the question name at offset 12
        out += struct.pack("!HHIH", TYPE_A, CLASS_IN, ttl, 4) + socket.inet_aton(ip)
    return bytes(out)


def parse_response(data):
    """Parse a response. Returns {'id', 'rcode', 'answers': [{'name','type','ttl','ip'}]}."""
    if len(data) < HEADER.size:
        raise DNSError("packet shorter than the 12 byte header")
    qid, flags, qdcount, ancount, _ns, _ar = HEADER.unpack_from(data, 0)
    if not flags & FLAG_QR:
        raise DNSError("this is a query, not a response")
    offset = HEADER.size
    for _ in range(qdcount):
        _name, offset = decode_name(data, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        name, offset = decode_name(data, offset)
        if offset + 10 > len(data):
            raise DNSError("answer is cut short")
        rtype, _rclass, ttl, rdlength = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        if offset + rdlength > len(data):
            raise DNSError("answer data is cut short")
        ip = socket.inet_ntoa(data[offset:offset + 4]) if rtype == TYPE_A and rdlength == 4 else None
        offset += rdlength
        answers.append({"name": name, "type": rtype, "ttl": ttl, "ip": ip})
    return {"id": qid, "rcode": flags & 0xF, "answers": answers}
