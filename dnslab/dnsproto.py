"""Minimal DNS wire-format helpers for an authoritative-only server.

Supports exactly what the lab.test master/slave setup needs:
- parsing standard queries (one question, compression-pointer tolerant),
  including an optional EDNS(0) OPT record advertising a UDP payload size;
- validating DNS name lengths (63-octet labels, 255-octet names);
- building A / SOA answers, NXDOMAIN / NODATA / SERVFAIL / REFUSED / FORMERR;
- truncating a UDP response that does not fit the client's advertised
  payload size (512 octets when no EDNS OPT is present) into a valid
  header + question response with the TC bit set.

No dependencies outside the standard library.
"""

from __future__ import annotations

import struct
from typing import Optional

QTYPE_A = 1
QTYPE_SOA = 6
QTYPE_OPT = 41
QTYPE_ANY = 255
QCLASS_IN = 1

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_REFUSED = 5

FLAG_QR = 0x8000
FLAG_AA = 0x0400
FLAG_TC = 0x0200
FLAG_RD = 0x0100

#: UDP payload size used when the query carries no EDNS OPT record.
CLASSIC_UDP_PAYLOAD = 512
#: UDP payload size this server advertises in its own OPT record.
EDNS_UDP_PAYLOAD = 1232
#: Maximum number of octets in a domain name on the wire (RFC 1035 3.1).
MAX_NAME_WIRE_LEN = 255

# DNS case folding is ASCII-only (RFC 4343); latin-1 code points must not be
# folded wholesale (e.g. 0xC9 -> 0xE9 would change the queried octets).
_ASCII_LOWER = str.maketrans(
    {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
)


def ascii_lower(text: str) -> str:
    return text.translate(_ASCII_LOWER)


class DnsError(Exception):
    """Malformed or unsupported DNS message."""


class Edns:
    """The bits of an EDNS(0) OPT record that affect response sizing."""

    __slots__ = ("payload", "version", "do")

    def __init__(self, payload: int, version: int, do: bool):
        self.payload = payload
        self.version = version
        self.do = do


def parse_name(msg: bytes, offset: int) -> tuple[str, int]:
    """Parse a (possibly compressed) domain name. Returns (name, next_offset).

    Enforces the RFC 1035 limits: each label is at most 63 octets and the
    expanded name (including length octets and the root label) is at most
    255 octets.  Connectionless DNS code must never echo an unbounded name.
    """
    labels = []
    jumped = False
    next_offset = offset
    seen = set()
    expanded = 0
    while True:
        if offset >= len(msg):
            raise DnsError("name runs past packet")
        length = msg[offset]
        if length & 0xC0 == 0xC0:  # compression pointer
            if offset + 1 >= len(msg):
                raise DnsError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | msg[offset + 1]
            if pointer in seen:
                raise DnsError("compression pointer loop")
            seen.add(pointer)
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if length & 0xC0:
            raise DnsError("invalid label length bits")
        offset += 1
        if length == 0:
            expanded += 1  # root label
            if expanded > MAX_NAME_WIRE_LEN:
                raise DnsError("name too long")
            if not jumped:
                next_offset = offset
            break
        expanded += 1 + length
        # Leave room for at least the terminating root label.
        if expanded > MAX_NAME_WIRE_LEN - 1:
            raise DnsError("name too long")
        if offset + length > len(msg):
            raise DnsError("truncated label")
        # latin-1 maps every octet 0x00-0xFF to one code point, so arbitrary
        # label octets survive the round trip through encode_name() instead
        # of blowing up on non-ASCII input.
        labels.append(msg[offset:offset + length].decode("latin-1"))
        offset += length
    return ascii_lower(".".join(labels)), next_offset


def encode_name(name: str) -> bytes:
    out = bytearray()
    name = name.rstrip(".")
    total = 1  # root label
    if name:
        for label in name.split("."):
            try:
                raw = label.encode("latin-1")
            except UnicodeEncodeError:
                raise DnsError("non-octet label")
            if len(raw) > 63:
                raise DnsError("label too long")
            total += 1 + len(raw)
            if total > MAX_NAME_WIRE_LEN:
                raise DnsError("name too long")
            out.append(len(raw))
            out += raw
    out.append(0)
    return bytes(out)


def _question_uses_pointer(data: bytes, offset: int) -> bool:
    """True if the question name at `offset` contains a compression pointer."""
    while offset < len(data):
        length = data[offset]
        if length & 0xC0 == 0xC0:
            return True
        if length & 0xC0:
            return False
        if length == 0:
            return False
        offset += 1 + length
    return False


class Query:
    """A parsed DNS query: header + exactly one question + optional EDNS OPT."""

    def __init__(self, data: bytes):
        if len(data) < 12:
            raise DnsError("short header")
        (self.xid, flags, qdcount, ancount, nscount, arcount) = struct.unpack(
            "!HHHHHH", data[:12]
        )
        if flags & FLAG_QR:
            raise DnsError("not a query")
        if (flags >> 11) & 0xF != 0:
            raise DnsError("unsupported opcode")
        if qdcount != 1:
            raise DnsError("qdcount != 1")
        self.rd = bool(flags & FLAG_RD)
        self.qname, offset = parse_name(data, 12)
        if offset + 4 > len(data):
            raise DnsError("short question")
        self.qtype, self.qclass = struct.unpack("!HH", data[offset:offset + 4])
        if _question_uses_pointer(data, 12):
            # A compressed qname points into the original message, which is
            # not valid in our answer; re-encode it uncompressed.
            self.question_bytes = (
                encode_name(self.qname) + struct.pack("!HH", self.qtype, self.qclass)
            )
        else:
            self.question_bytes = data[12:offset + 4]
        offset += 4

        # Walk the remaining sections so an OPT record (which lives in the
        # additional section) can be honoured and echoed.  A malformed
        # section makes the query FORMERR rather than silently mis-sized.
        self.edns: Optional[Edns] = None
        for index in range(ancount + nscount + arcount):
            _rr_name, offset = parse_name(data, offset)
            if offset + 10 > len(data):
                raise DnsError("short resource record")
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(data):
                raise DnsError("short resource record data")
            if rtype == QTYPE_OPT:
                if index < ancount + nscount:
                    raise DnsError("OPT outside additional section")
                if self.edns is not None:
                    raise DnsError("multiple OPT records")
                if _rr_name:
                    raise DnsError("OPT owner name must be root")
                # Extended RCODE 0 only: a query's upper rcode bits are
                # meaningless, and we never emit extended rcodes.
                if ttl & 0xFF000000:
                    raise DnsError("unsupported extended rcode in OPT")
                self.edns = Edns(
                    payload=rclass,
                    version=(ttl >> 16) & 0xFF,
                    do=bool(ttl & 0x8000),
                )
            offset += rdlen
        # Ignore any trailing bytes; they are not part of the DNS message.


def _opt_rr() -> bytes:
    """An empty EDNS(0) OPT record (root owner) advertising our payload size."""
    return b"\x00" + struct.pack("!HHIH", QTYPE_OPT, EDNS_UDP_PAYLOAD, 0, 0)


def rr_a(name: str, ttl: int, ip: str) -> bytes:
    rdata = bytes(int(part) for part in ip.split("."))
    return (
        encode_name(name)
        + struct.pack("!HHIH", QTYPE_A, QCLASS_IN, ttl, len(rdata))
        + rdata
    )


def rr_soa(name: str, soa: dict) -> bytes:
    rdata = (
        encode_name(soa["mname"])
        + encode_name(soa["rname"])
        + struct.pack(
            "!IIIII",
            soa["serial"] & 0xFFFFFFFF,
            soa["refresh"],
            soa["retry"],
            soa["expire"],
            soa["minimum"],
        )
    )
    ttl = soa.get("minimum", 300)
    return (
        encode_name(name)
        + struct.pack("!HHIH", QTYPE_SOA, QCLASS_IN, ttl, len(rdata))
        + rdata
    )


def build_response(
    query: Query,
    rcode: int,
    answers=(),
    authorities=(),
    aa: bool = True,
    tc: bool = False,
    with_edns: bool = True,
) -> bytes:
    flags = FLAG_QR | (rcode & 0xF)
    if query.rd:
        flags |= FLAG_RD
    if aa:
        flags |= FLAG_AA
    if tc:
        flags |= FLAG_TC
    # Echo an (empty) OPT record to EDNS clients, as RFC 6891 expects.
    additional = _opt_rr() if (with_edns and query.edns is not None) else b""
    header = struct.pack(
        "!HHHHHH",
        query.xid,
        flags,
        1,
        len(answers),
        len(authorities),
        1 if additional else 0,
    )
    return (
        header
        + query.question_bytes
        + b"".join(answers)
        + b"".join(authorities)
        + additional
    )


def udp_payload_limit(query: Query, max_payload: int = EDNS_UDP_PAYLOAD) -> int:
    """Largest UDP response octet count the client can accept.

    Without EDNS this is the classic 512-octet limit.  With EDNS the client's
    advertised size is honoured, clamped to a sane minimum/maximum so a
    hostile or broken value cannot produce oversized datagrams.
    """
    if query.edns is None:
        return CLASSIC_UDP_PAYLOAD
    payload = query.edns.payload or CLASSIC_UDP_PAYLOAD
    return max(CLASSIC_UDP_PAYLOAD, min(payload, max_payload))


def truncated_response(full_response: bytes, query: Query) -> bytes:
    """Build a valid, small TC=1 response for a full response that didn't fit.

    It carries the original header (id, RD, opcode, rcode, AA), the echoed
    question and (for EDNS clients) an OPT record.  Answers/authority are
    deliberately omitted: the TC bit tells the client to retry over TCP and
    an empty answer section is unambiguous and always fits in 512 octets.
    """
    flags = struct.unpack("!H", full_response[2:4])[0]
    return build_response(
        query,
        flags & 0xF,
        aa=bool(flags & FLAG_AA),
        tc=True,
    )


def formerr(data: bytes) -> Optional[bytes]:
    """Best-effort FORMERR for an unparseable message (echo id + RD if possible)."""
    if len(data) < 12:
        return None
    xid, flags = struct.unpack("!HH", data[:4])
    rflags = FLAG_QR | RCODE_FORMERR
    if flags & FLAG_RD:
        rflags |= FLAG_RD
    return struct.pack("!HHHHHH", xid, rflags, 0, 0, 0, 0)


def answer(query: Query, zone, apex: str) -> bytes:
    """Build an authoritative answer for `query` from `zone`.

    `zone` is either None (no version loaded yet -> SERVFAIL) or an object
    with attributes: serial (int), soa (dict), records ({fqdn: (ip, ttl)}).
    Every response is built from exactly one zone object, so the records and
    the SOA in a single answer always belong to the same version.
    """
    if query.qclass != QCLASS_IN:
        return build_response(query, RCODE_REFUSED, aa=False)
    name = query.qname
    if not (name == apex or name.endswith("." + apex)):
        return build_response(query, RCODE_REFUSED, aa=False)
    if zone is None:
        # Never synced: must report unavailable rather than guess.
        return build_response(query, RCODE_SERVFAIL, aa=False)

    rec = zone.records.get(name)
    is_apex = name == apex
    exists = is_apex or rec is not None
    if not exists:
        return build_response(
            query, RCODE_NXDOMAIN, authorities=[rr_soa(apex, zone.soa)]
        )

    answers = []
    if query.qtype in (QTYPE_A, QTYPE_ANY):
        if rec is not None:
            ip, ttl = rec
            answers.append(rr_a(name, ttl, ip))
        if query.qtype == QTYPE_ANY and is_apex:
            answers.append(rr_soa(apex, zone.soa))
    elif query.qtype == QTYPE_SOA:
        if is_apex:
            answers.append(rr_soa(apex, zone.soa))
    # Any other qtype at an existing name -> NODATA below.

    if not answers:
        return build_response(
            query, RCODE_NOERROR, authorities=[rr_soa(apex, zone.soa)]
        )
    return build_response(query, RCODE_NOERROR, answers=answers)
