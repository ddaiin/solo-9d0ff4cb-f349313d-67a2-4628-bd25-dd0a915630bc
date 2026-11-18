#!/usr/bin/env python3
"""End-to-end self-test for the lab.test master/slave DNS setup.

Spins up real master and slave processes (uvicorn) on loopback and drives
them over HTTP and DNS over both UDP and TCP. Exits non-zero if any check
fails.

Run:  python tests/selftest.py
Env:  PYBIN (python with fastapi/uvicorn/httpx installed, default sys.executable)
      PYTHONPATH is honoured, so a prefix install like
      PYTHONPATH=/tmp/pylibs/lib/python3.11/site-packages python3 tests/selftest.py
      MASTER_PORT (18080) SLAVE_PORT (18081) SLAVE_DNS_PORT (15353)
      SLAVE2_PORT (18082) SLAVE2_DNS_PORT (15354)
"""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from dnslab import dnsproto  # noqa: E402

PYBIN = os.environ.get("PYBIN", sys.executable)
MASTER_PORT = int(os.environ.get("MASTER_PORT", "18080"))
SLAVE_PORT = int(os.environ.get("SLAVE_PORT", "18081"))
SLAVE_DNS_PORT = int(os.environ.get("SLAVE_DNS_PORT", "15353"))
SLAVE2_PORT = int(os.environ.get("SLAVE2_PORT", "18082"))
SLAVE2_DNS_PORT = int(os.environ.get("SLAVE2_DNS_PORT", "15354"))

MASTER = f"http://127.0.0.1:{MASTER_PORT}"
SLAVE = f"http://127.0.0.1:{SLAVE_PORT}"
SLAVE2 = f"http://127.0.0.1:{SLAVE2_PORT}"

RESULTS: list[tuple[bool, str, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    RESULTS.append((bool(cond), name, detail))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail and not cond else ""))


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def http(method: str, url: str, body: dict | None = None, timeout: float = 10.0):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            try:
                return resp.status, json.loads(raw or b"{}")
            except ValueError:
                return resp.status, {"_raw": raw[:200].decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return None, {"error": str(e)}


def build_query(name: str, qtype: int, xid: int = 0x1234, edns_payload: int | None = None) -> bytes:
    msg = struct.pack("!HHHHHH", xid, 0x0100, 1, 0, 0, 1 if edns_payload else 0)
    msg += dnsproto.encode_name(name) + struct.pack("!HH", qtype, 1)
    if edns_payload:
        # Empty root owner name, then TYPE/CLASS(payload)/TTL/RDLEN.
        msg += b"\x00" + struct.pack("!HHIH", dnsproto.QTYPE_OPT, edns_payload, 0, 0)
    return msg


def parse_response(data: bytes) -> dict:
    """Parse a DNS response (header, question, all RR sections)."""
    rxid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    off = 12
    for _ in range(qd):
        _, off = dnsproto.parse_name(data, off)
        off += 4

    def parse_rrs(count, off):
        rrs = []
        for _ in range(count):
            rname, off = dnsproto.parse_name(data, off)
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rdata_off = off
            off += rdlen
            if rtype == dnsproto.QTYPE_A:
                val = ".".join(str(b) for b in data[rdata_off:rdata_off + rdlen])
            elif rtype == dnsproto.QTYPE_SOA:
                mname, p = dnsproto.parse_name(data, rdata_off)
                rname2, p = dnsproto.parse_name(data, p)
                serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", data[p:p + 20])
                val = {"mname": mname, "rname": rname2, "serial": serial,
                       "refresh": refresh, "retry": retry, "expire": expire, "minimum": minimum}
            else:
                val = data[rdata_off:rdata_off + rdlen].hex()
            rrs.append({"name": rname, "type": rtype, "ttl": ttl, "value": val})
        return rrs, off

    answers, off = parse_rrs(an, off)
    authority, off = parse_rrs(ns, off)
    additional, off = parse_rrs(ar, off)
    return {
        "xid": rxid,
        "rcode": flags & 0xF,
        "aa": bool(flags & dnsproto.FLAG_AA),
        "tc": bool(flags & dnsproto.FLAG_TC),
        "answers": answers,
        "authority": authority,
        "additional": additional,
        "wire_len": len(data),
    }


def dns_query_udp(name: str, qtype: int, port: int, timeout: float = 3.0,
                  edns_payload: int | None = None) -> dict:
    query = build_query(name, qtype, edns_payload=edns_payload)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, ("127.0.0.1", port))
        data, _ = sock.recvfrom(65535)
    finally:
        sock.close()
    return parse_response(data)


def dns_query_tcp(name: str, qtype: int, port: int, timeout: float = 3.0) -> dict:
    query = build_query(name, qtype)
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(query)) + query)
        length = struct.unpack("!H", _recv_exactly(sock, 2))[0]
        return parse_response(_recv_exactly(sock, length))


def _recv_exactly(sock: socket.socket, count: int) -> bytes:
    buf = b""
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("connection closed mid-response")
        buf += chunk
    return buf


# Backwards-compatible alias: earlier tests used UDP.
dns_query = dns_query_udp


class Node:
    def __init__(self, name: str, module: str, port: int, env: dict, logdir: str):
        self.name, self.module, self.port = name, module, port
        self.env, self.logdir = env, logdir
        self.proc = None

    def start(self):
        log = open(os.path.join(self.logdir, f"{self.name}.log"), "ab")
        self.proc = subprocess.Popen(
            [PYBIN, "-m", "uvicorn", self.module, "--host", "127.0.0.1", "--port", str(self.port)],
            cwd=REPO, env={**os.environ, **self.env}, stdout=log, stderr=subprocess.STDOUT,
        )

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def alive(self):
        return self.proc is not None and self.proc.poll() is None


def wait_http(url: str, node: Node, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not node.alive():
            return False
        status, _ = http("GET", url, timeout=2)
        if status == 200:
            return True
        time.sleep(0.25)
    return False


# --------------------------------------------------------------------------
# test flow
# --------------------------------------------------------------------------

def main() -> int:
    tmp = tempfile.mkdtemp(prefix="dnslab-test-")
    print(f"# workdir: {tmp}")
    slave_env = {
        "SLAVE_DB": os.path.join(tmp, "slave.db"),
        "MASTER_URL": MASTER,
        "DNS_PORT": str(SLAVE_DNS_PORT),
        "SYNC_INTERVAL": "0",
        # Short limits so the TCP-abuse checks finish quickly.
        "TCP_MAX_CONNECTIONS": "16",
        "TCP_IDLE_TIMEOUT": "1.0",
        "TCP_MAX_CONN_LIFETIME": "10",
        "TCP_MAX_QUERIES": "50",
    }
    slave = Node("slave", "dnslab.slave_app:app", SLAVE_PORT, slave_env, tmp)
    master = Node("master", "dnslab.master_app:app", MASTER_PORT,
                  {"MASTER_DB": os.path.join(tmp, "master.db")}, tmp)

    try:
        # ---- 1. slave up, master down: must report unavailable --------------
        print("\n== 1. initial sync failure -> unavailable ==")
        slave.start()
        assert wait_http(f"{SLAVE}/status", slave), "slave did not start"
        st, body = http("GET", f"{SLAVE}/status")
        check("status: not serving before first sync", st == 200 and body.get("serving") is False and body.get("serial") is None, json.dumps(body))
        st, body = http("POST", f"{SLAVE}/sync", {})
        check("sync with master down -> 502", st == 502, f"got {st} {body}")
        r = dns_query("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("A query before any sync -> SERVFAIL", r["rcode"] == dnsproto.RCODE_SERVFAIL, json.dumps(r))
        r = dns_query("lab.test", dnsproto.QTYPE_SOA, SLAVE_DNS_PORT)
        check("SOA query before any sync -> SERVFAIL", r["rcode"] == dnsproto.RCODE_SERVFAIL, json.dumps(r))

        # ---- 2. publish v1, sync, serve ------------------------------------
        print("\n== 2. publish v1 -> sync -> serve (UDP and TCP) ==")
        master.start()
        assert wait_http(f"{MASTER}/zone/serial", master), "master did not start"
        # A 253-character name is the longest legal presentation form; its
        # A answer is ~538 octets, so UDP must truncate while TCP must not.
        long_name = ("edge-" + "x" * 55) + "." + ("y" * 63) + "." + ("z" * 63) + "." + ("w" * 55) + ".lab.test"
        st, body = http("POST", f"{MASTER}/records/bulk", {"records": [
            {"name": "host1.lab.test", "ip": "10.0.0.1"},
            {"name": "host2.lab.test", "ip": "10.0.0.2", "ttl": 60},
            {"name": long_name, "ip": "10.0.0.9"},
        ]})
        check("bulk publish v1 accepted", st == 200, f"got {st} {body}")
        v1 = body.get("serial")
        st, body = http("POST", f"{SLAVE}/sync", {})
        check("sync v1 applied", st == 200 and body.get("applied") is True and body.get("serial") == v1, f"got {st} {body}")
        r = dns_query("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("A host1 answered with 10.0.0.1, AA set",
              r["rcode"] == 0 and r["aa"] and any(a["value"] == "10.0.0.1" for a in r["answers"]), json.dumps(r))
        r = dns_query("host2.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("A host2 answered with ttl=60",
              r["rcode"] == 0 and any(a["value"] == "10.0.0.2" and a["ttl"] == 60 for a in r["answers"]), json.dumps(r))
        r = dns_query("lab.test", dnsproto.QTYPE_SOA, SLAVE_DNS_PORT)
        soa = r["answers"][0]["value"] if r["answers"] else {}
        check("SOA answered, serial == v1", r["rcode"] == 0 and soa.get("serial") == v1, json.dumps(r))
        r = dns_query("nosuch.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        auth_soa = r["authority"][0]["value"] if r["authority"] else {}
        check("NXDOMAIN for missing name, SOA in authority with same serial",
              r["rcode"] == dnsproto.RCODE_NXDOMAIN and auth_soa.get("serial") == v1, json.dumps(r))
        r = dns_query("example.com", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("out-of-zone query -> REFUSED", r["rcode"] == dnsproto.RCODE_REFUSED, json.dumps(r))

        # RFC 1035 length limits: the master rejects names that cannot be
        # encoded.  253 dotted chars is the longest legal presentation form.
        check("long name is within wire limit", len(long_name) <= 253, f"len={len(long_name)}")
        st, body = http("PUT", f"{MASTER}/records/{'a' * 64}.lab.test", {"ip": "10.0.0.8"})
        check("master rejects 64-octet label", st == 400, f"got {st} {body}")
        st, body = http("PUT", f"{MASTER}/records/{'a' * 55 + '.' + 'b' * 55 + '.' + 'c' * 55 + '.' + 'd' * 55 + '.' + 'e' * 40}.lab.test", {"ip": "10.0.0.8"})
        check("master rejects name > 253 chars", st == 400, f"got {st} {body}")

        # ---- 2b. long name: UDP truncation + TCP full answer ----------------
        print("\n== 2b. long name: UDP TC=1 then TCP full answer ==")
        check("long name is the longest legal presentation form (253 chars)",
              len(long_name) == 253, f"len={len(long_name)}")

        r = dns_query_udp(long_name, dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("long-name A over UDP -> small valid TC=1 response",
              r["tc"] and r["wire_len"] <= 512 and r["answers"] == []
              and r["authority"] == [], json.dumps(r))

        r_tcp = dns_query_tcp(long_name, dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("same query over TCP -> full A answer, no TC",
              r_tcp["rcode"] == 0 and r_tcp["aa"] and not r_tcp["tc"]
              and r_tcp["wire_len"] > 512
              and any(a["value"] == "10.0.0.9" and a["name"] == long_name
                      for a in r_tcp["answers"]),
              json.dumps(r_tcp))
        r_tcp = dns_query_tcp("lab.test", dnsproto.QTYPE_SOA, SLAVE_DNS_PORT)
        check("TCP returns full SOA",
              r_tcp["rcode"] == 0 and r_tcp["answers"]
              and r_tcp["answers"][0]["value"]["serial"] == v1, json.dumps(r_tcp))
        r_tcp = dns_query_tcp("nosuch.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("TCP returns full NXDOMAIN with SOA in authority",
              r_tcp["rcode"] == dnsproto.RCODE_NXDOMAIN and not r_tcp["tc"]
              and r_tcp["authority"] and r_tcp["authority"][0]["value"]["serial"] == v1,
              json.dumps(r_tcp))

        # Short answers still go over UDP untouched (no needless TC).
        r_short = dns_query_udp("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("short A over UDP returned directly, no TC",
              not r_short["tc"] and r_short["wire_len"] <= 512
              and any(a["value"] == "10.0.0.1" for a in r_short["answers"]),
              json.dumps(r_short))

        # EDNS: a client advertising a larger size gets the full long answer
        # over UDP; one advertising 512 still gets a valid truncated datagram.
        r_edns = dns_query_udp(long_name, dnsproto.QTYPE_A, SLAVE_DNS_PORT,
                               edns_payload=4096)
        check("EDNS 4096 client gets the full long answer over UDP",
              not r_edns["tc"] and any(a["value"] == "10.0.0.9" for a in r_edns["answers"])
              and any(rr["type"] == dnsproto.QTYPE_OPT for rr in r_edns["additional"]),
              json.dumps(r_edns))
        r_edns512 = dns_query_udp(long_name, dnsproto.QTYPE_A, SLAVE_DNS_PORT,
                                  edns_payload=512)
        check("EDNS 512 client gets a <=512 TC=1 datagram",
              r_edns512["tc"] and r_edns512["wire_len"] <= 512, json.dumps(r_edns512))

        # Tutorial-level check of the TC builder itself.
        tiny_query = dnsproto.Query(build_query(long_name, dnsproto.QTYPE_A))
        check("no-EDNS UDP payload limit is exactly 512",
              dnsproto.udp_payload_limit(tiny_query) == 512,
              str(dnsproto.udp_payload_limit(tiny_query)))
        tc_msg = dnsproto.truncated_response(
            struct.pack("!HHHHHH", 0x4321, dnsproto.FLAG_QR | 0x0400, 1, 1, 0, 0)
            + tiny_query.question_bytes + b"\x00" * 700,
            tiny_query,
        )
        tc_parsed = parse_response(tc_msg)
        check("truncated response is valid, TC=1, question echoed, no answer",
              len(tc_msg) <= 512 and tc_parsed["tc"] and tc_parsed["xid"] == tiny_query.xid
              and tc_parsed["aa"] and tc_parsed["answers"] == []
              and tc_parsed["authority"] == [], json.dumps(tc_parsed))

        # ---- 3. batch update -> atomic switch to v2 -------------------------
        print("\n== 3. batch update -> atomic switch ==")
        st, body = http("POST", f"{MASTER}/records/bulk", {"records": [
            {"name": "host1.lab.test", "ip": "10.9.9.1"},   # changed
            {"name": "host3.lab.test", "ip": "10.0.0.3"},   # added
        ]})                                                  # host2 removed
        v2 = body.get("serial")
        check("bulk publish v2 accepted", st == 200 and isinstance(v2, int) and v2 > v1, f"got {st} {body}")
        st, body = http("POST", f"{SLAVE}/sync", {})
        check("sync v2 applied", st == 200 and body.get("serial") == v2, f"got {st} {body}")
        r1 = dns_query("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        r2 = dns_query("host2.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        r3 = dns_query("host3.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        rs = dns_query("lab.test", dnsproto.QTYPE_SOA, SLAVE_DNS_PORT)
        check("v2: host1 new IP", any(a["value"] == "10.9.9.1" for a in r1["answers"]), json.dumps(r1))
        check("v2: host2 removed -> NXDOMAIN", r2["rcode"] == dnsproto.RCODE_NXDOMAIN, json.dumps(r2))
        check("v2: host3 present", any(a["value"] == "10.0.0.3" for a in r3["answers"]), json.dumps(r3))
        check("v2: SOA serial == v2 (records and SOA same version)",
              rs["answers"] and rs["answers"][0]["value"]["serial"] == v2, json.dumps(rs))
        check("v2: NXDOMAIN authority SOA serial == v2",
              r2["authority"] and r2["authority"][0]["value"]["serial"] == v2, json.dumps(r2))

        # ---- 4. late old version must not overwrite -------------------------
        print("\n== 4. late old version rejected ==")
        st, body = http("POST", f"{SLAVE}/sync", {"serial": v1})
        check("re-pull v1 -> not applied (stale)", st == 200 and body.get("applied") is False and body.get("serial") == v2, f"got {st} {body}")
        st, body = http("POST", f"{SLAVE}/sync", {"serial": 1})
        check("re-pull serial 1 -> not applied (stale)", st == 200 and body.get("applied") is False and body.get("serial") == v2, f"got {st} {body}")
        r = dns_query("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("still serving v2 after stale pulls", any(a["value"] == "10.9.9.1" for a in r["answers"]), json.dumps(r))

        # ---- 5. broken transfer / tampered payload --------------------------
        print("\n== 5. truncated / corrupt snapshot rejected ==")
        st, body = http("POST", f"{SLAVE}/sync", {"url": f"{MASTER}/debug/snapshot/truncated"})
        check("truncated stream -> 502, sync fails", st == 502, f"got {st} {body}")
        st, body = http("POST", f"{SLAVE}/sync", {"url": f"{MASTER}/debug/snapshot/corrupt"})
        check("corrupt checksum -> 502, sync fails", st == 502, f"got {st} {body}")
        st, body = http("GET", f"{SLAVE}/status")
        check("still serving v2 after broken syncs", st == 200 and body.get("serial") == v2 and body.get("serving") is True, json.dumps(body))
        r = dns_query("host3.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("DNS still answers v2 after broken syncs", any(a["value"] == "10.0.0.3" for a in r["answers"]), json.dumps(r))

        # ---- 6. concurrent publish + sync storm -----------------------------
        print("\n== 6. concurrent publish/sync interleaving ==")
        stop = threading.Event()
        serials_seen = []
        sync_errors = []

        def publisher():
            for i in range(15):
                st, b = http("PUT", f"{MASTER}/records/storm{i}.lab.test", {"ip": f"10.1.0.{i}"})
                if st != 200:
                    sync_errors.append(f"publish {i}: {st} {b}")
                time.sleep(0.02)

        def syncer():
            while not stop.is_set():
                st, b = http("POST", f"{SLAVE}/sync", {})
                if st != 200:
                    sync_errors.append(f"sync: {st} {b}")
                st2, b2 = http("GET", f"{SLAVE}/status")
                if st2 == 200 and b2.get("serial") is not None:
                    serials_seen.append(b2["serial"])
                time.sleep(0.01)

        threads = [threading.Thread(target=publisher)] + [threading.Thread(target=syncer) for _ in range(3)]
        for t in threads:
            t.start()
        threads[0].join()
        time.sleep(0.5)
        stop.set()
        for t in threads[1:]:
            t.join()
        check("no sync errors during storm", not sync_errors, "; ".join(sync_errors[:3]))
        check("served serial monotonically non-decreasing during storm",
              all(a <= b for a, b in zip(serials_seen, serials_seen[1:])),
              f"serials: {serials_seen[:20]}...")
        st, mser = http("GET", f"{MASTER}/zone/serial")
        st, body = http("POST", f"{SLAVE}/sync", {})
        check("final sync converges to master serial", st == 200 and body.get("serial") == mser.get("serial"), f"got {st} {body}, master {mser}")
        st, snap = http("GET", f"{MASTER}/zone/snapshot", None)
        st, szone = http("GET", f"{SLAVE}/zone")
        master_recs = {(r["name"], r["ip"], r["ttl"]) for r in snap.get("records", [])}
        slave_recs = {(r["name"], r["ip"], r["ttl"]) for r in szone.get("records", [])}
        check("slave zone content exactly matches master snapshot at same serial (no mixed state)",
              snap.get("serial") == szone.get("serial") and master_recs == slave_recs,
              f"master serial {snap.get('serial')} slave serial {szone.get('serial')} "
              f"only-master={sorted(master_recs - slave_recs)[:3]} only-slave={sorted(slave_recs - master_recs)[:3]}")
        r = dns_query("storm14.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("storm record answered correctly", any(a["value"] == "10.1.0.14" for a in r["answers"]), json.dumps(r))

        # ---- 6b. TCP abuse must not affect UDP or pile up connections -------
        print("\n== 6b. half-written / slow / abandoned TCP clients ==")
        half_socks = []
        try:
            for _ in range(8):
                s = socket.create_connection(("127.0.0.1", SLAVE_DNS_PORT), timeout=2)
                s.sendall(b"\x00")  # only half of the 2-byte length prefix
                half_socks.append(s)
            t0 = time.time()
            r = dns_query_udp("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT, timeout=2)
            latency = time.time() - t0
            check("UDP answered promptly while 8 half-written TCP requests wait",
                  r["rcode"] == 0 and any(a["value"] == "10.9.9.1" for a in r["answers"])
                  and latency < 1.0,
                  f"latency={latency:.3f}s {json.dumps(r)}")

            # A slow reader: request a large answer and never read it.
            slow = socket.create_connection(("127.0.0.1", SLAVE_DNS_PORT), timeout=2)
            half_socks.append(slow)
            lq = build_query(long_name, dnsproto.QTYPE_A)
            slow.sendall(struct.pack("!H", len(lq)) + lq)
            t0 = time.time()
            r = dns_query_udp("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT, timeout=2)
            latency = time.time() - t0
            check("UDP answered promptly while a TCP client refuses to read",
                  r["rcode"] == 0 and latency < 1.0, f"latency={latency:.3f}s")

            # Fill up to the connection cap with idle clients.
            cap = 16  # matches TCP_MAX_CONNECTIONS in slave_env
            extra = []
            for _ in range(cap):
                try:
                    extra.append(socket.create_connection(("127.0.0.1", SLAVE_DNS_PORT), timeout=2))
                except OSError:
                    break
            half_socks.extend(extra)
            time.sleep(0.4)
            st, body = http("GET", f"{SLAVE}/status")
            dns_stats = body.get("dns", {})
            check("in-flight TCP connections never exceed the configured cap",
                  st == 200 and dns_stats.get("tcp_active", 999) <= cap,
                  json.dumps(dns_stats))
            t0 = time.time()
            r = dns_query_udp("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT, timeout=2)
            check("UDP still answers with the TCP connection table full",
                  r["rcode"] == 0 and time.time() - t0 < 1.0,
                  f"latency={time.time() - t0:.3f}s")

            # Half-written requests must be reaped by the idle timeout.
            time.sleep(1.5)
            closed = 0
            for s in half_socks:
                s.settimeout(0.5)
                try:
                    if s.recv(1) == b"":
                        closed += 1
                except (socket.timeout, OSError):
                    pass
            check("idle/half-written TCP connections are closed by timeout",
                  closed >= 8, f"closed={closed}/{len(half_socks)}")
        finally:
            for s in half_socks:
                try:
                    s.close()
                except OSError:
                    pass
        # After everyone disconnects, the table drains (no leak / no backlog).
        deadline = time.time() + 5
        active = None
        while time.time() < deadline:
            st, body = http("GET", f"{SLAVE}/status")
            active = body.get("dns", {}).get("tcp_active")
            if active == 0:
                break
            time.sleep(0.1)
        check("TCP connection table drains after clients disconnect", active == 0, f"active={active}")
        r = dns_query_tcp("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("TCP still serves after the abuse", r["rcode"] == 0
              and any(a["value"] == "10.9.9.1" for a in r["answers"]), json.dumps(r))

        # A client that sends half a request and then vanishes must be harmless.
        for _ in range(3):
            s = socket.create_connection(("127.0.0.1", SLAVE_DNS_PORT), timeout=2)
            s.sendall(struct.pack("!H", 40) + b"\x00" * 10)  # partial body
            s.close()
        time.sleep(0.3)
        r = dns_query_udp("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("abrupt mid-request disconnect does not disturb UDP",
              r["rcode"] == 0 and any(a["value"] == "10.9.9.1" for a in r["answers"]),
              json.dumps(r))

        # Pipelined queries on one TCP connection + a delayed completion of a
        # half-written request both work (the timeout is per idle read, not a
        # blanket ban on slow but progressing clients).
        with socket.create_connection(("127.0.0.1", SLAVE_DNS_PORT), timeout=3) as s:
            s.settimeout(3)
            q1 = build_query("host1.lab.test", dnsproto.QTYPE_A)
            q2 = build_query("host3.lab.test", dnsproto.QTYPE_A)
            s.sendall(struct.pack("!H", len(q1)) + q1
                      + struct.pack("!H", len(q2)) + q2)
            first = parse_response(_recv_exactly(
                s, struct.unpack("!H", _recv_exactly(s, 2))[0]))
            second = parse_response(_recv_exactly(
                s, struct.unpack("!H", _recv_exactly(s, 2))[0]))
            check("two pipelined queries on one TCP connection both answered in order",
                  first["xid"] == int.from_bytes(q1[:2], "big") and first["answers"]
                  and second["xid"] == int.from_bytes(q2[:2], "big")
                  and second["answers"]
                  and any(a["value"] == "10.9.9.1" for a in first["answers"])
                  and any(a["value"] == "10.0.0.3" for a in second["answers"]),
                  f"{json.dumps(first)} / {json.dumps(second)}")

        with socket.create_connection(("127.0.0.1", SLAVE_DNS_PORT), timeout=3) as s:
            s.settimeout(3)
            q = build_query("host1.lab.test", dnsproto.QTYPE_A)
            body = struct.pack("!H", len(q)) + q
            s.sendall(body[:5])          # start of the request only
            time.sleep(0.5)              # pause, but stay within idle timeout
            s.sendall(body[5:])
            length = struct.unpack("!H", _recv_exactly(s, 2))[0]
            r = parse_response(_recv_exactly(s, length))
            check("a request completed after a short pause is still answered",
                  r["rcode"] == 0 and r["xid"] == int.from_bytes(q[:2], "big"),
                  json.dumps(r))

        # Many sequential TCP connections must not leak descriptors/tasks.
        ok = 0
        for _ in range(60):
            r = dns_query_tcp("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
            ok += 1 if r["answers"] else 0
        check("60 sequential TCP connections all answered", ok == 60, f"answered={ok}")
        time.sleep(0.3)
        st, body = http("GET", f"{SLAVE}/status")
        check("no TCP connections remain after sequential clients finish",
              body.get("dns", {}).get("tcp_active") == 0, json.dumps(body.get("dns")))

        # ---- 6c. publish/sync cutover: every answer is one whole version ----
        print("\n== 6c. publish/sync cutover consistency ==")
        stop2 = threading.Event()
        cutover_errors: list[str] = []
        observations: list[tuple[str, object]] = []
        # Both alternating versions keep host1/host3 so later outage checks
        # still have something to ask for; only `flip` comes and goes.
        base_records = [
            {"name": "host1.lab.test", "ip": "10.9.9.1"},
            {"name": "host3.lab.test", "ip": "10.0.0.3"},
        ]

        def cutover_publisher():
            for i in range(24):
                records = list(base_records)
                if i % 2 == 0:
                    records.append({"name": "flip.lab.test", "ip": "10.3.0.1"})
                else:
                    records.append({"name": "odd.lab.test", "ip": "10.3.1.2"})
                st, b = http("POST", f"{MASTER}/records/bulk", {"records": records})
                if st != 200:
                    cutover_errors.append(f"publish {i}: {st} {b}")
                time.sleep(0.01)

        def cutover_syncer():
            while not stop2.is_set():
                st, b = http("POST", f"{SLAVE}/sync", {})
                if st != 200:
                    cutover_errors.append(f"sync: {st} {b}")
                time.sleep(0.005)

        def cutover_reader():
            while not stop2.is_set():
                try:
                    r = dns_query_udp("flip.lab.test", dnsproto.QTYPE_A,
                                      SLAVE_DNS_PORT, timeout=2)
                    if r["rcode"] == dnsproto.RCODE_NXDOMAIN:
                        serial = r["authority"][0]["value"]["serial"] if r["authority"] else None
                        observations.append(("NX", serial))
                    elif r["rcode"] == 0 and r["answers"]:
                        observations.append(("A", r["answers"][0]["value"]))
                    else:
                        observations.append(("BAD", r["rcode"]))
                    rs = dns_query_tcp("lab.test", dnsproto.QTYPE_SOA,
                                       SLAVE_DNS_PORT, timeout=2)
                    observations.append(
                        ("SOA", rs["answers"][0]["value"]["serial"] if rs["answers"] else None)
                    )
                except Exception as exc:
                    observations.append(("ERR", str(exc)))
                time.sleep(0.005)

        threads = [threading.Thread(target=cutover_publisher),
                   threading.Thread(target=cutover_syncer),
                   threading.Thread(target=cutover_reader)]
        for t in threads:
            t.start()
        threads[0].join()
        time.sleep(0.4)
        stop2.set()
        for t in threads[1:]:
            t.join()
        check("no errors during cutover storm", not cutover_errors, "; ".join(cutover_errors[:3]))

        # Reconstruct every published version and check each observation
        # against the immutable snapshot carrying the observed serial.
        st, vs = http("GET", f"{MASTER}/zone/versions")
        snapshots = {}
        for serial in vs.get("serials", []):
            st, snap = http("GET", f"{MASTER}/zone/snapshot?serial={serial}")
            if st == 200:
                snapshots[serial] = {r["name"] for r in snap["records"]}
        check("cutover: master version history is retrievable",
              bool(snapshots), f"versions={len(snapshots)}")

        bad = []
        for kind, value in observations:
            if kind == "A":
                if value not in ("10.3.0.1", "10.3.1.2"):
                    bad.append(f"A has impossible IP {value}")
            elif kind == "NX":
                if value not in snapshots:
                    bad.append(f"NXDOMAIN SOA serial {value} is not a published version")
                elif "flip.lab.test" in snapshots[value]:
                    bad.append(f"NXDOMAIN claims serial {value} lacks flip, but snapshot has it")
            elif kind == "SOA":
                if value not in snapshots:
                    bad.append(f"SOA serial {value} is not a published version")
            else:
                bad.append(f"{kind}: {value}")
        check("every cutover answer is a complete, published version",
              not bad and len(observations) > 10,
              f"bad={bad[:5]} observations={len(observations)}")
        check("no answer mixed a serial with another version's records",
              all(kind != "A" for kind, _ in bad), "")

        st, body = http("POST", f"{SLAVE}/sync", {})
        st, mser = http("GET", f"{MASTER}/zone/serial")
        check("cutover: final sync converges", st == 200 and body.get("serial") == mser.get("serial"),
              f"got {st} {body}, master {mser}")
        st, snap = http("GET", f"{MASTER}/zone/snapshot", None)
        st, szone = http("GET", f"{SLAVE}/zone")
        check("cutover: served zone exactly matches master at the same serial",
              snap.get("serial") == szone.get("serial")
              and {(r["name"], r["ip"], r["ttl"]) for r in snap["records"]}
              == {(r["name"], r["ip"], r["ttl"]) for r in szone["records"]},
              f"master {snap.get('serial')} slave {szone.get('serial')}")

        # ---- 7. master outage: slave keeps serving last version -------------
        print("\n== 7. master outage ==")
        master.stop()
        st, body = http("POST", f"{SLAVE}/sync", {})
        check("sync with master down -> 502", st == 502, f"got {st} {body}")
        r = dns_query("host1.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("still answers last version during outage", any(a["value"] == "10.9.9.1" for a in r["answers"]), json.dumps(r))
        rs = dns_query("lab.test", dnsproto.QTYPE_SOA, SLAVE_DNS_PORT)
        check("SOA serial unchanged during outage",
              rs["answers"] and rs["answers"][0]["value"]["serial"] == mser.get("serial"), json.dumps(rs))

        # ---- 8. slave restart with master still down ------------------------
        print("\n== 8. slave restart, master still down ==")
        slave.stop()
        time.sleep(0.5)
        slave.start()
        assert wait_http(f"{SLAVE}/status", slave), "slave did not restart"
        st, body = http("GET", f"{SLAVE}/status")
        check("after restart: serving persisted version without any sync",
              st == 200 and body.get("serving") is True and body.get("serial") == mser.get("serial"), json.dumps(body))
        r = dns_query("host3.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("after restart: DNS answers persisted version", any(a["value"] == "10.0.0.3" for a in r["answers"]), json.dumps(r))

        # ---- 9. fresh slave, master down -> unavailable ---------------------
        print("\n== 9. fresh slave with master down -> unavailable ==")
        slave2 = Node("slave2", "dnslab.slave_app:app", SLAVE2_PORT, {
            "SLAVE_DB": os.path.join(tmp, "slave2.db"),
            "MASTER_URL": MASTER,
            "DNS_PORT": str(SLAVE2_DNS_PORT),
            "SYNC_INTERVAL": "0",
        }, tmp)
        try:
            slave2.start()
            assert wait_http(f"{SLAVE2}/status", slave2), "slave2 did not start"
            r = dns_query("host1.lab.test", dnsproto.QTYPE_A, SLAVE2_DNS_PORT)
            check("fresh slave + master down -> SERVFAIL", r["rcode"] == dnsproto.RCODE_SERVFAIL, json.dumps(r))
            st, body = http("GET", f"{SLAVE2}/status")
            check("fresh slave status: not serving", st == 200 and body.get("serving") is False, json.dumps(body))
        finally:
            slave2.stop()

        # ---- 10. /docs and recovery after master returns --------------------
        print("\n== 10. /docs usable; recovery when master returns ==")
        master.start()
        assert wait_http(f"{MASTER}/zone/serial", master), "master did not restart"
        for base, paths in ((MASTER, ("/records", "/records/bulk", "/zone/serial", "/zone/snapshot")),
                            (SLAVE, ("/sync", "/status"))):
            st, _ = http("GET", f"{base}/docs")
            check(f"/docs reachable on {base}", st == 200)
            st, spec = http("GET", f"{base}/openapi.json")
            missing = [p for p in paths if p not in spec.get("paths", {})]
            check(f"openapi on {base} exposes {paths}", st == 200 and not missing, f"missing: {missing}")
        st, body = http("PUT", f"{MASTER}/records/back.lab.test", {"ip": "10.7.7.7"})
        new_serial = body.get("serial")
        st, body = http("POST", f"{SLAVE}/sync", {})
        check("sync recovers after master returns", st == 200 and body.get("serial") == new_serial, f"got {st} {body}")
        r = dns_query("back.lab.test", dnsproto.QTYPE_A, SLAVE_DNS_PORT)
        check("new record served after recovery", any(a["value"] == "10.7.7.7" for a in r["answers"]), json.dumps(r))

    finally:
        slave.stop()
        master.stop()

    failed = [r for r in RESULTS if not r[0]]
    print(f"\n{'=' * 60}\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed; logs in {tmp}")
    if failed:
        print("FAILED:")
        for _, name, detail in failed:
            print(f"  - {name}  {detail}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
