"""Slave (secondary) authoritative node for the lab.test zone.

Pulls full zone snapshots from the master over HTTP and serves DNS over both
UDP and TCP on the same port (RFC 7766 style: the client retries over TCP
when a UDP answer is truncated).

Guarantees:
- atomic version switch: a snapshot is verified (shape + SHA-256), written to
  SQLite in a single transaction, and only then swapped into memory — clients
  never see a mix of old and new records, and every answer's records and SOA
  come from the same version;
- no rollback: a snapshot whose serial is not greater than the active one is
  rejected, so a late old version can never overwrite a newer one;
- survives master outages and own restarts: the last good version is kept in
  SQLite and reloaded on boot; if no version was ever synced, the node answers
  SERVFAIL (unavailable) instead of guessing.

Protocol behaviour:
- UDP: without EDNS the classic 512-octet limit applies.  Answers that fit
  are returned normally; answers that don't are replaced by a valid TC=1
  response so the client retries over TCP.  EDNS clients get their advertised
  (clamped) payload size.
- TCP: the same port serves DNS-over-TCP (2-byte length prefix); complete
  answers (A, SOA, NXDOMAIN/NODATA authority) are always returned in full.
- Resource limits: TCP connections are capped, each connection/read is under
  a timeout, and a half-written or stalled request never blocks UDP because
  the two listeners are independent and DNS work never awaits I/O.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import sqlite3
import struct
import threading
import time
from contextlib import asynccontextmanager, closing
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from dnslab import dnsproto

ZONE = "lab.test"
DB_PATH = os.environ.get("SLAVE_DB", "/data/slave.db")
MASTER_URL = os.environ.get("MASTER_URL", "http://master:8000").rstrip("/")
DNS_HOST = os.environ.get("DNS_HOST", "0.0.0.0")
DNS_PORT = int(os.environ.get("DNS_PORT", "5353"))
SYNC_INTERVAL = float(os.environ.get("SYNC_INTERVAL", "0"))  # seconds; 0 = manual only
FETCH_TIMEOUT = float(os.environ.get("FETCH_TIMEOUT", "10"))

# TCP/DNS resource limits.
TCP_MAX_CONNECTIONS = int(os.environ.get("TCP_MAX_CONNECTIONS", "64"))
TCP_IDLE_TIMEOUT = float(os.environ.get("TCP_IDLE_TIMEOUT", "5"))   # per read/write
TCP_MAX_CONN_LIFETIME = float(os.environ.get("TCP_MAX_CONN_LIFETIME", "30"))
TCP_MAX_QUERIES = int(os.environ.get("TCP_MAX_QUERIES", "50"))      # per connection

SOA_TIMERS = {"refresh": 7200, "retry": 3600, "expire": 1209600, "minimum": 300}


class ZoneData:
    """One immutable, internally consistent zone version."""

    __slots__ = ("serial", "soa", "records")

    def __init__(self, serial: int, soa: dict, records: dict):
        self.serial = serial
        self.soa = soa
        self.records = records  # {fqdn: (ip, ttl)}


class SlaveState:
    def __init__(self) -> None:
        self.zone: Optional[ZoneData] = None  # swapped atomically
        self.sync_lock = asyncio.Lock()
        self.last_attempt: Optional[str] = None
        self.last_success: Optional[str] = None
        self.last_error: Optional[str] = None
        self.last_source: Optional[str] = None


state = SlaveState()
_apply_lock = threading.Lock()  # serializes check+commit+swap


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------------
# persistence
# --------------------------------------------------------------------------

def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db() -> None:
    directory = os.path.dirname(DB_PATH)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with closing(connect()) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta(
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS records(
                name TEXT PRIMARY KEY,
                ip   TEXT NOT NULL,
                ttl  INTEGER NOT NULL
            );
            """
        )
        conn.commit()


def load_persisted() -> Optional[ZoneData]:
    """Rebuild the last successfully synced version from SQLite, if any."""
    with closing(connect()) as conn:
        row = conn.execute("SELECT value FROM meta WHERE key='snapshot'").fetchone()
    if row is None:
        return None
    try:
        snap = json.loads(row["value"])
        verify_snapshot(snap)
        return _zone_from_snapshot(snap)
    except Exception:
        # Corrupt local state: better to report unavailable than serve junk.
        return None


def _zone_from_snapshot(snap: dict) -> ZoneData:
    records = {r["name"]: (r["ip"], int(r["ttl"])) for r in snap["records"]}
    return ZoneData(snap["serial"], dict(snap["soa"]), records)


# --------------------------------------------------------------------------
# snapshot verification + atomic apply
# --------------------------------------------------------------------------

def verify_snapshot(snap: dict) -> None:
    if not isinstance(snap, dict):
        raise ValueError("snapshot is not an object")
    for key in ("zone", "serial", "soa", "records", "sha256"):
        if key not in snap:
            raise ValueError(f"snapshot missing {key!r}")
    if snap["zone"] != ZONE:
        raise ValueError(f"snapshot is for zone {snap['zone']!r}, not {ZONE!r}")
    if not isinstance(snap["serial"], int) or snap["serial"] < 1:
        raise ValueError("bad serial")
    payload = {k: snap[k] for k in ("zone", "serial", "soa", "records")}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    if digest != snap["sha256"]:
        raise ValueError("sha256 mismatch")
    soa = snap["soa"]
    if not isinstance(soa, dict) or soa.get("serial") != snap["serial"]:
        raise ValueError("SOA serial does not match zone serial")
    if not isinstance(snap["records"], list):
        raise ValueError("records is not a list")
    seen_names: set[str] = set()
    for r in snap["records"]:
        if not isinstance(r, dict):
            raise ValueError("record is not an object")
        raw_name = str(r["name"])
        name = raw_name.rstrip(".").lower()
        if name != raw_name:
            # Lookups are by normalized name; reject rather than store two
            # spellings of the same name.
            raise ValueError(f"record name {raw_name!r} is not normalized")
        if name in seen_names:
            raise ValueError(f"duplicate record {name!r}")
        seen_names.add(name)
        if name != ZONE and not name.endswith("." + ZONE):
            raise ValueError(f"record {name!r} outside zone")
        # The encoder enforces the RFC 1035 label/name limits; check them at
        # verification time so a bad snapshot can never make answering fail.
        try:
            dnsproto.encode_name(name)
        except dnsproto.DnsError as exc:
            raise ValueError(f"record {name!r} is not encodable: {exc}")
        ipaddress.IPv4Address(r["ip"])  # raises on junk
        ttl = int(r["ttl"])
        if not (0 <= ttl <= 2**31 - 1):
            raise ValueError(f"bad ttl {ttl}")


def apply_snapshot(snap: dict) -> tuple[bool, str]:
    """Apply a verified snapshot iff it is strictly newer than the active one.

    The new version is committed to SQLite first; the in-memory pointer is
    swapped only after the commit succeeds, so a crash can never leave memory
    ahead of durable state.
    """
    new_serial = snap["serial"]
    with _apply_lock:
        current = state.zone
        if current is not None and new_serial <= current.serial:
            return False, (
                f"stale: offered serial {new_serial} <= current {current.serial}"
            )
        zone = _zone_from_snapshot(snap)
        raw = json.dumps(snap, sort_keys=True)
        with closing(connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM records")
            conn.executemany(
                "INSERT INTO records(name, ip, ttl) VALUES (?, ?, ?)",
                [(n, ip, ttl) for n, (ip, ttl) in sorted(zone.records.items())],
            )
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('serial', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(new_serial),),
            )
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('snapshot', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (raw,),
            )
            conn.commit()
        state.zone = zone  # atomic swap, after durable commit
    return True, f"applied serial {new_serial} ({len(zone.records)} records)"


# --------------------------------------------------------------------------
# sync
# --------------------------------------------------------------------------

class SyncRequest(BaseModel):
    serial: Optional[int] = None  # pull a specific version instead of latest
    url: Optional[str] = None     # override source URL (default: master's snapshot)


def _parse_and_verify(raw: bytes) -> dict:
    snap = json.loads(raw)
    verify_snapshot(snap)
    return snap


async def do_sync(req: SyncRequest) -> dict:
    url = req.url or f"{MASTER_URL}/zone/snapshot"
    if req.serial is not None:
        url += ("&" if "?" in url else "?") + f"serial={req.serial}"
    async with state.sync_lock:
        state.last_attempt = _now()
        state.last_source = url
        try:
            async with httpx.AsyncClient(timeout=FETCH_TIMEOUT) as client:
                resp = await client.get(url)
        except Exception as exc:  # includes mid-stream disconnects
            state.last_error = f"fetch failed: {exc}"
            raise HTTPException(502, state.last_error)
        if resp.status_code != 200:
            state.last_error = f"master returned HTTP {resp.status_code}"
            raise HTTPException(502, state.last_error)
        try:
            # Parsing and verification are CPU work on attacker-supplied
            # bytes: keep them off the event loop, like the apply below.
            snap = await asyncio.to_thread(_parse_and_verify, resp.content)
        except Exception as exc:
            state.last_error = f"snapshot rejected: {exc}"
            raise HTTPException(502, state.last_error)
        # Do the durable write off the event loop so a large snapshot apply
        # cannot stall DNS datagram handling.
        applied, message = await asyncio.to_thread(apply_snapshot, snap)
        if applied:
            state.last_success = _now()
            state.last_error = None
        return {
            "applied": applied,
            "reason": message,
            "serial": state.zone.serial if state.zone else None,
            "source": url,
        }


async def _poll_loop() -> None:
    while True:
        await asyncio.sleep(SYNC_INTERVAL)
        try:
            await do_sync(SyncRequest())
        except HTTPException:
            pass  # already recorded in state.last_error
        except Exception as exc:
            state.last_error = f"poll failed: {exc}"


# --------------------------------------------------------------------------
# DNS over UDP + TCP (same port)
# --------------------------------------------------------------------------

def handle_query(data: bytes, tcp: bool = False) -> Optional[bytes]:
    """Answer one DNS message. Returns None when no response should be sent."""
    try:
        query = dnsproto.Query(data)
    except dnsproto.DnsError:
        return dnsproto.formerr(data)
    zone = state.zone  # one atomic read -> whole answer from one version
    try:
        response = dnsproto.answer(query, zone, ZONE)
    except dnsproto.DnsError:
        # Unencodable data can only come from a hand-crafted/corrupt zone;
        # answer SERVFAIL rather than dropping the client's query.
        return dnsproto.build_response(
            query, dnsproto.RCODE_SERVFAIL, aa=False
        )
    if not tcp:
        limit = dnsproto.udp_payload_limit(query)
        if len(response) > limit:
            # Never send a malformed/oversized datagram: flag truncation so
            # the client retries over TCP, where the full answer is available.
            response = dnsproto.truncated_response(response, query)
    return response


class DnsProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        # Synchronous: no awaits, so a burst of UDP queries is handled in
        # arrival order and never queues behind TCP connection handling.
        response = handle_query(data)
        if response is not None:
            self.transport.sendto(response, addr)

    def error_received(self, exc):
        pass


class DnsTcpServer:
    """DNS-over-TCP listener with a hard cap on in-flight connections.

    The listener accepts a socket only when a connection slot is free; while
    the table is full, new connections wait in the kernel listen backlog
    (bounded by `backlog`) instead of becoming an unbounded pile of pending
    tasks.  Each accepted connection is served by its own task with per-read
    and per-write idle timeouts, a total lifetime and a per-connection query
    cap, so a client that sends half a request, reads slowly or disconnects
    midway only ever occupies its own slot.  UDP is a separate datagram
    transport with a synchronous handler and is unaffected.
    """

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.sock: Optional[socket.socket] = None
        self.active = 0
        self.accepted = 0
        self._accept_task: Optional[asyncio.Task] = None
        self._tasks: set[asyncio.Task] = set()
        self._closing = False
        # Set while at least one connection slot is free.
        self._slot_free = asyncio.Event()

    async def start(self) -> None:
        self.sock = socket.create_server(
            (self.host, self.port),
            family=socket.AF_INET6 if ":" in self.host else socket.AF_INET,
            backlog=TCP_MAX_CONNECTIONS,
            reuse_port=False,
        )
        self.sock.setblocking(False)
        self._slot_free.set()
        self._accept_task = asyncio.create_task(self._accept_loop())

    async def close(self) -> None:
        self._closing = True
        if self._accept_task is not None:
            self._accept_task.cancel()
            try:
                await self._accept_task
            except (asyncio.CancelledError, Exception):
                pass
            self._accept_task = None
        if self.sock is not None:
            self.sock.close()
            self.sock = None
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        self.active = 0

    async def _accept_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while not self._closing:
            await self._slot_free.wait()
            try:
                client, _peer = await loop.sock_accept(self.sock)
            except (asyncio.CancelledError, OSError):
                return
            self.active += 1
            self.accepted += 1
            if self.active >= TCP_MAX_CONNECTIONS:
                self._slot_free.clear()
            task = asyncio.create_task(self._handle_client(client))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _handle_client(self, client: socket.socket) -> None:
        try:
            client.setblocking(False)
            try:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            await self._serve(client)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        except Exception:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            self.active -= 1
            if self.active < TCP_MAX_CONNECTIONS:
                self._slot_free.set()

    @staticmethod
    async def _recv_exactly(sock: socket.socket, count: int, timeout: float) -> bytes:
        loop = asyncio.get_running_loop()
        buf = bytearray()
        while len(buf) < count:
            chunk = await asyncio.wait_for(loop.sock_recv(sock, count - len(buf)), timeout)
            if not chunk:
                raise ConnectionError("peer closed mid-request")
            buf += chunk
        return bytes(buf)

    async def _serve(self, sock: socket.socket) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + TCP_MAX_CONN_LIFETIME
        queries = 0
        while queries < TCP_MAX_QUERIES:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return
            length_raw = await self._recv_exactly(
                sock, 2, min(TCP_IDLE_TIMEOUT, remaining)
            )
            (length,) = struct.unpack("!H", length_raw)
            if length == 0:
                return  # empty message: protocol error, close the connection
            data = await self._recv_exactly(
                sock, length, min(TCP_IDLE_TIMEOUT, remaining)
            )
            queries += 1
            response = handle_query(data, tcp=True)
            if response is None:
                return
            await asyncio.wait_for(
                loop.sock_sendall(sock, struct.pack("!H", len(response)) + response),
                timeout=min(TCP_IDLE_TIMEOUT, max(deadline - loop.time(), 0.001)),
            )


tcp_server = DnsTcpServer(DNS_HOST, DNS_PORT)
udp_transport: Optional[asyncio.DatagramTransport] = None


# --------------------------------------------------------------------------
# HTTP API
# --------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    global udp_transport
    init_db()
    persisted = load_persisted()
    if persisted is not None:
        state.zone = persisted
    loop = asyncio.get_running_loop()
    udp_transport, _ = await loop.create_datagram_endpoint(
        DnsProtocol, local_addr=(DNS_HOST, DNS_PORT)
    )
    try:
        await tcp_server.start()
    except Exception:
        udp_transport.close()
        udp_transport = None
        raise
    poller = asyncio.create_task(_poll_loop()) if SYNC_INTERVAL > 0 else None
    try:
        yield
    finally:
        if poller is not None:
            poller.cancel()
        await tcp_server.close()
        if udp_transport is not None:
            udp_transport.close()
            udp_transport = None


app = FastAPI(
    title="lab.test DNS slave",
    description="Pulls snapshots from the master and answers A/SOA/NXDOMAIN "
    "over UDP and TCP on the same port. Only complete, newer versions are "
    "applied. UDP answers that don't fit 512 octets set TC; TCP returns "
    "them in full.",
    version="1.1.0",
    lifespan=lifespan,
)


@app.get("/")
def root() -> dict:
    return {"service": "dns-slave", "zone": ZONE, "serial": state.zone.serial if state.zone else None}


@app.get("/status")
def status() -> dict:
    """Active version, sync health and DNS endpoint limits.

    The serial shown here is the one currently being served; it is read once
    and belongs to a single immutable zone version.
    """
    zone = state.zone
    return {
        "serving": zone is not None,
        "serial": zone.serial if zone else None,
        "records": len(zone.records) if zone else 0,
        "zone": ZONE,
        "master_url": MASTER_URL,
        "dns_port": DNS_PORT,
        "dns": {
            "udp_port": DNS_PORT,
            "tcp_port": DNS_PORT,
            "tcp_max_connections": TCP_MAX_CONNECTIONS,
            "tcp_idle_timeout": TCP_IDLE_TIMEOUT,
            "tcp_max_conn_lifetime": TCP_MAX_CONN_LIFETIME,
            "tcp_max_queries": TCP_MAX_QUERIES,
            "tcp_active": tcp_server.active,
            "tcp_accepted": tcp_server.accepted,
        },
        "last_sync_attempt": state.last_attempt,
        "last_sync_success": state.last_success,
        "last_error": state.last_error,
        "last_source": state.last_source,
    }


@app.get("/zone")
def zone_dump() -> dict:
    """The version currently being served (503 if none)."""
    zone = state.zone
    if zone is None:
        raise HTTPException(503, "no version synced yet")
    return {
        "serial": zone.serial,
        "soa": zone.soa,
        "records": [
            {"name": n, "ip": ip, "ttl": ttl}
            for n, (ip, ttl) in sorted(zone.records.items())
        ],
    }


@app.post("/sync")
async def sync(req: Optional[SyncRequest] = None) -> dict:
    """Pull a snapshot from the master and apply it if complete and newer."""
    return await do_sync(req or SyncRequest())
