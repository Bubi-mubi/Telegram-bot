#!/usr/bin/env python3
"""Intent 9331 (resume of 9290): SSH host-key control matrix that does NOT
consume the sole 8888 window with a liveness probe.

Fact 9325 (run 51613615717) showed: liveness socks5_open consumed the only
window, then per-case fresh SOCKS connections all failed (socks_ok=0).
So here the window-open detection and the case request share ONE socket:

  round per hop:
    1. launch K parallel SOCKS5 connections to hop -> 124.64.9.117:8888
       (greet + SOCKS CONNECT in each thread, staggered by ~5 ms)
    2. every socket whose SOCKS CONNECT reply is success is KEPT OPEN
       (not closed) and immediately used for one CONNECT+SSH case
    3. cases are assigned round-robin from a priority-weighted list:
         target  127.0.0.1:22           (per-hop known replay key)
         ctrl    github.com:22          (genuine public host key 3 types)
         ctrl    gitlab.com:22
         ctrl    bitbucket.org:22
         closed  127.0.0.1:1            (destination-agnostic replay test)
         closed  127.0.0.1:65534
         nxdom   no-such-host.invalid:22
    4. after the SSH handshake the transport is closed with a no-op close
       wrapper and a SECOND CONNECT is attempted on the SAME socket
       (sequential cases on one open socket).

Separate thread per hop: hop -> github.com:22 DIRECT via the hop's SOCKS5
(no 8888) = hop honesty control, independent of the 8888 window.

Runner-direct controls github/gitlab/bitbucket:22 calibrate the runner.

Read-only handshake only: banner + KEXINIT, no auth.
"""
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ssh_probe as sp  # noqa: E402  (patches paramiko for legacy ssh-rsa/group14-sha1)
import paramiko  # noqa: E402

TARGET_IP = "124.64.9.117"
TARGET_PORT = 8888

HOPS = ["47.91.29.151:8585", "47.116.126.57:1080", "139.224.195.153:8000",
        "39.102.213.50:9080", "8.148.24.225:4000", "121.43.154.123:80",
        "8.130.90.177:999", "47.238.134.126:9098", "8.130.54.67:3129"]

# Genuine public host-key SHA256 (hex of the public-key blob) captured via ssh-keyscan
# from the local vantage 2026-12-24 (GitHub/GitLab/Bitbucket official fingerprints).
KNOWN_REAL = {
    "github.com": {
        "b8d895ced92c0ac0e171cd2ef5ef01ba3417554a4a6480d331ccc2be3ded0f6b",
        "a764003173480b54c96167883adb6b55cf7cfd1d415055aedff2e2c8a8147d03",
        "f83898df0bef57a4ee24985ba598ac17fccb0c0d333cc4af1dd92be14bc23aa5",
    },
    "gitlab.com": {
        "44e405bcf4e11ab5b846e58ba0bf6dabd23dcc9e367cae17cb0c91b5b3b3fc44",
        "1db5b783ccd48cd4a4b056ea4e25163d683606ad71f3174652b9625c5cd29d4c",
        "7945c61a6d581ac3004bbbe4731e8938974e1873de9b9810a78b5a8827c22c1f",
    },
    "bitbucket.org": {
        "142ef7541e82e0e40b482ae311aca1329f543314bdedc683fd8ca2d9b856fc9d",
        "e3a3921c0d519a3f04f044530bac6435c9863b0f6817162bd1617acd65bc9751",
        "c9b826164cf0392a2d1d31cb2601ced1037c2f4c44af0eaf774561140f66dd23",
    },
}

# Per-hop fixed host keys observed for 8888 -> CONNECT 127.0.0.1:22.
# 5 from facts 9277/9279 + 2 re-measured locally in intent 9331 (2026-12-25).
KNOWN_REPLAY = {
    "8.130.90.177:999": "60db13d414076ac4e800d04b47aee064456f662aba325aaa39096e1b58ba3ad0",
    "39.102.213.50:9080": "a8ee3ce0cfd37e6683dc0fddb888d0b989ec89eea7a1259bf5ff80dfbc063b2d",
    "47.116.126.57:1080": "ca4ccad65913a2b7d1bb49df419d03624db80236046e2ed8fbb9c1dbe033b954",
    "47.91.29.151:8585": "5895b6d0263b3a901db1849823ab8ded2cf59d78ad1c183814fd72ea5523535b",
    "139.224.195.153:8000": "13b11dd0b255407afd46119758e44315c7a895cf88169c38cc846afd00b7a471",
    "8.148.24.225:4000": "ff703fba7188d5664558ae839bbb5db7a2e62242bd54e7a39ba5de94bcf6a009",
    "121.43.154.123:80": "5ec168fd04dbcf75f979d032a5fffc0b85e085b55af59f66c726d2427b844073",
}

DEADLINE_S = float(os.environ.get("DEADLINE_S", "900"))
OUTER_TIMEOUT = float(os.environ.get("OUTER_TIMEOUT", "6"))
HANDSHAKE_TIMEOUT = float(os.environ.get("HANDSHAKE_TIMEOUT", "8"))
BURST_K = int(os.environ.get("BURST_K", "12"))
STAGGER_MS = float(os.environ.get("STAGGER_MS", "5"))
REUSE_TRY = int(os.environ.get("REUSE_TRY", "1"))
NXD = "no-such-host-%d.invalid" % int(time.time())
BASE_NONCE = "I9290_%d" % int(time.time())
GLOBAL_DEADLINE = time.monotonic() + DEADLINE_S

OUT_JSONL = os.environ.get("OUT_JSONL", str(HERE / "results_9290.jsonl"))

_EMIT_LOCK = threading.Lock()
_STATS_LOCK = threading.Lock()
STATS = {"samples": 0, "kinds": {}, "window_opens": 0, "burst_attempts": 0,
         "hop_ctrl_real": {}, "hop_ctrl_fake": {}, "t8888_22": {},
         "t8888_other": {}, "dest_agnostic": {}, "verdict": {},
         "per_hop": {}}
_LAST_EMIT = set()
_window_counter = [0]


def uclock():
    return time.strftime("%H:%M:%S", time.gmtime())


def emit(row):
    with _EMIT_LOCK:
        print(json.dumps(row, ensure_ascii=False), flush=True)


def persist(row):
    try:
        with open(OUT_JSONL, "a") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:
        pass


def rx(sock, n, timeout=OUTER_TIMEOUT):
    sock.settimeout(timeout)
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("short read")
        data += chunk
    return data


def _is_ip(h):
    try:
        socket.inet_aton(h)
        return True
    except OSError:
        return False


class KeepOpen:
    """Proxy socket wrapper whose close() is a no-op so we can try a second
    CONNECT on the same client connection after the SSH transport is closed."""

    def __init__(self, sock):
        self.sock = sock

    def close(self):
        return None

    def __getattr__(self, name):
        return getattr(self.sock, name)


def socks5_open(hop, dhost=TARGET_IP, dport=TARGET_PORT, timeout=OUTER_TIMEOUT):
    host, port = hop.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    g = rx(s, 2, timeout)
    if g != b"\x05\x00":
        s.close()
        raise RuntimeError("socks greet %r" % (g[:4],))
    if _is_ip(dhost):
        req = b"\x05\x01\x00\x01" + socket.inet_aton(dhost) + struct.pack(">H", dport)
    else:
        hb = dhost.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", dport)
    s.sendall(req)
    head = rx(s, 4, timeout)
    if head[3] == 1:
        rx(s, 6, timeout)
    elif head[3] == 3:
        n = rx(s, 1, timeout)[0]
        rx(s, n + 2, timeout)
    elif head[3] == 4:
        rx(s, 18, timeout)
    if head[1] != 0:
        s.close()
        raise RuntimeError("socks reply %d" % head[1])
    return s


def http_connect(sock, host, port, timeout=OUTER_TIMEOUT):
    payload = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n"
               "Proxy-Connection: keep-alive\r\n\r\n" % (host, port, host, port)).encode()
    sock.sendall(payload)
    sock.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    first = head.split(b"\r\n", 1)[0].decode("latin1", "replace") if head else ""
    code = None
    parts = first.split()
    if len(parts) >= 2 and parts[1].isdigit():
        code = int(parts[1])
    return code, first, rest


def read_banner_raw(sock, initial=b"", timeout=4.0, send_banner=True):
    """Read whatever banner bytes arrive; never raises."""
    if send_banner:
        try:
            sock.sendall((sp.LOCAL_VERSION + "\r\n").encode())
        except Exception:
            pass
    data = initial
    end = time.monotonic() + timeout
    while b"\n" not in data and time.monotonic() < end:
        sock.settimeout(max(0.05, end - time.monotonic()))
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        except Exception:
            break
        if not chunk:
            break
        data += chunk
    return data


def hostkey_from(sock, initial=b"", htimeout=HANDSHAKE_TIMEOUT, keep_open=False):
    """Send our banner, read the server banner, run KEX, return host key info."""
    banner = read_banner_raw(sock, initial, timeout=min(htimeout, 6.0))
    if b"SSH-" not in banner:
        return {"banner_raw": banner[:160].decode("latin1", "replace"),
                "banner_hex": banner[:64].hex(), "host_key_sha256": None,
                "no_banner": True}
    wrap_sock = KeepOpen(sock) if keep_open else sock
    wrapper = sp.BufferedSocket(wrap_sock, banner)
    wrapper.suppress_banner = True
    transport = paramiko.Transport(wrapper)
    transport.banner_timeout = htimeout
    transport.handshake_timeout = htimeout
    transport.auth_timeout = htimeout
    security = transport.get_security_options()
    security.kex = sp.FIXED_KEX
    security.key_types = sp.FIXED_KEYS
    security.ciphers = sp.FIXED_CIPHERS
    security.digests = sp.FIXED_DIGESTS
    security.compression = ("none",)
    try:
        transport.start_client(timeout=htimeout)
        end = time.monotonic() + htimeout
        while time.monotonic() < end:
            if sp.has_remote_key(transport) and transport.local_cipher:
                break
            if not transport.is_active():
                raise RuntimeError("SSH negotiation stopped: %r" % (transport.get_exception(),))
            time.sleep(0.05)
        else:
            raise TimeoutError("SSH negotiation did not complete")
        key = transport.get_remote_server_key()
        return {
            "server_banner": banner.split(b"\n", 1)[0].decode("latin1", "replace").strip()[:120],
            "banner_raw": banner[:160].decode("latin1", "replace"),
            "remote_version": transport.remote_version,
            "host_key_type": transport.host_key_type,
            "host_key_sha256": hashlib.sha256(key.asbytes()).hexdigest(),
        }
    finally:
        try:
            transport.close()
        except Exception:
            pass


def classify_real(host, sha):
    if not sha:
        return None
    return "genuine" if sha in KNOWN_REAL.get(host, set()) else "NOT_GENUINE"


def record(kind, hop, dest, row, quiet=False):
    row.update({"intent": 9331, "kind": kind, "hop": hop, "dest": dest,
                "ts": uclock()})
    sha = row.get("host_key_sha256")
    persist(row)
    with _STATS_LOCK:
        STATS["samples"] += 1
        STATS["kinds"][kind] = STATS["kinds"].get(kind, 0) + 1
        ph = STATS["per_hop"].setdefault(hop, {"bursts": 0, "opens": 0,
                                               "target": 0, "ctrl": 0,
                                               "closed": 0, "nx": 0})
        if kind == "hop_ctrl":
            if sha and classify_real(dest, sha) == "genuine":
                STATS["hop_ctrl_real"].setdefault(hop, sha)
            elif sha:
                STATS["hop_ctrl_fake"].setdefault(hop, sha)
        if kind == "via8888_target":
            ph["target"] += 1
            if sha:
                STATS["t8888_22"].setdefault(hop, sha)
        if kind in ("via8888_ctrl",):
            ph["ctrl"] += 1
            if sha:
                STATS["t8888_other"].setdefault(hop + "|" + dest, sha)
                if dest in KNOWN_REAL:
                    STATS["dest_agnostic"].setdefault(hop + "|" + dest,
                                                      {"sha": sha,
                                                       "genuine": classify_real(dest, sha)})
        if kind == "via8888_closed":
            ph["closed"] += 1
            if sha:
                STATS["t8888_other"].setdefault(hop + "|" + dest, sha)
        if kind == "via8888_nxdomain":
            ph["nx"] += 1
            if sha:
                STATS["t8888_other"].setdefault(hop + "|" + dest, sha)
    sig = (kind, hop, dest, sha, row.get("error"), row.get("http_status"))
    if not quiet and (sig not in _LAST_EMIT or STATS["samples"] <= 80):
        _LAST_EMIT.add(sig)
        emit(row)


# ---- case list (priority-weighted, cycles per opened socket) -------------
CASE_LIST = [
    ("via8888_target", "127.0.0.1", 22),
    ("via8888_ctrl", "github.com", 22),
    ("via8888_ctrl", "gitlab.com", 22),
    ("via8888_closed", "127.0.0.1", 1),
    ("via8888_target", "127.0.0.1", 22),
    ("via8888_closed", "127.0.0.1", 65534),
    ("via8888_ctrl", "bitbucket.org", 22),
    ("via8888_nxdomain", NXD, 22),
]
_case_cursor = [0]


def next_case():
    with _STATS_LOCK:
        c = CASE_LIST[_case_cursor[0] % len(CASE_LIST)]
        _case_cursor[0] += 1
        return c


def run_case_on_socket(hop, sock, kind, inner_host, inner_port, wtag):
    """On an already-opened SOCKS socket: CONNECT, handshake, optional 2nd CONNECT."""
    row = {"probe": "via8888", "inner": "%s:%d" % (inner_host, inner_port),
           "wtag": wtag}
    t0 = time.time()
    try:
        code, first, rest = http_connect(sock, inner_host, inner_port)
        row["http_status"] = code
        row["http_first"] = first[:120]
        if code == 200:
            info = hostkey_from(sock, rest, keep_open=bool(REUSE_TRY))
            row.update(info)
            sha = info.get("host_key_sha256")
            if inner_host in KNOWN_REAL:
                row["matches_known"] = classify_real(inner_host, sha)
            if inner_host == "127.0.0.1" and inner_port == 22:
                row["matches_replay_key"] = (sha == KNOWN_REPLAY.get(hop))
            if inner_port == 65534 or inner_port == 1:
                row["replay_key_if_any"] = sha
            # sequential reuse: second CONNECT on the same socket
            if REUSE_TRY and info.get("host_key_sha256") is not None:
                try:
                    code2, first2, rest2 = http_connect(sock, "127.0.0.1", 22, timeout=4)
                    row["reuse_code"] = code2
                    row["reuse_first"] = first2[:80]
                    if code2 == 200:
                        info2 = hostkey_from(sock, rest2, keep_open=False)
                        row["reuse_target_sha256"] = info2.get("host_key_sha256")
                        row["reuse_banner"] = info2.get("server_banner")
                except Exception as exc:
                    row["reuse_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:80])
        else:
            row["rest_len"] = len(rest)
    except Exception as exc:
        row["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
    finally:
        try:
            sock.close()
        except Exception:
            pass
    row["elapsed"] = round(time.time() - t0, 2)
    record(kind, hop, "%s:%d" % (inner_host, inner_port), row)


def hop_worker(hop):
    """Burst-open K SOCKS sockets to 8888; any that succeed get a case."""
    while time.monotonic() < GLOBAL_DEADLINE:
        with _STATS_LOCK:
            STATS["burst_attempts"] += 1
            STATS["per_hop"].setdefault(hop, {"bursts": 0, "opens": 0,
                                              "target": 0, "ctrl": 0,
                                              "closed": 0, "nx": 0})["bursts"] += 1
        opened = [None] * BURST_K

        def try_open(slot):
            try:
                if STAGGER_MS:
                    time.sleep((slot * STAGGER_MS) / 1000.0)
                s = socks5_open(hop, timeout=OUTER_TIMEOUT)
                opened[slot] = s
            except Exception:
                pass

        ths = [threading.Thread(target=try_open, args=(i,), daemon=True)
               for i in range(BURST_K)]
        for t in ths:
            t.start()
        for t in ths:
            t.join(timeout=OUTER_TIMEOUT + 2)
        got = [(i, s) for i, s in enumerate(opened) if s is not None]
        if got:
            with _STATS_LOCK:
                STATS["window_opens"] += 1
                _window_counter[0] += 1
                w = _window_counter[0]
                STATS["per_hop"][hop]["opens"] += 1
            wtag = "%s|w%d|%s" % (hop, w, uclock())
            wo = {"intent": 9331, "kind": "window_open", "hop": hop,
                  "wtag": wtag, "opened": len(got), "ts": uclock()}
            emit(wo)
            persist(wo)
            for i, s in got:
                kind, ih, ip = next_case()
                t = threading.Thread(target=run_case_on_socket,
                                     args=(hop, s, kind, ih, ip, wtag), daemon=True)
                t.start()
            time.sleep(0.05)
        else:
            time.sleep(0.1)


def hop_ctrl_worker(hop):
    """Hop honesty control: hop's SOCKS5 -> github.com:22 direct (no 8888)."""
    i = 0
    while time.monotonic() < GLOBAL_DEADLINE:
        host = ("github.com", "gitlab.com")[i % 2]
        i += 1
        row = {"probe": "hop_ctrl", "host": host}
        s = None
        try:
            s = socks5_open(hop, host, 22, timeout=OUTER_TIMEOUT)
            info = hostkey_from(s, htimeout=HANDSHAKE_TIMEOUT)
            row.update(info)
            row["matches_known"] = classify_real(host, info.get("host_key_sha256"))
            if info.get("host_key_sha256") is None:
                row["error"] = "no_banner:" + str(info.get("banner_raw"))[:60]
        except Exception as exc:
            row["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
        finally:
            try:
                if s:
                    s.close()
            except Exception:
                pass
        record("hop_ctrl", hop, host, row, quiet=True)
        if time.monotonic() >= GLOBAL_DEADLINE:
            break
        time.sleep(8)


def direct_controls():
    """A: runner direct -> genuine public SSH controls (calibration)."""
    out = {}
    for host in ("github.com", "gitlab.com", "bitbucket.org"):
        row = {"probe": "direct_ctrl", "host": host}
        s = None
        try:
            s = socket.create_connection((host, 22), timeout=OUTER_TIMEOUT)
            info = hostkey_from(s, htimeout=HANDSHAKE_TIMEOUT)
            row.update(info)
            row["matches_known"] = classify_real(host, info.get("host_key_sha256"))
            out[host] = {"sha256": info.get("host_key_sha256"),
                         "type": info.get("host_key_type"),
                         "matches_known": row["matches_known"]}
        except Exception as exc:
            row["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
            out[host] = {"error": row["error"]}
        finally:
            try:
                if s:
                    s.close()
            except Exception:
                pass
        emit(row)
    return out


def main():
    print(json.dumps({
        "start": BASE_NONCE, "intent": 9331, "hops": HOPS,
        "deadline_s": DEADLINE_S, "outer_timeout": OUTER_TIMEOUT,
        "handshake_timeout": HANDSHAKE_TIMEOUT, "burst_k": BURST_K,
        "stagger_ms": STAGGER_MS, "reuse_try": REUSE_TRY,
        "nxdomain": NXD, "out": OUT_JSONL,
        "known_replay_keys": len(KNOWN_REPLAY),
        "known_real_hosts": sorted(KNOWN_REAL.keys()),
        "design": "burst open K socks sockets in parallel; window-open detection "
                  "socket is kept and used for the case (no liveness probe)",
    }), flush=True)

    direct = direct_controls()
    print("DIRECT_CONTROLS " + json.dumps(direct, ensure_ascii=False), flush=True)

    threads = []
    for i, hop in enumerate(HOPS):
        t = threading.Thread(target=hop_worker, args=(hop,), daemon=True)
        t.start()
        threads.append(t)
        t2 = threading.Thread(target=hop_ctrl_worker, args=(hop,), daemon=True)
        t2.start()
        threads.append(t2)
    for t in threads:
        t.join(timeout=max(1.0, GLOBAL_DEADLINE - time.monotonic() + 15))

    print("SUMMARY_9290 " + json.dumps({
        "nonce": BASE_NONCE,
        "direct": direct,
        "stats": STATS,
    }, ensure_ascii=False)[:24000], flush=True)
    print("I9290_DONE", flush=True)


if __name__ == "__main__":
    main()
