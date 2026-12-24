#!/usr/bin/env python3
"""Intent 9449: calibrate the GitHub Actions runner's own egress path.

Fact #9445: the runner's direct SSH control (direct_ctrl) failed on all three
public hosts (github Negotiation failed, gitlab/bitbucket EOFError), which
raised the possibility that the runner itself egresses through a SOCKS5 hop.
If the runner egress is hop-mediated, every runner-side observation
(8888 direct window, direct_ctrl) would be tainted by hop synthesis, so this
script calibrates the runner's own egress BEFORE trusting any runner result.

Sections (all read-only):
  A. public IP lookup (api.ipify.org / ifconfig.me / ipinfo.io)
  B. http://example.com/ - hop-synthesis fingerprint check:
       hop MITM symptom (#9440): canned 1608B Example Domain page, random
       Server header, identical response per hop regardless of destination.
       A genuine egress returns the real page (577B, Server: cloudflare,
       Date, Last-Modified) -- nonce path appended yields the same 404 page
       from the real server.
  C. TLS example.com:443 certificate authenticity (real Cloudflare-issued
     cert vs self-signed/hop-synthesized)
  D. Direct TCP SSH controls github.com:22, gitlab.com:22, bitbucket.org:22:
     (d1) FIXED method: read the server banner first, let paramiko send its
          own identification (one client banner), fixed KEX, capture
          host_key_sha256 and compare against KNOWN_REAL 9 fingerprints.
     (d2) LEGACY method (the one probe_9290 used for direct_ctrl): pre-send
          our banner with sendall() then wrap in BufferedSocket(suppress_banner
          only intercepts sendall; paramiko 5.x sends its version with
          send()) -> two client banners -> sshd disconnect.  Record the
          exact exception text, elapsed, bytes received.
     -> GENUINE matches => runner direct egress is honest (no hop);
        mismatch/no match => hop or middlebox synthesis on runner egress.
  E. 124.64.9.117:8888 direct-TCP window monitor from the runner (same
     polling idea as 9407/9416): connect directly, on open read banner and
     send CONNECT 127.0.0.1:22, record response + host key.
  F. SUMMARY_9449 JSON with verdict.

Read-only only: HTTP GET, TLS handshake, SSH banner/KEXINIT, CONNECT text.
"""
import hashlib
import json
import os
import socket
import ssl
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
SSH_HOSTS = ["github.com", "gitlab.com", "bitbucket.org"]
SSH_PORT = 22

# Genuine public host-key SHA256 (hex of public-key blob) from ssh-keyscan.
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

DEADLINE_S = float(os.environ.get("DEADLINE_S", "240"))
WINDOW_POLL_S = float(os.environ.get("WINDOW_POLL_S", "90"))
OUTER_TIMEOUT = float(os.environ.get("OUTER_TIMEOUT", "6"))
HANDSHAKE_TIMEOUT = float(os.environ.get("HANDSHAKE_TIMEOUT", "8"))

NONCE = "I9449_%d" % int(time.time())
T0 = time.monotonic()
GLOBAL_DEADLINE = T0 + DEADLINE_S
OUT_JSONL = os.environ.get("OUT_JSONL", str(HERE / "results_9449.jsonl"))
_EMIT_LOCK = threading.Lock()
STATS = {"window_attempts": 0, "window_opens": 0, "window_errors": {},
         "direct_ssh": {}, "direct_ssh_legacy": {}}


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def emit(row):
    row.setdefault("ts", utc())
    with _EMIT_LOCK:
        print("J9449 " + json.dumps(row, ensure_ascii=False)[:1600], flush=True)
    try:
        with open(OUT_JSONL, "a") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:
        pass


# ---------------------------------------------------------------- A. public IP
def public_ip():
    out = {}
    for name, url in (("ipify", "http://api.ipify.org"),
                      ("ifconfigme", "http://ifconfig.me/ip"),
                      ("ipinfo", "http://ipinfo.io/ip")):
        try:
            t = time.monotonic()
            host = url.split("//", 1)[1].split("/", 1)[0]
            path = "/" + url.split("//", 1)[1].split("/", 1)[1] if "/" in url.split("//", 1)[1] else "/"
            s = socket.create_connection((host, 80), timeout=OUTER_TIMEOUT)
            s.settimeout(OUTER_TIMEOUT)
            s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)).encode())
            data = b""
            while len(data) < 65536:
                try:
                    c = s.recv(4096)
                except (socket.timeout, TimeoutError, OSError):
                    break
                if not c:
                    break
                data += c
            s.close()
            body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
            out[name] = {"status": data.split(b"\r\n", 1)[0].decode("latin1", "replace"),
                         "body": body.decode("latin1", "replace").strip()[:120],
                         "elapsed": round(time.monotonic() - t, 2)}
        except Exception as e:
            out[name] = {"error": "%s: %s" % (type(e).__name__, str(e)[:100])}
    emit({"section": "A_public_ip", "result": out})
    return out


# ------------------------------------------------- B. example.com hop fingerprint
def http_example():
    out = {}
    for tag, path in (("root", "/"), ("nonce", "/?i9449=" + NONCE)):
        try:
            t = time.monotonic()
            s = socket.create_connection(("example.com", 80), timeout=OUTER_TIMEOUT)
            s.settimeout(OUTER_TIMEOUT)
            s.sendall(("GET %s HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n"
                       "User-Agent: artex-9449\r\n\r\n" % path).encode())
            data = b""
            while len(data) < 65536:
                try:
                    c = s.recv(4096)
                except (socket.timeout, TimeoutError, OSError):
                    break
                if not c:
                    break
                data += c
            s.close()
            head, _, body = data.partition(b"\r\n\r\n")
            hl = head.decode("latin1", "replace").split("\r\n")
            hdr = {}
            for line in hl[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdr[k.strip().lower()] = v.strip()
            out[tag] = {
                "status_line": hl[0] if hl else "",
                "server": hdr.get("server"),
                "date": hdr.get("date"),
                "last_modified": hdr.get("last-modified"),
                "content_length_hdr": hdr.get("content-length"),
                "headers": sorted(hdr.keys()),
                "body_len": len(body),
                "body_sha256": hashlib.sha256(body).hexdigest()[:32],
                "has_example_domain": b"Example Domain" in body,
                "body_preview": body[:200].decode("latin1", "replace"),
                "elapsed": round(time.monotonic() - t, 2),
            }
        except Exception as e:
            out[tag] = {"error": "%s: %s" % (type(e).__name__, str(e)[:100])}
    # hop synthesis fingerprint: canned 1608B Example Domain, random Server,
    # identical body for every request/destination.  Flag it.
    verdict = {}
    r = out.get("root", {})
    if r.get("body_len"):
        verdict = {
            "canned_1608B": r["body_len"] == 1608,
            "server_is_cloudflare": (r.get("server") or "").lower() == "cloudflare",
            "nonce_body_same": out.get("nonce", {}).get("body_sha256") == r.get("body_sha256"),
        }
    emit({"section": "B_http_example", "result": out, "verdict": verdict})
    return {"out": out, "verdict": verdict}


# ------------------------------------------------------------ C. TLS example.com
def tls_example():
    out = {}
    for host in ("example.com",):
        try:
            t = time.monotonic()
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=OUTER_TIMEOUT) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    der = ss.getpeercert(binary_form=True)
                    out[host] = {
                        "tls_version": ss.version(),
                        "subject": cert.get("subject"),
                        "issuer": cert.get("issuer"),
                        "san": cert.get("subjectAltName"),
                        "notBefore": cert.get("notBefore"),
                        "notAfter": cert.get("notAfter"),
                        "cert_sha256": hashlib.sha256(der).hexdigest(),
                        "elapsed": round(time.monotonic() - t, 2),
                    }
        except Exception as e:
            out[host] = {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}
    emit({"section": "C_tls_example", "result": out})
    return out


# ----------------------------------------------------------- D. direct SSH control
class BufferedSocket(sp.BufferedSocket):
    """sp.BufferedSocket only suppresses the client banner for sendall(); the
    paramiko 5.1 Packetizer sends the identification string with send().
    Override BOTH so a once-sent client banner is not duplicated."""
    def send(self, data, *a, **k):
        if self.suppress_banner and data.startswith(b"SSH-2.0-"):
            self.suppress_banner = False
            return len(data)
        return self.sock.send(data, *a, **k)

    def sendall(self, data, *a, **k):
        if self.suppress_banner and data.startswith(b"SSH-2.0-"):
            self.suppress_banner = False
            return None
        return self.sock.sendall(data, *a, **k)


def _fixed(sec):
    sec.kex = sp.FIXED_KEX
    sec.key_types = sp.FIXED_KEYS
    sec.ciphers = sp.FIXED_CIPHERS
    sec.digests = sp.FIXED_DIGESTS
    sec.compression = ("none",)


def _hostkey_from_stream(sock, banner_bytes, suppress, set_local_version):
    w = BufferedSocket(sock, banner_bytes)
    w.suppress_banner = suppress
    t = paramiko.Transport(w)
    t.banner_timeout = HANDSHAKE_TIMEOUT
    t.handshake_timeout = HANDSHAKE_TIMEOUT
    if set_local_version:
        t.local_version = sp.LOCAL_VERSION
    _fixed(t.get_security_options())
    t.start_client(timeout=HANDSHAKE_TIMEOUT)
    k = t.get_remote_server_key()
    sha = hashlib.sha256(k.asbytes()).hexdigest()
    info = {"host_key_type": t.host_key_type, "host_key_sha256": sha,
            "remote_version": t.remote_version[:80]}
    t.close()
    return info


def _read_banner(sock, timeout=5.0, send_banner=False):
    if send_banner:
        sock.sendall((sp.LOCAL_VERSION + "\r\n").encode())
    sock.settimeout(timeout)
    data = b""
    end = time.monotonic() + timeout
    while b"\n" not in data and time.monotonic() < end:
        try:
            c = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        except OSError:
            break
        if not c:
            break
        data += c
    return data


def ssh_direct_fixed(host):
    """Corrected direct-SSH control: ONE client banner (or paramiko's own)."""
    t0 = time.monotonic()
    s = None
    try:
        s = socket.create_connection((host, SSH_PORT), timeout=OUTER_TIMEOUT)
        banner = _read_banner(s, timeout=5.0, send_banner=False)
        if b"SSH-" not in banner:
            return {"ok": False, "elapsed": round(time.monotonic() - t0, 2),
                    "banner_hex": banner[:80].hex(),
                    "error": "no_banner: %r" % (banner[:80],)}
        info = _hostkey_from_stream(s, banner, suppress=False, set_local_version=False)
        sha = info["host_key_sha256"]
        return {"ok": True, "elapsed": round(time.monotonic() - t0, 2),
                "server_banner": banner.split(b"\n", 1)[0].decode("latin1", "replace").strip()[:120],
                "host_key_type": info["host_key_type"],
                "host_key_sha256": sha,
                "matches_known": "genuine" if sha in KNOWN_REAL.get(host, set()) else "NOT_GENUINE"}
    except Exception as e:
        return {"ok": False, "elapsed": round(time.monotonic() - t0, 2),
                "error": "%s: %s" % (type(e).__name__, str(e)[:140])}
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def ssh_direct_legacy(host):
    """Reproduce probe_9290.hostkey_from (the failing direct_ctrl): pre-send
    our banner with sendall, then BufferedSocket(suppress_banner=True) which
    does not suppress paramiko's send() -> duplicate client banner."""
    t0 = time.monotonic()
    s = None
    try:
        s = socket.create_connection((host, SSH_PORT), timeout=OUTER_TIMEOUT)
        banner = _read_banner(s, timeout=5.0, send_banner=True)
        if b"SSH-" not in banner:
            return {"ok": False, "elapsed": round(time.monotonic() - t0, 2),
                    "error": "no_banner: %r" % (banner[:80],)}
        info = _hostkey_from_stream(s, banner, suppress=True, set_local_version=False)
        sha = info["host_key_sha256"]
        return {"ok": True, "elapsed": round(time.monotonic() - t0, 2),
                "host_key_type": info["host_key_type"], "host_key_sha256": sha,
                "matches_known": "genuine" if sha in KNOWN_REAL.get(host, set()) else "NOT_GENUINE"}
    except Exception as e:
        return {"ok": False, "elapsed": round(time.monotonic() - t0, 2),
                "error": "%s: %s" % (type(e).__name__, str(e)[:140])}
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


# --------------------------------------------------- E. 8888 direct window monitor
def window_monitor():
    """Runner direct TCP to 124.64.9.117:8888 (no SOCKS hop in between)."""
    end = min(time.monotonic() + WINDOW_POLL_S, GLOBAL_DEADLINE)
    open_times = []
    errors = {}
    n = 0
    seen = set()
    while time.monotonic() < end:
        n += 1
        s = None
        try:
            s = socket.create_connection((TARGET_IP, TARGET_PORT), timeout=1.2)
            t_open = utc()
            STATS["window_opens"] += 1
            open_times.append(t_open)
            # one CONNECT probe on this open window (read-only)
            try:
                s.settimeout(3.0)
                s.sendall(b"CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n"
                          b"Proxy-Connection: keep-alive\r\n\r\n")
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    c = s.recv(4096)
                    if not c:
                        break
                    data += c
                first = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
                emit({"section": "E_window_open", "attempt": n, "t": t_open,
                      "connect_reply": first[:120],
                      "post_header_len": len(data.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in data else 0,
                      "post_header_preview": data.split(b"\r\n\r\n", 1)[1][:120].decode("latin1", "replace") if b"\r\n\r\n" in data else ""})
                # banner read (short drain)
                try:
                    s.settimeout(2.5)
                    b = s.recv(4096)
                    emit({"section": "E_window_banner", "t": t_open,
                          "banner": b[:160].decode("latin1", "replace"),
                          "banner_hex": b[:64].hex()})
                except (socket.timeout, TimeoutError, OSError) as e:
                    emit({"section": "E_window_banner", "t": t_open,
                          "banner": "", "error": "%s" % type(e).__name__})
            except Exception as e:
                emit({"section": "E_window_probe_err", "attempt": n, "t": t_open,
                      "error": "%s: %s" % (type(e).__name__, str(e)[:100])})
        except (socket.timeout, TimeoutError, OSError) as e:
            key = type(e).__name__
            errors[key] = errors.get(key, 0) + 1
        finally:
            try:
                if s:
                    s.close()
            except Exception:
                pass
        STATS["window_attempts"] += 1
        time.sleep(0.6)
    STATS["window_errors"] = errors
    emit({"section": "E_window_summary", "attempts": n, "opens": len(open_times),
          "errors": errors, "window_poll_s": WINDOW_POLL_S})
    return {"attempts": n, "opens": len(open_times), "errors": errors}


# ------------------------------------------------------------------- F. main
def main():
    print(json.dumps({
        "start": NONCE, "intent": 9449, "utc": utc(),
        "deadline_s": DEADLINE_S, "window_poll_s": WINDOW_POLL_S,
        "hosts": SSH_HOSTS, "out": OUT_JSONL,
        "known_real": {k: sorted(v) for k, v in KNOWN_REAL.items()},
    }, ensure_ascii=False), flush=True)

    # A,B,C quick runner-egress honesty checks
    ips = public_ip()
    ex = http_example()
    tls = tls_example()

    # D direct SSH (corrected + legacy reproduction)
    for h in SSH_HOSTS:
        r = ssh_direct_fixed(h)
        STATS["direct_ssh"][h] = r
        emit({"section": "D_direct_ssh_fixed", "host": h, "result": r})
        rl = ssh_direct_legacy(h)
        STATS["direct_ssh_legacy"][h] = rl
        emit({"section": "D_direct_ssh_legacy", "host": h, "result": rl})

    # verdict: GENUINE if the corrected direct SSH matched known real keys
    gen = [h for h in SSH_HOSTS
           if STATS["direct_ssh"].get(h, {}).get("matches_known") == "genuine"]
    verdict = {
        "genuine": len(gen) == len(SSH_HOSTS),
        "genuine_hosts": gen,
        "legacy_all_failed": all(not v.get("ok") for v in STATS["direct_ssh_legacy"].values()),
        "example_canned_1608B": ex["verdict"].get("canned_1608B"),
        "example_server_cloudflare": ex["verdict"].get("server_is_cloudflare"),
    }
    emit({"section": "D_verdict", "verdict": verdict})

    # E 8888 direct-window monitor (bounded)
    win = window_monitor()

    summary = {
        "nonce": NONCE, "intent": 9449, "utc": utc(),
        "public_ip": ips, "example": ex, "tls_example": tls,
        "direct_ssh_fixed": STATS["direct_ssh"],
        "direct_ssh_legacy": STATS["direct_ssh_legacy"],
        "verdict": verdict, "window": win,
    }
    print("SUMMARY_9449 " + json.dumps(summary, ensure_ascii=False)[:24000], flush=True)
    print("I9449_DONE", flush=True)


if __name__ == "__main__":
    main()
