#!/usr/bin/env python3
"""Intent 9465 — hop-free GitHub Actions runner high-frequency direct probe of
124.64.9.117:8888 -> same-socket HTTP judgement (3456 /version, 20001 pprof
cmdline, 20002) and SSH CONNECT (22/2222/10022/22613) banner+KEX host key.

Fact #9463 confirmed the runner egress (public IP 74.179.101.224, AS8075) is
a GENUINE hop-free path (example.com real Cloudflare page, real TLS cert,
github/gitlab/bitbucket:22 host keys match KNOWN_REAL), so a direct TCP
connection from the runner to 124.64.9.117:8888 has no SOCKS hop in between.

Engine is the intent 9407 hfprobe_std.py nonblocking-connect monitor: at RATE
attempts/s it fires connect_ex and times out at CONN_TO. On any OPEN (err==0)
immediately on the same socket:
  (a) seq%4==0: pipelined abs-form HTTP GETs
       http://127.0.0.1:3456/version
       http://127.0.0.1:3456/version?i9465=<NONCE>   (nonce reflection test)
       http://127.0.0.1:20001/debug/pprof/cmdline
       http://127.0.0.1:20002/
  (b) otherwise: CONNECT 127.0.0.1:{22,2222,10022,22613} + SSH-2.0 client
      banner pre-send, then server banner + KEXINIT + KEXDH_REPLY host key.
Records per-second aggregates, OPEN rows and a SUMMARY_9465.
Read-only probing only.
"""
import socket, selectors, time, json, sys, os, struct, hashlib, threading

HOST = os.environ.get("HF_HOST", "124.64.9.117")
PORT = int(os.environ.get("HF_PORT", "8888"))
DUR = float(sys.argv[1]) if len(sys.argv) > 1 else float(os.environ.get("DUR", "900"))
RATE = float(sys.argv[2]) if len(sys.argv) > 2 else float(os.environ.get("RATE", "50"))
CONN_TO = float(sys.argv[3]) if len(sys.argv) > 3 else float(os.environ.get("CONN_TO", "1.0"))
TAG = sys.argv[4] if len(sys.argv) > 4 else os.environ.get("TAG", "runner")

def emit(o):
    o["tag"] = TAG
    print("HFM " + json.dumps(o, ensure_ascii=False), flush=True)

NONCE = "I9465_%d" % int(time.time())
KINDS = {}
_KLOCK = threading.Lock()
OPEN_EVENTS = []

def emit_kind(o):
    k = o.get("kind") or o.get("event") or "?"
    with _KLOCK:
        KINDS[k] = KINDS.get(k, 0) + 1
    emit(o)

SSH_PORTS = [22, 2222, 10022, 22613]
CLIENT_BANNER = b"SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8\r\n"
KNOWN_REPLAY = {
    "60db13d414076ac4e800d04b47aee064456f662aba325aaa39096e1b58ba3ad0",
    "a8ee3ce0cfd37e6683dc0fddb888d0b989ec89eea7a1259bf5ff80dfbc063b2d",
    "ca4ccad65913a2b7d1bb49df419d03624db80236046e2ed8fbb9c1dbe033b954",
    "5895b6d0263b3a901db1849823ab8ded2cf59d78ad1c183814fd72ea5523535b",
    "13b11dd0b255407afd46119758e44315c7a895cf88169c38cc846afd00b7a471",
    "ff703fba7188d5664558ae839bbb5db7a2e62242bd54e7a39ba5de94bcf6a009",
    "5ec168fd04dbcf75f979d032a5fffc0b85e085b55af59f66c726d2427b844073",
    "c001c006cad222b23e94d6628ab0ff1999a935839015905180c0660cb5c7e842",
    "a59ab1c09435bae8e30ccfe2fff357fad9b6deb76ae40b2a74d8677dbfa04a62",
}
KNOWN_REAL = {
    "b8d895ced92c0ac0e171cd2ef5ef01ba3417554a4a6480d331ccc2be3ded0f6b",
    "a764003173480b54c96167883adb6b55cf7cfd1d415055aedff2e2c8a8147d03",
    "f83898df0bef57a4ee24985ba598ac17fccb0c0d333cc4af1dd92be14bc23aa5",
    "44e405bcf4e11ab5b846e58ba0bf6dabd23dcc9e367cae17cb0c91b5b3b3fc44",
    "1db5b783ccd48cd4a4b056ea4e25163d683606ad71f3174652b9625c5cd29d4c",
    "7945c61a6d581ac3004bbbe4731e8938974e1873de9b9810a78b5a8827c22c1f",
    "142ef7541e82e0e40b482ae311aca1329f543314bdedc683fd8ca2d9b856fc9d",
    "e3a3921c0d519a3f04f044530bac6435c9863b0f6817162bd1617acd65bc9751",
    "c9b826164cf0392a2d1d31cb2601ced1037c2f4c44af0eaf774561140f66dd23",
}

def errname(e):
    try:
        import errno
        return errno.errorcode.get(e, str(e))
    except Exception:
        return str(e)

def recv_all(s, t, limit=65536):
    d = b""; end = time.time() + t
    while len(d) < limit and time.time() < end:
        try:
            s.settimeout(max(0.01, end - time.time()))
            x = s.recv(4096)
        except Exception:
            break
        if not x:
            break
        d += x
    return d

def recv_until(s, marker, t, limit=65536):
    d = b""; end = time.time() + t
    while marker not in d and len(d) < limit and time.time() < end:
        try:
            s.settimeout(max(0.01, end - time.time()))
            x = s.recv(4096)
        except Exception:
            break
        if not x:
            break
        d += x
    return d

# ---------------- HTTP abs-form case -------------------------------------
def http_case(s, rec):
    reqs = (
        b"GET http://127.0.0.1:3456/version HTTP/1.1\r\nHost: 127.0.0.1:3456\r\nConnection: keep-alive\r\n\r\n"
        + ("GET http://127.0.0.1:3456/version?i9465=%s HTTP/1.1\r\nHost: 127.0.0.1:3456\r\nConnection: keep-alive\r\n\r\n" % NONCE).encode()
        + b"GET http://127.0.0.1:20001/debug/pprof/cmdline HTTP/1.1\r\nHost: 127.0.0.1:20001\r\nConnection: keep-alive\r\n\r\n"
        + b"GET http://127.0.0.1:20002/ HTTP/1.1\r\nHost: 127.0.0.1:20002\r\nConnection: keep-alive\r\n\r\n"
    )
    try:
        s.sendall(reqs)
        rec["sent"] = len(reqs)
        data = recv_until(s, b"\r\n\r\n", 1.0, 8192)
        if b"\r\n\r\n" not in data:
            rec["http_head_short"] = data[:200].decode("latin1", "replace")
        data += recv_all(s, 3.0, 60000)
        rec["http_len"] = len(data)
        rec["http_raw"] = data[:3000].decode("latin1", "replace")
        rec["http_sha256"] = hashlib.sha256(data).hexdigest()
        rec["http_status_lines"] = [l for l in data.decode("latin1", "replace").split("\r\n")
                                    if l.startswith("HTTP/")]
        rec["http_cmdline_hit"] = ("cmdline" in data.decode("latin1", "replace") or
                                    "argus" in data.decode("latin1", "replace"))
        rec["http_nonce_seen"] = NONCE in data.decode("latin1", "replace")
        rec["http_has_1_4_1"] = ("1.4.1-20250311201057" in data.decode("latin1", "replace"))
        rec["http_has_1_13_0"] = ("1.13.0" in data.decode("latin1", "replace"))
    except Exception as e:
        rec["http_err"] = type(e).__name__ + ":" + str(e)[:80]
    rec["kind"] = "open_http"
    emit_kind(rec)

# ---------------- SSH CONNECT + banner + KEX case -----------------------
class Buf:
    def __init__(self, s, initial=b""):
        self.s = s; self.b = initial
    def need(self, n, timeout):
        end = time.time() + timeout
        while len(self.b) < n and time.time() < end:
            try:
                self.s.settimeout(max(0.01, end - time.time()))
                x = self.s.recv(65536)
            except Exception:
                return False
            if not x:
                return False
            self.b += x
        return len(self.b) >= n
    def take(self, n):
        d = self.b[:n]; self.b = self.b[n:]; return d

def ssh_read_packet(buf, timeout):
    if not buf.need(4, timeout):
        return None
    (plen,) = struct.unpack(">I", buf.b[:4])
    if plen < 5 or plen > 40000:
        raise ValueError("bad plen %d" % plen)
    if not buf.need(4 + plen, timeout):
        return None
    pkt = buf.take(4 + plen)
    pad = pkt[4]
    payload = pkt[5:4 + plen - pad]
    return payload

def ssh_send_packet(s, payload):
    plen0 = len(payload) + 1
    pad = 8 - ((4 + plen0) % 8)
    if pad < 4:
        pad += 8
    pkt = struct.pack(">I", plen0 + pad) + bytes([pad]) + payload + os.urandom(pad)
    s.sendall(pkt)

def parse_namelist(p, off):
    (ln,) = struct.unpack(">I", p[off:off + 4]); off += 4
    return p[off:off + ln].decode("latin1"), off + ln

def parse_kexinit(p):
    off = 17
    names = []
    for _ in range(10):
        v, off = parse_namelist(p, off)
        names.append(v)
    return names

def nl(s):
    b = s.encode()
    return struct.pack(">I", len(b)) + b

def blob_name(b):
    (ln,) = struct.unpack(">I", b[:4])
    return b[4:4 + ln].decode("latin1")

def ssh_case(s, port, rec):
    rec["target_port"] = port
    hdr = ("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
           "Proxy-Connection: keep-alive\r\n\r\n" % (port, port)).encode()
    try:
        s.sendall(hdr + CLIENT_BANNER)
        rec["presend"] = len(hdr) + len(CLIENT_BANNER)
        head = recv_until(s, b"\r\n\r\n", 1.5, 8192)
        hi = head.find(b"\r\n\r\n")
        rec["head"] = (head[:hi] if hi >= 0 else head[:200]).decode("latin1", "replace")[:300]
        rest = head[hi + 4:] if hi >= 0 else b""
        rec["head_ok"] = (hi >= 0 and b" 200" in head.split(b"\r\n", 1)[0])
        # read banner line (server speaks first in SSH)
        buf = Buf(s, rest)
        banner = None
        end = time.time() + 5.0
        while time.time() < end:
            if not buf.need(1, 0.5):
                continue
            i = buf.b.find(b"\n")
            if i >= 0:
                banner = buf.take(i + 1)
                break
            if len(buf.b) > 200:
                banner = buf.take(len(buf.b)); break
        rec["banner_len"] = len(banner) if banner else 0
        rec["banner_raw"] = (banner or b"")[:200].decode("latin1", "replace")
        rec["banner_echoed"] = bool(banner and (b"OpenSSH_10.2p1" in banner))
        if not banner or b"SSH-" not in banner:
            rec["kind"] = "open_ssh_no_banner"
            rec["post_len"] = rec["banner_len"]
            emit_kind(rec)
            return
        bl = ""
        for line in banner.split(b"\n"):
            if line.strip().startswith(b"SSH-"):
                bl = line.strip().decode("latin1", "replace")
                break
        rec["server_banner"] = bl[:120]
        # read server KEXINIT (and anything before it)
        kx = None
        end = time.time() + 4.0
        while time.time() < end:
            try:
                p = ssh_read_packet(buf, max(0.1, end - time.time()))
            except Exception as e:
                rec["kex_pkt_err"] = type(e).__name__ + ":" + str(e)[:60]; break
            if p is None:
                break
            if p and p[0] == 20:
                kx = p; break
            if p and p[0] == 1:
                rec["disconnect"] = p[1:200].decode("latin1", "replace"); break
        if kx is None:
            rec["kind"] = "open_ssh_banner_no_kexinit"
            rec["tail"] = buf.b[:200].decode("latin1", "replace")
            emit_kind(rec); return
        rec["server_kexinit"] = True
        try:
            names = parse_kexinit(kx)
        except Exception as e:
            rec["kexinit_parse_err"] = type(e).__name__ + ":" + str(e)[:60]
            emit_kind(rec); return
        rec["server_kex_algs"] = names[0][:600]
        rec["server_hostkey_algs"] = names[1][:300]
        rec["server_ciphers"] = names[2][:300]
        rec["server_macs"] = names[4][:200]
        rec["server_comp"] = names[6][:120]

        kex_cands = ["diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1"]
        kex_use = None
        offered = names[0].split(",")
        for c in kex_cands:
            if c in offered:
                kex_use = c; break
        if kex_use is None:
            rec["kind"] = "open_ssh_kex_unsupported"
            rec["kex_offered"] = names[0][:300]
            emit_kind(rec); return
        hk_use = names[1].split(",")[0] if names[1] else ""
        ci = names[2].split(",")[0] if names[2] else ""
        mi = names[4].split(",")[0] if names[4] else ""
        our = [kex_use, hk_use, ci, ci, mi, mi, "none", "none", "", ""]
        payload = bytes([20]) + os.urandom(16)
        for x in our:
            payload += nl(x)
        payload += b"\x00\x00"
        try:
            ssh_send_packet(s, payload)
            # KEXDH_INIT: e = 2^x mod p (group14 RFC3526 2048-bit)
            P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
                    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
                    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
                    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
                    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
                    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
                    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
                    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
            x = int.from_bytes(os.urandom(32), "big")
            e = pow(2, x, P)
            eb = e.to_bytes((e.bit_length() + 7) // 8, "big")
            if eb[0] & 0x80:
                eb = b"\x00" + eb
            p30 = bytes([30]) + struct.pack(">I", len(eb)) + eb
            ssh_send_packet(s, p30)
            kexok = False
            kreply = None
            end = time.time() + 5.0
            while time.time() < end:
                pp = ssh_read_packet(buf, max(0.1, end - time.time()))
                if pp is None:
                    break
                if pp[0] == 31:
                    kreply = pp; kexok = True; break
                if pp[0] == 1:
                    rec["disconnect"] = pp[1:200].decode("latin1", "replace"); break
                if pp[0] == 2:
                    rec["ignore_rcvd"] = True; continue
            if not kreply:
                rec["kind"] = "open_ssh_kexdh_no_reply"
                emit_kind(rec); return
            # parse KEXDH_REPLY: 31, string K_S, mpint f, string sig
            off = 1
            (ln,) = struct.unpack(">I", kreply[off:off + 4]); off += 4
            ks = kreply[off:off + ln]; off += ln
            (lnf,) = struct.unpack(">I", kreply[off:off + 4]); off += 4
            fbytes = kreply[off:off + lnf]; off += lnf
            (lns,) = struct.unpack(">I", kreply[off:off + 4]); off += 4
            sig = kreply[off:off + lns]
            rec["host_key_type"] = blob_name(ks)
            rec["host_key_sha256"] = hashlib.sha256(ks).hexdigest()
            rec["host_key_blob_len"] = len(ks)
            rec["sig_type"] = blob_name(sig) if len(sig) >= 4 else ""
            rec["matches_replay_key"] = rec["host_key_sha256"] in KNOWN_REPLAY
            rec["matches_known_real_ssh"] = rec["host_key_sha256"] in KNOWN_REAL
            rec["kex_ok"] = True
            rec["kind"] = "open_ssh_kex"
        except Exception as e:
            rec["kex_err"] = type(e).__name__ + ":" + str(e)[:100]
            rec["kind"] = "open_ssh_kex_err"
        emit_kind(rec)
    except Exception as e:
        rec["ssh_err"] = type(e).__name__ + ":" + str(e)[:100]
        rec["kind"] = "open_ssh_err"
        emit_kind(rec)

def handle_open(sock, case_idx):
    # socket is already connected (nonblocking connect completed)
    rec = {"event": "OPEN", "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
           "seq": case_idx, "nonce": NONCE}
    try:
        # nonblocking -> blocking with timeouts
        sock.setblocking(True)
        if case_idx % 2 == 0:
            http_case(sock, rec)
        else:
            port = SSH_PORTS[case_idx % len(SSH_PORTS)]
            ssh_case(sock, port, rec)
    except Exception as e:
        rec["handler_err"] = type(e).__name__ + ":" + str(e)[:100]
        emit_kind(rec)
    finally:
        try: sock.close()
        except Exception: pass

# ---------------- main monitor loop -------------------------------------
def main():
    sel = selectors.DefaultSelector()
    pending = {}
    start = time.time(); deadline = start + DUR
    next_launch = time.monotonic()
    interval = 1.0 / RATE
    total = 0; opens = 0; fails = 0
    streak = 0; streaks = {}
    per_sec = {}
    open_seq = 0
    endcheck = None
    next_progress = 60.0

    emit({"event": "START", "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
          "dur": DUR, "rate": RATE, "conn_to": CONN_TO,
          "host": HOST, "port": PORT, "nonce": NONCE, "tag": TAG})
    # sanity control: one blocking connect to 1.1.1.1:443 (network alive)
    try:
        cs = socket.socket(); cs.settimeout(3); cs.connect(("1.1.1.1", 443)); cs.close()
        emit({"event": "CONTROL_NET", "ok": True})
    except Exception as e:
        emit({"event": "CONTROL_NET", "ok": False, "err": type(e).__name__})

    while time.time() < deadline:
        now_m = time.monotonic()
        while now_m >= next_launch and len(pending) < max(8, int(RATE * CONN_TO) + 4):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                rc = s.connect_ex((HOST, PORT))
                if rc != 0:
                    # EINPROGRESS expected; other errors
                    if rc not in (115, 11):
                        fails += 1; total += 1
                        s.close()
                    else:
                        pending[s] = time.monotonic()
                        sel.register(s, selectors.EVENT_WRITE)
                else:
                    # immediately connected (rare on loopback? treat as OPEN)
                    pending[s] = time.monotonic()
                    sel.register(s, selectors.EVENT_WRITE)
            except Exception:
                pass
            next_launch += interval
            if next_launch < now_m - 5:
                next_launch = now_m
            total += 1
        try:
            evs = sel.select(timeout=0.004)
        except Exception:
            evs = []
        for key, mask in evs:
            s = key.fileobj
            t0 = pending.pop(s, None)
            try: sel.unregister(s)
            except Exception: pass
            if t0 is None:
                try: s.close()
                except Exception: pass
                continue
            try:
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            except Exception:
                err = -1
            rtt = round((time.monotonic() - t0) * 1000, 2)
            sec = str(int(time.time() - start))
            d = per_sec.setdefault(sec, {"tries": 0, "open": 0, "fail": 0, "errs": {}})
            d["tries"] += 1
            if err == 0:
                opens += 1; d["open"] += 1
                streak = 0
                emit({"event": "OPEN!",
                      "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
                      "rtt_ms": rtt, "seq": open_seq, "nonce": NONCE})
                with _KLOCK:
                    OPEN_EVENTS.append({"seq": open_seq, "rtt_ms": rtt,
                                        "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())})
                ci = open_seq; open_seq += 1
                threading.Thread(target=handle_open, args=(s, ci), daemon=True).start()
                # do not close here (handler owns it)
            else:
                fails += 1; d["fail"] += 1
                nm = errname(err)
                d["errs"][nm] = d["errs"].get(nm, 0) + 1
                streak += 1
                try: s.close()
                except Exception: pass
        # timeouts
        nm = time.monotonic()
        for s in list(pending):
            t0 = pending[s]
            if nm - t0 > CONN_TO:
                pending.pop(s, None)
                try: sel.unregister(s)
                except Exception: pass
                try: s.close()
                except Exception: pass
                fails += 1
                sec = str(int(time.time() - start))
                d = per_sec.setdefault(sec, {"tries": 0, "open": 0, "fail": 0, "errs": {}})
                d["tries"] += 1; d["fail"] += 1; d["errs"]["ETIMEDOUT"] = d["errs"].get("ETIMEDOUT", 0) + 1
                streak += 1
        # streak histogram update
        if streak:
            buckets = [1, 5, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000]
            b = ">10000"
            for x in buckets:
                if streak < x:
                    b = "<%d" % x; break
            streaks[b] = streaks.get(b, 0) + (1 if getattr(main, "_last_streak", 0) == 0 else 0) if False else streaks.get(b, 0)
        main._last_streak = streak
        # emit per-second aggregates occasionally
        for k in list(per_sec):
            if int(k) % 1 == 0 and int(k) <= int(time.time() - start) - 1:
                emit({"event": "PER_SEC", "sec": k, **per_sec.pop(k)})
        if time.time() - start >= next_progress:
            next_progress += 60.0
            emit({"event": "PROGRESS", "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
                  "elapsed": round(time.time() - start, 1), "total": total,
                  "opens": opens, "fails": fails, "kinds": dict(KINDS)})
        if time.time() - start > 290 and endcheck is None:
            endcheck = True
    # final aggregates
    for k, v in per_sec.items():
        emit({"event": "PER_SEC", "sec": k, **v})
    elapsed = round(time.time() - start, 1)
    emit({"event": "END", "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
          "total": total, "opens": opens, "fails": fails,
          "last_streak": streak, "elapsed": elapsed})
    summ = {"nonce": NONCE, "intent": 9465, "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "host": HOST, "port": PORT, "dur": DUR, "rate": RATE, "conn_to": CONN_TO,
            "total": total, "opens": opens, "fails": fails,
            "kinds": dict(KINDS), "elapsed": elapsed,
            "open_events": OPEN_EVENTS[-200:]}
    print("SUMMARY_9465 " + json.dumps(summ, ensure_ascii=False), flush=True)

if __name__ == "__main__":
    main()
