#!/usr/bin/env python3
"""Intent 9324: is port 60934's Cloudflare HTTP 200 a real front-end service or a
destination-agnostic canned replay?

Fact 9309 (run 51610366243) showed that of 32 probed high-band sample ports only
127.0.0.1:60934 returned a non-hollow response (555B, HTTP 200, Cf-Ray
8e680b017f985c41-AMS, Content-Type text/plain, Content-Length 8), which looks
identical to the Judge0 /version template seen on 127.0.0.1:3456.  The response
observed there even carried the SAME Cf-Ray, X-Request-Id and Etag as the 3456
/version reply -> strong suspicion of a fixed replay template.

On every detected 8888 CONNECT window this probe fires (one pipelined write:
CONNECT + request, same socket) a family of requests to 60934 with unique nonces
in query / path / Host header / custom header, plus identical repeats and
same-timing controls (closed 127.0.0.1:1, known service 127.0.0.1:3456, neighbour
60935).  It records status, length, header block, Cf-Ray / Etag / X-Request-Id,
body sha256 and arrival times, and summarises whether anything varies per request
(real service) or everything is byte-identical (fixed replay template).

Read-only: SOCKS5 + CONNECT + GET only.
"""
import json
import os
import socket
import struct
import threading
import time
import hashlib
import datetime
import random
import string

IP = "124.64.9.117"
PORT = 8888
HOPS = [("8.130.90.177", 999), ("47.91.29.151", 8585), ("47.116.126.57", 1080),
        ("139.224.195.153", 8000), ("39.102.213.50", 9080), ("8.148.24.225", 4000),
        ("121.43.154.123", 80)]
BASE = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
OUT = os.environ.get("OUT_JSONL", os.path.join(BASE, "results_9324.jsonl"))
DEADLINE = float(os.environ.get("DEADLINE_S", "1200"))
WINDOW_MAX = int(os.environ.get("WINDOW_MAX", "60"))
DRAIN_S = float(os.environ.get("DRAIN_S", "4.0"))
T0 = time.monotonic()
NONCE_BASE = "I9324_%d" % int(time.time())
lock = threading.Lock()
stats = {"windows": 0, "requests": 0, "records": 0}
_win_counter = [0]


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def rand_token(n=8):
    return ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def log_rec(rec):
    with lock:
        stats["records"] += 1
        with open(OUT, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print("J9324 " + json.dumps(rec, ensure_ascii=False)[:1500], flush=True)


def recvn(s, n, t):
    d = b''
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


def socks5_open(hop, timeout=7.0):
    """SOCKS5 to hop -> CONNECT 124.64.9.117:8888. Returns socket."""
    h, p = hop
    s = socket.create_connection((h, p), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b'\x05\x01\x00')
    g = recvn(s, 2, timeout)
    if g != b'\x05\x00':
        s.close()
        raise Exception('greet:' + repr(g[:4]))
    s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(IP) + struct.pack('!H', PORT))
    hd = recvn(s, 4, timeout)
    if len(hd) < 4:
        s.close()
        raise Exception('srep-short:' + repr(hd))
    if hd[1] != 0:
        s.close()
        raise Exception('srep:%d' % hd[1])
    if hd[3] == 1:
        recvn(s, 6, timeout)
    elif hd[3] == 4:
        recvn(s, 18, timeout)
    elif hd[3] == 3:
        n = recvn(s, 1, timeout)
        if n:
            recvn(s, n[0] + 2, timeout)
    return s


def drain_until(s, secs, maxbytes=262144):
    """Read until EOF / Content-Length satisfied / secs elapsed. Record arrivals."""
    t0 = time.time()
    buf = b''
    arrivals = []
    err = None
    end = t0 + secs
    clen = None
    while len(buf) < maxbytes and time.time() < end:
        if clen is None and b'\r\n\r\n' in buf:
            parts = buf.split(b'\r\n\r\n', 1)
            if len(parts) == 2 and b'HTTP/' in parts[1]:
                head = parts[1].split(b'\r\n\r\n', 1)[0].decode('latin1', 'replace')
                for line in head.split('\r\n')[1:]:
                    if line.lower().startswith('content-length:'):
                        try:
                            clen = int(line.split(':', 1)[1].strip())
                        except Exception:
                            clen = -1
                        break
                if clen is None:
                    clen = -1
        if clen and clen > 0 and b'\r\n\r\n' in buf:
            rest = buf.split(b'\r\n\r\n', 1)[1]
            if b'\r\n\r\n' in rest:
                body = rest.split(b'\r\n\r\n', 1)[1]
                if len(body) >= clen:
                    break
        s.settimeout(max(0.05, end - time.time()))
        try:
            c = s.recv(8192)
        except (socket.timeout, TimeoutError):
            break
        except Exception as e:
            err = type(e).__name__ + ':' + str(e)[:60]
            break
        if not c:
            err = 'EOF'
            break
        arrivals.append([round(time.time() - t0, 3), len(c)])
        buf += c
    return {"len": len(buf), "arrivals": arrivals[:40], "err": err,
            "elapsed": round(time.time() - t0, 3), "buf": buf}


def hdr_get(head, name):
    for line in head.split('\r\n')[1:]:
        if line.lower().startswith(name.lower() + ':'):
            return line.split(':', 1)[1].strip()
    return None


def parse_resp(buf):
    out = {}
    if b'\r\n\r\n' not in buf:
        out['conn_head'] = buf[:200].decode('latin1', 'replace')
        out['conn_200'] = b' 200' in buf.split(b'\r\n')[0]
        out['dest_len'] = 0
        out['body_len'] = 0
        return out
    h0, _, rest = buf.partition(b'\r\n\r\n')
    out['conn_head'] = h0.decode('latin1', 'replace')[:200]
    out['conn_200'] = b' 200' in h0.split(b'\r\n')[0]
    out['dest_len'] = len(rest)
    if b'\r\n\r\n' in rest:
        h1, _, body = rest.partition(b'\r\n\r\n')
        h1s = h1.decode('latin1', 'replace')
        out['dest_head'] = h1s[:1600]
        out['dest_status'] = h1s.split('\r\n')[0][:120]
        out['body_len'] = len(body)
        out['body_sha256'] = hashlib.sha256(body).hexdigest()
        out['body_preview'] = body[:400].decode('latin1', 'replace')
        out['cf_ray'] = hdr_get(h1s, 'Cf-Ray')
        out['server'] = hdr_get(h1s, 'Server')
        out['etag'] = hdr_get(h1s, 'Etag')
        out['x_request_id'] = hdr_get(h1s, 'X-Request-Id')
        out['x_judge0_region'] = hdr_get(h1s, 'X-Judge0-Region')
        out['date_hdr'] = hdr_get(h1s, 'Date')
    else:
        out['dest_head'] = rest[:400].decode('latin1', 'replace')
        out['body_len'] = 0
    return out


def conn(target):
    return ("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode()


def get(path, host, extra=""):
    return ("GET %s HTTP/1.1\r\nHost: %s\r\n%sConnection: keep-alive\r\n\r\n"
            % (path, host, extra)).encode()


def build_cases(tok):
    n1 = NONCE_BASE + "_" + tok
    n2 = NONCE_BASE + "_" + tok + "b"
    cases = []
    d = "127.0.0.1:60934"
    # (a) exact repeat of the fact 9309 origin-form probe: GET /version
    cases.append(("60934_version_plain_a", conn(d) + get("/version", d)))
    cases.append(("60934_version_plain_b", conn(d) + get("/version", d)))
    # (b) unique nonce in query on the same path
    cases.append(("60934_version_q_n1", conn(d) + get("/version?n=" + n1, d)))
    cases.append(("60934_version_q_n2", conn(d) + get("/version?n=" + n2, d)))
    # (c) nonce in path
    cases.append(("60934_path_n1", conn(d) + get("/" + n1, d)))
    cases.append(("60934_path_deep_n1", conn(d) + get("/version/" + n1 + "/x", d)))
    # (d) Host header variant with nonce
    cases.append(("60934_host_nonce", conn(d) + get("/version", n1 + ".example.com")))
    # (e) custom header nonce
    cases.append(("60934_hdr_nonce", conn(d) + get("/version", d, "X-Nonce: " + n1 + "\r\n")))
    # (f) absolute-form request
    cases.append(("60934_absform", conn(d) + get("http://127.0.0.1:60934/version?n=" + n1, d)))
    # (g) same-timing controls
    cases.append(("ctl_closed_1", conn("127.0.0.1:1") + get("/?n=" + n1, "127.0.0.1:1")))
    cases.append(("ctl_3456_version", conn("127.0.0.1:3456") + get("/version?n=" + n1, "127.0.0.1:3456")))
    cases.append(("ctl_3456_languages", conn("127.0.0.1:3456") + get("/languages?n=" + n1, "127.0.0.1:3456")))
    cases.append(("ctl_60935_neighbour", conn("127.0.0.1:60935") + get("/version?n=" + n1, "127.0.0.1:60935")))
    cases.append(("ctl_closed_65534", conn("127.0.0.1:65534") + get("/?n=" + n1, "127.0.0.1:65534")))
    return cases, n1


def fire_one(hop, wtag, name, payload, nc, ts0):
    rec = {"hop": "%s:%d" % hop, "case": name, "ts": now(), "wtag": wtag,
           "payload_len": len(payload),
           "payload_sha": hashlib.sha256(payload).hexdigest()[:16], "nonce": nc}
    s = None
    try:
        s = socks5_open(hop, 7.0)
        rec["socks_ok"] = True
        t0 = time.time()
        s.sendall(payload)
        rec["t_sent"] = round(time.time() - t0, 3)
        r = drain_until(s, DRAIN_S)
        rec["len"] = r["len"]
        rec["arrivals"] = r["arrivals"]
        rec["err"] = r["err"]
        rec["elapsed"] = r["elapsed"]
        p = parse_resp(r["buf"])
        rec.update(p)
    except Exception as e:
        rec["socks_err"] = type(e).__name__ + ":" + str(e)[:80]
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    rec["t_rel"] = round(time.time() - ts0, 2)
    with lock:
        stats["requests"] += 1
    log_rec(rec)
    return rec


def find_window(hop, timeout=4.0):
    """Pipelined probe of 127.0.0.1:3456 /version: returns parsed rec if window open."""
    payload = conn("127.0.0.1:3456") + get("/version?probe=1", "127.0.0.1:3456")
    rec = {"hop": "%s:%d" % hop, "case": "_window_probe", "ts": now(),
           "payload_len": len(payload)}
    s = None
    try:
        s = socks5_open(hop, timeout)
        rec["socks_ok"] = True
        s.sendall(payload)
        r = drain_until(s, 2.5)
        p = parse_resp(r["buf"])
        rec.update(p)
        rec["len"] = r["len"]
        rec["err"] = r["err"]
        opened = bool(p.get("conn_200")) and (p.get("body_len", 0) > 0 or p.get("dest_len", 0) > 0)
        rec["open"] = opened
        return opened, rec
    except Exception as e:
        rec["socks_err"] = type(e).__name__ + ":" + str(e)[:80]
        rec["open"] = False
        return False, rec
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def fire_window(hop, wtag, tok):
    cases, n1 = build_cases(tok)
    ts0 = time.time()
    threads = []
    recs = []
    for name, payload in cases:
        t = threading.Thread(target=lambda nm=name, pl=payload: recs.append(
            fire_one(hop, wtag, nm, pl, n1, ts0)), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=DRAIN_S + 6)
    return len(recs)


def hop_loop(hop, deadline):
    while time.time() < deadline and stats["windows"] < WINDOW_MAX:
        opened, probe = find_window(hop, 6.0)
        if not opened:
            time.sleep(0.3)
            continue
        with lock:
            stats["windows"] += 1
            _win_counter[0] += 1
            w = _win_counter[0]
        tok = rand_token()
        wtag = "%s:%d|w%d|%s" % (hop[0], hop[1], w, now())
        with lock:
            with open(OUT, "a") as f:
                f.write(json.dumps(dict(probe, wtag=wtag, window=True), ensure_ascii=False) + "\n")
        print("WINDOW9324 " + json.dumps({"wtag": wtag, "t": round(time.monotonic() - T0, 1),
                                          "probe": {k: probe.get(k) for k in
                                                    ("dest_status", "body_len", "cf_ray", "etag",
                                                     "x_request_id", "body_preview")}},
                                         ensure_ascii=False), flush=True)
        fire_window(hop, wtag, tok)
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
    windows = [r for r in recs if r.get("window")]
    cases = [r for r in recs if not r.get("window") and not r.get("case", "").startswith("_window")]
    by_case = {}
    for r in cases:
        by_case.setdefault(r.get("case"), []).append(r)
    var = {}
    for name, rs in by_case.items():
        keys = set()
        for r in rs:
            keys.add((r.get("dest_status"), r.get("body_len"), r.get("body_sha256"),
                      r.get("cf_ray"), r.get("etag"), r.get("x_request_id"), r.get("server"),
                      r.get("date_hdr"), r.get("err")))
        var[name] = {"n": len(rs), "distinct": len(keys),
                     "samples": [{"hop": r.get("hop"), "wtag": r.get("wtag"),
                                  "dest_status": r.get("dest_status"),
                                  "body_len": r.get("body_len"),
                                  "body_sha256": (r.get("body_sha256") or "")[:16],
                                  "cf_ray": r.get("cf_ray"), "etag": r.get("etag"),
                                  "x_request_id": r.get("x_request_id"),
                                  "server": r.get("server"), "date": r.get("date_hdr"),
                                  "body_preview": (r.get("body_preview") or "")[:60],
                                  "err": r.get("err")}
                                 for r in rs[:3]]}
    summary = {"nonce_base": NONCE_BASE, "windows": stats["windows"],
               "requests": stats["requests"], "records": stats["records"],
               "elapsed_s": round(time.monotonic() - T0, 1),
               "window_count": len(windows),
               "case_variation": var,
               "by_case_counts": {k: len(v) for k, v in by_case.items()}}
    print("SUMMARY_9324 " + json.dumps(summary, ensure_ascii=False)[:30000], flush=True)
    with open(os.path.join(BASE, "summary_9324.json"), "w") as f:
        json.dump(summary, f, ensure_ascii=False, indent=1)


def main():
    print("START9324 " + json.dumps({"nonce_base": NONCE_BASE, "deadline_s": DEADLINE,
                                     "hops": ["%s:%d" % h for h in HOPS],
                                     "out": OUT, "ts": now()}), flush=True)
    deadline = time.time() + DEADLINE
    ths = [threading.Thread(target=hop_loop, args=(hp, deadline), daemon=True) for hp in HOPS]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    summarize()


if __name__ == "__main__":
    main()
