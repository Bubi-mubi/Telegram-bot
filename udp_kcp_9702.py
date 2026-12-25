#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Intent 9702: fixed rerun of intent 9187 hop-free UDP/KCP probe (run 51686191567).

Fixes over 63073dd6:
  - kcp_fec(conv, 0) TypeError (int payload) -> proper payload.
  - full_scan: retry on BlockingIOError instead of skipping the rest of the chunk
    (previously ports 37842..38912 were never sent), add a final drain wait.
  - ICMP port-unreachable sniff: try SOCK_RAW then unprivileged SOCK_DGRAM
    IPPROTO_ICMP; record which path is available.
  - add connected-UDP controls: DNS 1.1.1.1:53 (expect reply) and
    1.1.1.1:9999 (expect ECONNREFUSED) to prove the runner can receive
    ICMP-based refusal through a connected socket at all.
  - candidate connected probes repeated 2x; 20 candidate ports x 4 variants.
  - UDP ASSOCIATE relay phase now runs to completion for all 11 hops.
Read-only probing only.
"""
import os, sys, socket, struct, json, time, select, threading

TARGET = os.environ.get("TARGET", "124.64.9.117")
DEADLINE_S = float(os.environ.get("DEADLINE_S", "1200"))
TAG = "i9702-runner"
NONCE = int(time.time())
OUT = os.environ.get("OUT", "udp_kcp_9702.jsonl")

CAND_PORTS = [22, 80, 123, 443, 3456, 5005, 8888, 20001, 20002, 22613, 25526,
              31017, 34567, 63891, 64097, 64098, 8080, 5000, 5454, 9000]

UASSOC_HOPS = ["103.236.190.197:1080", "163.47.37.190:1080", "37.44.209.68:1080",
               "49.150.29.227:1080", "78.154.184.205:1080", "148.230.168.184:1080",
               "183.106.215.208:1080", "57.128.231.218:1006", "57.128.231.218:1007",
               "8.217.103.13:31406", "177.20.176.77:1080"]

STATS = {"chunks": 0, "ports_sent": 0, "send_errs": 0, "udp_responses": 0,
         "icmp_unreach": 0, "refused": 0, "timeouts": 0, "uassoc_tried": 0,
         "uassoc_ok": 0, "uassoc_resp": 0}

_emit_lock = threading.Lock()

def emit(obj):
    obj.setdefault("tag", TAG)
    with _emit_lock:
        print("K9187 " + json.dumps(obj, ensure_ascii=False), flush=True)


def kcp_seg(conv, payload=b"i9187", cmd=81, sn=0, una=0, wnd=128, ts=None):
    ts = int(time.time() * 1000) & 0xffffffff if ts is None else ts
    return struct.pack("<IBBHIIII", conv & 0xffffffff, cmd, 0, wnd, ts, sn, una,
                       len(payload)) + payload


def kcp_fec(conv, payload=b"i9187", seqid=0):
    seg = kcp_seg(conv, payload)
    return struct.pack("<IHH", seqid, 0xf1, len(seg)) + seg


def conv_for(port):
    return (0x1337A597 ^ port) & 0xffffffff


def parse_kcp_header(d):
    """Best-effort decode of a KCP header: conv(4LE) cmd frg wnd ts sn una len."""
    if len(d) < 24:
        return None
    conv, cmd, frg, wnd, ts, sn, una, ln = struct.unpack("<IBBHIIII", d[:24])
    return {"conv": conv, "cmd": cmd, "frg": frg, "wnd": wnd, "ts": ts,
            "sn": sn, "una": una, "len": ln, "total": len(d)}


def control_dns():
    res = {}
    q = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")
    for srv in (("1.1.1.1", 53), ("8.8.8.8", 53)):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3.0)
        try:
            s.sendto(q, srv); d, a = s.recvfrom(2048)
            res["%s:%d" % srv] = {"len": len(d)}
        except Exception as e:
            res["%s:%d" % srv] = {"err": type(e).__name__}
        finally:
            s.close()
    return res


def connected_controls():
    """Prove the runner's connected UDP can observe reply and ECONNREFUSED."""
    out = {}
    q = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")
    # expected reply
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3.0)
    try:
        s.connect(("1.1.1.1", 53)); s.send(q); d = s.recv(2048)
        out["dns_1.1.1.1:53"] = {"resp_len": len(d)}
    except Exception as e:
        out["dns_1.1.1.1:53"] = {"err": type(e).__name__}
    finally:
        s.close()
    # expected ECONNREFUSED (closed UDP port on a reachable host)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3.0)
    try:
        s.connect(("1.1.1.1", 9999)); s.send(b"i9702ctl"); d = s.recv(1024)
        out["closed_1.1.1.1:9999"] = {"resp_len": len(d)}
    except ConnectionRefusedError:
        out["closed_1.1.1.1:9999"] = {"conn_refused": True}
    except Exception as e:
        out["closed_1.1.1.1:9999"] = {"err": type(e).__name__}
    finally:
        s.close()
    return out


def egress():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("1.1.1.1", 443))
        ip = s.getsockname()[0]; s.close(); return ip
    except Exception as e:
        return "ERR:" + repr(e)


def open_icmp_sock():
    for kind, proto in (("raw", socket.SOCK_RAW), ("dgram", socket.SOCK_DGRAM)):
        try:
            ic = socket.socket(socket.AF_INET, proto, socket.IPPROTO_ICMP)
            ic.setblocking(False)
            return ic, kind
        except Exception as e:
            err = type(e).__name__ + ":" + str(e)[:60]
    return None, "none:" + err


def full_scan(stop_ts):
    """Hop-free UDP KCP probe across 1..65535 with unconnected socket + ICMP sniff."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setblocking(False)
    except Exception as e:
        emit({"event": "scan_err", "err": repr(e)}); return
    icmp, icmp_kind = open_icmp_sock()
    emit({"event": "icmp_sock", "kind": icmp_kind})
    chunk = 2048
    startsnap = time.time()
    port = 1
    missing = 0
    while port <= 65535 and time.time() < stop_ts:
        hi = min(port + chunk - 1, 65535)
        for p in range(port, hi + 1):
            seg = kcp_seg(conv_for(p), b"i9187", cmd=81, sn=0, una=0)
            tries = 0
            while tries < 20:
                try:
                    s.sendto(seg, (TARGET, p))
                    STATS["ports_sent"] += 1
                    break
                except BlockingIOError:
                    tries += 1
                    time.sleep(0.002)
                except Exception as e:
                    emit({"event": "send_err", "port": p, "err": repr(e)})
                    STATS["send_errs"] += 1
                    missing += 1
                    break
            else:
                STATS["send_errs"] += 1
                missing += 1
        # wait 0.35s for replies / ICMP (drain loop)
        t_end = time.time() + 0.35
        while time.time() < t_end:
            r, _, _ = select.select([s], [], [], 0.05)
            if s in r:
                try:
                    d, a = s.recvfrom(4096)
                    STATS["udp_responses"] += 1
                    emit({"event": "udp_response", "from": list(a), "len": len(d),
                          "hex": d[:120].hex(), "kcp": parse_kcp_header(d)})
                except BlockingIOError:
                    pass
            if icmp is not None:
                ri, _, _ = select.select([icmp], [], [], 0.0)
                if icmp in ri:
                    try:
                        d, a = icmp.recvfrom(4096)
                    except BlockingIOError:
                        d = b""
                    if len(d) >= 8:
                        # raw: IP header present; dgram ICMP socket: starts at ICMP header
                        off = 0
                        if icmp_kind == "raw" and (d[0] >> 4) == 4:
                            off = (d[0] & 0x0f) * 4
                        ic = d[off:]
                        if len(ic) >= 8 and ic[0] == 3 and ic[1] == 3:
                            inner = ic[8:]
                            if len(inner) >= 28:
                                dp = struct.unpack("!H", inner[24:26])[0]
                                STATS["icmp_unreach"] += 1
                                emit({"event": "icmp_unreach", "dst_port": dp,
                                      "from": list(a)})
        STATS["chunks"] += 1
        port = hi + 1
        if STATS["chunks"] % 8 == 0:
            emit({"event": "progress", "sent": STATS["ports_sent"],
                  "udp_resp": STATS["udp_responses"],
                  "icmp_unreach": STATS["icmp_unreach"],
                  "send_errs": STATS["send_errs"],
                  "elapsed": round(time.time() - startsnap, 1)})
    # final drain (2s) for late replies
    t_end = time.time() + 2.0
    while time.time() < t_end:
        r, _, _ = select.select([s], [], [], 0.1)
        if s in r:
            try:
                d, a = s.recvfrom(4096)
                STATS["udp_responses"] += 1
                emit({"event": "udp_response", "from": list(a), "len": len(d),
                      "hex": d[:120].hex(), "kcp": parse_kcp_header(d)})
            except BlockingIOError:
                pass
    emit({"event": "fullscan_done", "sent": STATS["ports_sent"],
          "udp_resp": STATS["udp_responses"], "icmp_unreach": STATS["icmp_unreach"],
          "send_errs": STATS["send_errs"], "missing_ports": missing,
          "elapsed": round(time.time() - startsnap, 1)})
    try: s.close()
    except: pass
    if icmp is not None:
        try: icmp.close()
        except: pass


def connected_probe(port, payloads, to=2.0, tries=2):
    """Connected UDP: distinguishes response vs ECONNREFUSED vs timeout."""
    out = {"port": port, "variant": {}}
    for name, pkt in payloads:
        v = None
        for _ in range(tries):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(to)
            try:
                s.connect((TARGET, port))
                s.send(pkt)
                try:
                    d = s.recv(4096)
                    v = {"resp_len": len(d), "hex": d[:120].hex(),
                         "kcp": parse_kcp_header(d)}
                    STATS["udp_responses"] += 1
                    break
                except socket.timeout:
                    v = {"timeout": True}
                    STATS["timeouts"] += 1
                except ConnectionRefusedError:
                    v = {"conn_refused": True}
                    STATS["refused"] += 1
                    break
            except Exception as e:
                v = {"err": type(e).__name__}
            finally:
                s.close()
        out["variant"][name] = v
    return out


def candidate_phase():
    for p in CAND_PORTS:
        conv = conv_for(p)
        payloads = [("kcp_push", kcp_seg(conv)),
                    ("kcp_fec_data", kcp_fec(conv)),
                    ("kcp_wask", kcp_seg(conv, payload=b"", cmd=83)),
                    ("kcp_ack", kcp_seg(conv, payload=b"", cmd=82)),
                    ("header_only", struct.pack("<IBBHIIII", conv, 81, 0, 128, 0, 0, 0, 0))]
        r = connected_probe(p, payloads)
        emit({"event": "cand_probe", "row": r})


def rx(s, n, to):
    s.settimeout(to); b = b""
    while len(b) < n:
        try: d = s.recv(n - len(b))
        except Exception: break
        if not d: break
        b += d
    return b


def uassoc_relay(hp, to=4.0):
    host, port = hp.rsplit(":", 1); port = int(port)
    s = socket.socket(); s.settimeout(to)
    try:
        s.connect((host, port))
        s.sendall(b"\x05\x01\x00")
        if rx(s, 2, to) != b"\x05\x00":
            return None, s
        s.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack(">H", 0))
        h = rx(s, 4, to)
        if len(h) < 4 or h[1] != 0:
            return None, s
        atyp = h[3]
        if atyp == 1:
            r = rx(s, 6, to); baddr = socket.inet_ntoa(r[:4]); bport = struct.unpack(">H", r[4:6])[0]
        elif atyp == 3:
            n = rx(s, 1, to); nm = rx(s, n[0] if n else 0, to); p = rx(s, 2, to)
            baddr = nm.decode("utf-8", "replace"); bport = struct.unpack(">H", p)[0]
        else:
            return None, s
        relay = (host if baddr in ("0.0.0.0", "::") else baddr, bport)
        return relay, s
    except Exception:
        return None, s


def uassoc_phase():
    for hp in UASSOC_HOPS:
        if time.time() > GLOBAL_DEADLINE:
            break
        STATS["uassoc_tried"] += 1
        relay, ctrl = uassoc_relay(hp)
        if relay is None:
            emit({"event": "uassoc_fail", "hop": hp})
            try: ctrl.close()
            except: pass
            continue
        STATS["uassoc_ok"] += 1
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2.5)
        try:
            q = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("8.8.8.8") + struct.pack(">H", 53) + q, relay)
            d, _ = u.recvfrom(4096); ctrl_len = len(d)
        except Exception:
            ctrl_len = -1
        emit({"event": "uassoc_ok", "hop": hp, "relay": "%s:%d" % relay, "ctrl_len": ctrl_len})
        for p in CAND_PORTS:
            if time.time() > GLOBAL_DEADLINE:
                break
            conv = conv_for(p)
            for name, pkt in (("kcp_push", kcp_seg(conv)), ("kcp_fec_data", kcp_fec(conv))):
                dat = b"\x00\x00\x00\x01" + socket.inet_aton(TARGET) + struct.pack(">H", p) + pkt
                try:
                    u.sendto(dat, relay)
                    d, _ = u.recvfrom(4096)
                    STATS["uassoc_resp"] += 1
                    emit({"event": "uassoc_response", "hop": hp, "port": p,
                          "variant": name, "len": len(d), "hex": d[:120].hex(),
                          "kcp": parse_kcp_header(d)})
                except socket.timeout:
                    pass
                except Exception as e:
                    emit({"event": "uassoc_err", "hop": hp, "port": p,
                          "err": type(e).__name__})
        u.close()
        try: ctrl.close()
        except: pass


GLOBAL_DEADLINE = time.time() + DEADLINE_S

def main():
    emit({"event": "bootstrap", "src": egress(), "uid": os.geteuid(),
          "host": socket.gethostname(), "nonce": NONCE, "deadline_s": DEADLINE_S})
    emit({"event": "control_dns", "res": control_dns()})
    emit({"event": "connected_controls", "res": connected_controls()})
    full_scan(min(time.time() + min(300.0, DEADLINE_S * 0.6), GLOBAL_DEADLINE))
    if time.time() < GLOBAL_DEADLINE:
        candidate_phase()
    if time.time() < GLOBAL_DEADLINE:
        uassoc_phase()
    emit({"event": "SUMMARY_9187", "nonce": NONCE, "stats": STATS,
          "elapsed": round(DEADLINE_S - (GLOBAL_DEADLINE - time.time()), 1)})
    return 0


if __name__ == "__main__":
    sys.exit(main())
