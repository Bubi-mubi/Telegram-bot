#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
i9522: raw SYN packet-variant probe to test whether the host-side SYN-DROP
filter on 124.64.9.117 is sensitive to SYN packet shape.

Variants (each sent as a hand-built IPv4+TCP packet via IP_HDRINCL raw socket):
  a) syn_std          - standard Linux-like SYN (MSS1460,SACK,TS,wscale10) [control]
  b) syn_ecn_ece_cwr  - SYN + ECE + CWR flags
     syn_ecn_ece      - SYN + ECE
  c) syn_opt_none     - SYN with no TCP options
     syn_opt_ts_only  - SYN with TS option only
     syn_opt_mss_sack_ws / syn_opt_mss65495 - MSS/SACK/wscale variants
  d) syn_ipopt_nop / syn_ipopt_ra / syn_ipopt_rr / syn_ipopt_ts - IP options
  e) syn_tfo_data16 / syn_tfo_data1 - SYN with small payload (TFO-style)
  f) syn_frag_2       - SYN TCP segment split into two IP fragments
  g) syn_fin / syn_psh / syn_rst / syn_ack / syn_urg_psh - abnormal flag combos
     syn_win0 / syn_win65535 / syn_sq0 / syn_urgptr

All sockets are raw/read-only probes -- no state change on the target.
Output: JSONL records per (variant, port) with response kind, flags, rtt.
"""

import socket
import struct
import random
import time
import json
import os
import sys
import select
import hashlib

FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

TARGET = os.environ.get("TARGET", "124.64.9.117")
PORTS = [int(x) for x in os.environ.get("PORTS", "8888,3456,31017").split(",")]
EXTRA_TARGETS = os.environ.get("EXTRA_TARGETS", "")  # "ip:port,ip:port"
WAIT = float(os.environ.get("WAIT", "3.5"))
ROUNDS = int(os.environ.get("ROUNDS", "2"))
ROUND_GAP = float(os.environ.get("ROUND_GAP", "0.5"))
OUT = os.environ.get("OUT", "")
TAG = os.environ.get("TAG", "i9522-rawsyn")


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 443))
        return s.getsockname()[0]
    finally:
        s.close()


def csum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def tcp_checksum(src_ip, dst_ip, tcp_seg: bytes) -> int:
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 6, len(tcp_seg))
    return csum16(pseudo + tcp_seg)


def opt_mss(v):
    return struct.pack("!BBH", 2, 4, v)


def opt_sack_ok():
    return b"\x04\x02"


def opt_ts(val, ecr=0):
    return struct.pack("!BBII", 8, 10, val, ecr)


def opt_wscale(v):
    return struct.pack("!BBB", 3, 3, v)


def opt_nop():
    return b"\x01"


def opt_eol():
    return b"\x00"


def pad4(b):
    if len(b) % 4:
        b = b + b"\x01" * (4 - (len(b) % 4))
    return b


def std_opts():
    return pad4(opt_mss(1460) + opt_sack_ok() + opt_ts(0x11223344) + opt_nop() + opt_nop() + opt_wscale(10))


def ts_only_opts():
    return pad4(opt_ts(0x55667788) + opt_nop() + opt_nop())


def mss_sack_ws(ms, ws):
    return pad4(opt_mss(ms) + opt_sack_ok() + opt_nop() + opt_wscale(ws))


VARIANTS = {
    "a_syn_std": dict(flags=SYN, opts=std_opts),
    "b_syn_ecn_ece_cwr": dict(flags=SYN | ECE | CWR, opts=std_opts),
    "b_syn_ecn_ece": dict(flags=SYN | ECE, opts=std_opts),
    "c_syn_opt_none": dict(flags=SYN, opts=lambda: b""),
    "c_syn_opt_ts_only": dict(flags=SYN, opts=ts_only_opts),
    "c_syn_opt_mss_sack_ws": dict(flags=SYN, opts=lambda: mss_sack_ws(536, 7)),
    "c_syn_opt_mss65495": dict(flags=SYN, opts=lambda: mss_sack_ws(65495, 14)),
    "d_syn_ipopt_nop": dict(flags=SYN, opts=std_opts, ipopts=b"\x01\x01\x01\x00"),
    "d_syn_ipopt_ra": dict(flags=SYN, opts=std_opts, ipopts=struct.pack("!BBH", 148, 4, 0)),
    "d_syn_ipopt_rr": dict(flags=SYN, opts=std_opts, ipopts=b"\x07\x07\x04\x00\x00\x00\x00\x00"),
    "d_syn_ipopt_ts": dict(flags=SYN, opts=std_opts, ipopts=b"\x44\x08\x05\x00\x00\x00\x00\x00"),
    "d_syn_ipopt_all0": dict(flags=SYN, opts=lambda: b"", ipopts=b"\x00\x00\x00\x00"),
    "e_syn_tfo_data16": dict(flags=SYN, opts=std_opts, payload=b"TFO_PROBE_9522!!"),
    "e_syn_tfo_data1": dict(flags=SYN, opts=std_opts, payload=b"X"),
    "f_syn_frag_2": dict(flags=SYN, opts=std_opts, frag2=True),
    "g_syn_fin": dict(flags=SYN | FIN, opts=lambda: b""),
    "g_syn_psh": dict(flags=SYN | PSH, opts=lambda: b""),
    "g_syn_rst": dict(flags=SYN | RST, opts=lambda: b""),
    "g_syn_ack": dict(flags=SYN | ACK, opts=lambda: b""),
    "g_syn_urg_psh": dict(flags=SYN | URG | PSH, opts=lambda: b""),
    "g_syn_win0": dict(flags=SYN, opts=lambda: b"", win=0),
    "g_syn_win65535": dict(flags=SYN, opts=lambda: b"", win=65535),
    "g_syn_sq0": dict(flags=SYN, opts=lambda: b"", seq=0),
    "g_syn_urgptr": dict(flags=SYN | URG, opts=lambda: b"", urgptr=100),
}


def build_ip(src, dst, tcp_bytes, ipopts=b"", ident=None, ttl=64, tos=0, frag_off=0, mf=False):
    ihl = 5 + len(ipopts) // 4
    flags_frag = (0x2000 if mf else 0) | (frag_off & 0x1FFF)
    if ident is None:
        ident = random.randint(1, 65535)
    hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, tos, ihl * 4 + len(tcp_bytes),
                      ident, flags_frag, ttl, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    hdr += ipopts
    c = csum16(hdr)
    hdr = hdr[:10] + struct.pack("!H", c) + hdr[12:]
    return hdr + tcp_bytes


def build_tcp(src, dst, sport, dport, seq, flags, opts, win=64240, ack=0, urgptr=0, payload=b""):
    doff = 5 + len(opts) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      (doff << 4), flags, win & 0xFFFF, 0, urgptr & 0xFFFF)
    seg = hdr + opts + payload
    c = tcp_checksum(src, dst, seg)
    seg = seg[:16] + struct.pack("!H", c) + seg[18:]
    return seg


def make_packets(variant, src, dst, sport, dport, seq, ident):
    v = VARIANTS[variant]
    opts = v["opts"]() if callable(v.get("opts")) else v.get("opts", b"")
    flags = v["flags"]
    win = v.get("win", 64240)
    ack = v.get("ack", 0)
    urgptr = v.get("urgptr", 0)
    payload = v.get("payload", b"")
    ipopts = v.get("ipopts", b"")
    if v.get("frag2"):
        seg = build_tcp(src, dst, sport, dport, seq, flags, opts, win, ack, urgptr, payload)
        # first fragment: 8 bytes of TCP segment; second: rest
        p1 = build_ip(src, dst, seg[:8], ipopts=b"", ident=ident, frag_off=0, mf=True)
        p2 = build_ip(src, dst, seg[8:], ipopts=b"", ident=ident, frag_off=1, mf=False)
        return [p1, p2]
    seg = build_tcp(src, dst, sport, dport, seq, flags, opts, win, ack, urgptr, payload)
    return [build_ip(src, dst, seg, ipopts=ipopts, ident=ident)]


def parse_tcp_options(opts):
    out = []
    i = 0
    while i < len(opts):
        t = opts[i]
        if t == 0:
            break
        if t == 1:
            out.append("NOP")
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        ln = opts[i + 1]
        if ln < 2 or i + ln > len(opts):
            out.append(f"BAD({t},{ln})")
            break
        if t == 2 and ln == 4:
            out.append("MSS=%d" % struct.unpack("!H", opts[i + 2:i + 4])[0])
        elif t == 3 and ln == 3:
            out.append("WS=%d" % opts[i + 2])
        elif t == 5 and ln >= 10:
            out.append("SACK:%s" % opts[i + 2:i + ln].hex())
        elif t == 8 and ln == 10:
            tv, ec = struct.unpack("!II", opts[i + 2:i + 10])
            out.append("TS=%d/%d" % (tv, ec))
        else:
            out.append("OPT%d(len%d)" % (t, ln))
        i += ln
    return ",".join(out)


def main():
    src = local_ip()
    print(json.dumps({"event": "start", "tag": TAG, "src": src, "target": TARGET,
                      "ports": PORTS, "variants": len(VARIANTS),
                      "udp_dns_probe": True}), flush=True)

    try:
        s_tcp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s_tcp.setblocking(False)
        s_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        s_icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s_icmp.setblocking(False)
        s_icmp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        s_send = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s_send.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    except Exception as e:
        print(json.dumps({"event": "error", "error": "raw socket: %r" % (e,)}), flush=True)
        return 2

    targets = []
    for p in PORTS:
        targets.append((TARGET, p))
    if EXTRA_TARGETS:
        for t in EXTRA_TARGETS.split(","):
            t = t.strip()
            if not t:
                continue
            ip, port = t.rsplit(":", 1)
            targets.append((ip, int(port)))

    # state: sport -> meta
    pending = {}   # sport -> {variant, ip, port, sent_ts, rounds:[]}
    results = {}   # (variant, ip, port) -> dict
    sport_used = set()

    def new_sport():
        while True:
            sp = random.randint(20000, 60000)
            if sp not in sport_used:
                sport_used.add(sp)
                return sp

    def drain(wait_s):
        end = time.time() + wait_s
        while True:
            rem = end - time.time()
            if rem <= 0:
                break
            r, _, _ = select.select([s_tcp, s_icmp], [], [], min(rem, 0.2))
            for s in r:
                try:
                    pkt, addr = s.recvfrom(65535)
                except Exception:
                    continue
                if s is s_tcp:
                    if len(pkt) < 20:
                        continue
                    ihl = (pkt[0] & 0x0F) * 4
                    if len(pkt) < ihl + 20:
                        continue
                    srcip = socket.inet_ntoa(pkt[12:16])
                    ttl = pkt[8]
                    tcp = pkt[ihl:]
                    sp_, dp_ = struct.unpack("!HH", tcp[:4])
                    seq_, ack_ = struct.unpack("!II", tcp[4:12])
                    doff = (tcp[12] >> 4) * 4
                    fl = tcp[13]
                    win = struct.unpack("!H", tcp[14:16])[0]
                    optsraw = tcp[20:doff] if doff > 20 else b""
                    # match pending by sport == dp_
                    meta = pending.get(dp_)
                    if not meta or srcip != meta["ip"]:
                        continue
                    rec = {"kind": "tcp", "flags": fl, "seq": seq_, "ack": ack_,
                           "win": win, "ttl": ttl, "opts": parse_tcp_options(optsraw),
                           "rtt_ms": round((time.time() - meta["last_sent"]) * 1000, 1)}
                    meta["responses"].append(rec)
                else:
                    if len(pkt) < 20 + 8:
                        continue
                    ihl = (pkt[0] & 0x0F) * 4
                    icmp = pkt[ihl:]
                    typ, code = icmp[0], icmp[1]
                    if typ == 3 and len(icmp) >= 8 + 20 + 8:
                        inner = icmp[8:]
                        ihl2 = (inner[0] & 0x0F) * 4
                        itcp = inner[ihl2:]
                        if len(itcp) >= 8:
                            sp_ = struct.unpack("!H", itcp[:2])[0]
                            dp_ = struct.unpack("!H", itcp[2:4])[0]
                            meta = pending.get(sp_)
                            if meta and dp_ == meta["port"]:
                                rest = icmp[4:8].hex()
                                meta["responses"].append({"kind": "icmp", "type": typ, "code": code,
                                                          "rest": rest,
                                                          "rtt_ms": round((time.time() - meta["last_sent"]) * 1000, 1)})

    for rnd in range(ROUNDS):
        # send one packet (set) per (variant, ip, port)
        for (ip, port) in targets:
            for variant in VARIANTS:
                sp = new_sport()
                seq = VARIANTS[variant].get("seq", random.randint(1, 2 ** 31))
                ident = random.randint(1, 65535)
                pkts = make_packets(variant, src, ip, sp, port, seq, ident)
                meta = pending.setdefault(sp, {"variant": variant, "ip": ip, "port": port,
                                               "round": rnd, "responses": [], "last_sent": None})
                # NB: same sport across rounds -> accumulate; but meta from prior round keeps responses
                meta["last_sent"] = time.time()
                for p in pkts:
                    try:
                        s_send.sendto(p, (ip, 0))
                    except Exception as e:
                        meta["responses"].append({"kind": "send_error", "error": repr(e)})
                key = (variant, ip, port)
                results.setdefault(key, {"variant": variant, "ip": ip, "port": port, "rounds": 0, "responses": []})
                results[key]["rounds"] += 1
        drain(WAIT)
        time.sleep(ROUND_GAP)

    # summarize
    summary = []
    for (variant, ip, port), r in sorted(results.items()):
        # gather responses from pending entries matching key
        resp = []
        for sp, meta in pending.items():
            if meta["variant"] == variant and meta["ip"] == ip and meta["port"] == port:
                resp.extend(meta["responses"])
        kinds = {}
        for x in resp:
            if x["kind"] == "tcp":
                kinds["tcp_flags_0x%02x" % x["flags"]] = kinds.get("tcp_flags_0x%02x" % x["flags"], 0) + 1
            elif x["kind"] == "icmp":
                kinds["icmp_%d_%d" % (x["type"], x["code"])] = kinds.get("icmp_%d_%d" % (x["type"], x["code"]), 0) + 1
            else:
                kinds[x["kind"]] = kinds.get(x["kind"], 0) + 1
        rec = {"tag": TAG, "variant": variant, "dst": ip, "port": port,
               "rounds": r["rounds"], "resp_count": len(resp),
               "kinds": kinds, "responses": resp[:6],
               "verdict": ("timeout" if not resp else "response")}
        summary.append(rec)
        print(json.dumps(rec, ensure_ascii=False), flush=True)
        if OUT:
            with open(OUT, "a") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    tot = len(summary)
    nresp = sum(1 for x in summary if x["resp_count"] > 0)
    print(json.dumps({"event": "done", "tag": TAG, "total_combos": tot, "with_response": nresp,
                      "timeout": tot - nresp, "src": src}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
