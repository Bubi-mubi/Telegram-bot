#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
i9522 runner entry: hop-free GitHub Actions runner (AS8075) raw SYN variant probe.
Needs CAP_NET_RAW -> re-exec via sudo if not root.
"""
import os, sys, json, subprocess, socket, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

def is_root():
    return os.geteuid() == 0

if not is_root():
    os.environ.setdefault("RAW_CHILD", "1")
    os.execvp("sudo", ["sudo", "-n", sys.executable, os.path.abspath(__file__)])

import rawsyn_9522 as R

def egress():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 443)); ip = s.getsockname()[0]; s.close(); return ip
    except Exception as e:
        return "ERR:" + repr(e)

def main():
    print(json.dumps({"tag": "i9522-runner", "event": "bootstrap", "src": egress(),
                      "uid": os.geteuid(), "host": socket.gethostname()}), flush=True)
    os.environ["TARGET"] = "124.64.9.117"
    os.environ["PORTS"] = "8888,3456,31017"
    os.environ["ROUNDS"] = "2"
    os.environ["WAIT"] = "3.0"
    os.environ["ROUND_GAP"] = "0.4"
    os.environ["EXTRA_TARGETS"] = "124.64.9.1:8888,1.1.1.1:443"
    os.environ["TAG"] = "i9522-runner-rawsyn"
    os.environ["OUT"] = os.path.join(HERE, "rawsyn_runner_9522.jsonl")
    rc = R.main()

    # non-SYN control: pure ACK / FIN-ACK to target vs neighbour control
    src = R.local_ip()
    s_tcp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP); s_tcp.setblocking(False)
    s_icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s_icmp.setblocking(False)
    s_send = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP); s_send.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    import struct, select, random
    cases = {"pure_ack": 0x10, "fin_ack": 0x11, "rst_ack": 0x14, "psh_ack": 0x18}
    for name, fl in cases.items():
        for (ip, port) in [("124.64.9.117", 8888), ("124.64.9.117", 3456), ("124.64.9.117", 31017), ("124.64.9.1", 8888), ("1.1.1.1", 443)]:
            sp = random.randint(20000, 60000)
            seg = R.build_tcp(src, ip, sp, port, random.randint(1, 2**31), fl, b"", 64240, ack=random.randint(1, 2**31))
            pkt = R.build_ip(src, ip, seg)
            s_send.sendto(pkt, (ip, 0))
            t0 = time.time(); got = []
            while time.time() - t0 < 1.2:
                r, _, _ = select.select([s_tcp, s_icmp], [], [], 0.05)
                for s in r:
                    d, _ = s.recvfrom(65535)
                    if s is s_tcp:
                        ihl = (d[0] & 0x0F) * 4; t = d[ihl:]
                        if len(t) >= 12 and struct.unpack("!H", t[:2])[0] == port and struct.unpack("!H", t[2:4])[0] == sp:
                            got.append("TCP 0x%02x" % t[13])
                    else:
                        ihl = (d[0] & 0x0F) * 4; ic = d[ihl:]
                        if ic[0] == 3: got.append("ICMP3/%d" % ic[1])
            print(json.dumps({"tag": "i9522-runner-nonsyn", "case": name, "dst": ip, "port": port, "got": got}), flush=True)

    print(json.dumps({"event": "SUMMARY_9522", "rc": rc, "src": src}), flush=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())
