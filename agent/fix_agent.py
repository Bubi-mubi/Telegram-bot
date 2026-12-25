import importlib.metadata
import os
import subprocess
import sys

# Intent 9726 (resume of intent 9319 scanner, fact #9820): LAN direct-CONNECT
# full-port sweep of 192.168.1.4 through 124.64.9.117:8888 from the GitHub
# Actions runner.  Minimal-diff patch of scan_9319.py:
#   CHUNK 1000, SWEEP_TIMEOUT (timeout_head) 3.0s, INNER_CONCURRENCY 300,
#   controls 7종 probed AFTER the sweep, sweep spends attempts only on the
#   hops the gate reported OPEN, relaxed chunk requeue (full-chunk failure
#   only), next_index checkpoint state_9726.json (default SCAN_START=1000 =
#   i9869: resumed at SCAN_START=10000 = port 9992 per SUMMARY_9726 next_index;
#   MAX_REQUEUE_CHUNKS=0 because the 3-attempt requeue spent 18 of 28 open
#   windows on near-identical all-timeout chunks (9000 ports / 4698.8s)
#   port 983), i9952: resumed at SCAN_START=27000 = port 26997 per
#   SUMMARY_9726 from run 51768751645 (idx 10000->27000, timeout 16075/reset
#   925, hits 0, controls all hollow 200), HOPS 7-list from hops_9726.json,
#   verdict = extra bytes /
#   >39B head / presend protocol reply on the same socket (3456 /version,
#   SSH banner) with hollow open200 excluded.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests", "paramiko"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "5400")
env.setdefault("DST_IP", "192.168.1.4")
env.setdefault("SCAN_START", "27000")
env.setdefault("SWEEP_TIMEOUT", "3.0")
env.setdefault("INNER_CONCURRENCY", "300")
env.setdefault("CHUNK", "1000")
env.setdefault("GATE_POLL_TIMEOUT", "30")
env.setdefault("WINDOW_POLL", "4.0")
env.setdefault("VERIFY_THREADS", "16")
env.setdefault("STATE_FILE", "state_9726.json")
env.setdefault("MAX_REQUEUE_CHUNKS", "0")
env.setdefault("HOPS_FILE", "hops_9726.json")
result = subprocess.run([sys.executable, "scan_9726.py"], env=env)
sys.exit(result.returncode)
