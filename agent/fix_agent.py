import importlib.metadata
import os
import subprocess
import sys

# Intent 9347 (deploy of intent 9319 scanner): LAN direct-CONNECT full-port
# sweep of 192.168.1.4 through 124.64.9.117:8888 from the GitHub Actions
# runner.  Window-gated, chunk-requeue, per-port cursor (SCAN_START/next_index),
# controls 127.0.0.1:1 / 192.168.1.1:80 / 127.0.0.1:3456 / 192.168.1.4:3456,
# protocol-specific verification (3456 /version, 20001, 20002, 31017, 64097,
# 64098, 5005 ADB) and fixed-KEX SSH BatchMode login matrix + nonce exec.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests", "paramiko"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "5400")
env.setdefault("DST_IP", "192.168.1.4")
env.setdefault("SCAN_START", "0")
env.setdefault("SWEEP_TIMEOUT", "5.0")
env.setdefault("INNER_CONCURRENCY", "150")
env.setdefault("CHUNK", "200")
env.setdefault("GATE_POLL_TIMEOUT", "120")
env.setdefault("WINDOW_POLL", "4.0")
env.setdefault("VERIFY_THREADS", "16")
result = subprocess.run([sys.executable, "scan_9319.py"], env=env)
sys.exit(result.returncode)
