import importlib.metadata
import os
import subprocess
import sys

# Intent 9243: B namespace (124.64.9.117:8888 -> CONNECT 127.0.0.1:25526
# abs-form) sweep on the GitHub Actions runner.  Reclassifies ranges_9226.json
# (57,290 ports), splits the 46 known-open ports out, live re-confirms them,
# then sweeps the remaining 57,244 ports with the dial-error body oracle,
# absolute-form Host/Connection: keep-alive headers and >= 6.5s timeouts.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("OUTER_TIMEOUT", "6.5")
env.setdefault("CONNECT_TIMEOUT", "8.0")
env.setdefault("REQ_TIMEOUT", "6.5")
env.setdefault("NTHREADS", "32")
env.setdefault("CHUNK", "200")
# Intent 9312 (fixed resume engine of run 51607507588): the previous run spent
# 502s in the known re-confirm and ~60s per port inside ensure(), so it swept
# 0 ports.  Caps below bound one probe attempt to a single hop try and make the
# port cursor advance port by port only while a tunnel is open.
env.setdefault("ENSURE_TO", "12")
env.setdefault("ENSURE_TRIES", "1")
env.setdefault("PROBE_RETRIES", "1")
env.setdefault("KNOWN_CAP_S", "60")
env.setdefault("PROGRESS_EVERY", "15")
env.setdefault("WINDOW_BURST", "25")
env.setdefault("MAX_REQUEUE", "2")
result = subprocess.run([sys.executable, "scan_9226.py"], env=env)
sys.exit(result.returncode)
