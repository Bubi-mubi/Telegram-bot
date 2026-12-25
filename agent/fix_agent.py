import importlib.metadata
import os
import subprocess
import sys

# Intent 9750 (resume of 9732): route-surface adjudication on the B namespace listener
# (124.64.9.117:8888 -> CONNECT 127.0.0.1:25526 abs-form -> 20002 / 20001).
# Runs the untried file-reading route candidates (file_storage / readfile /
# GetProfileInfo variants), the incomplete extra34 POST sweep (5,832 paths),
# and extra34 GET on 20001 (pprof mux), on a GitHub Actions runner (the only
# vantage where the 8888 window opens).  Uses route_probe_9732.py (relaxed
# window gate + synthetic-baseline differential oracle).

# Intent 9750 (resume of 9732)
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("BURST_K", "8")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("RESP_TIMEOUT", "6")
env.setdefault("STATE_EVERY_S", "15")
result = subprocess.run([sys.executable, "route_probe_9732.py"], env=env)
sys.exit(result.returncode)
