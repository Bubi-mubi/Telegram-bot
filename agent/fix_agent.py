import importlib.metadata
import os
import subprocess
import sys

# Intent 9834 (resume of 9800/9750/9732): route-surface adjudication on the B
# namespace listener (124.64.9.117:8888 -> CONNECT 127.0.0.1:25526 abs-form ->
# 20002 / 20001) on the RESIDUAL queue left by run 51737583642 (q20002 idx
# 860..6410 = 5,551; q20001 idx 331..6410 = 6,080), with the SYNTHETIC
# FINGERPRINT FILTER of fact #9813 applied (4204B 9a295194231f, 9 small
# templates, >=40KB DOCTYPE vendor HTML, /etc/passwd 79B 6c94a884491e) and
# release-54 anchor paths reordered first.  Logs are separated as
# R9800/STATE_9800/SUMMARY_9800.  Runs on the GitHub Actions runner (the only
# vantage where the 8888 window opens).  Hop-synthesis is possible (#9520).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "2400")
env.setdefault("BURST_K", "12")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("RESP_TIMEOUT", "6")
env.setdefault("STATE_EVERY_S", "15")
result = subprocess.run([sys.executable, "route_probe_9800.py"], env=env)
sys.exit(result.returncode)
