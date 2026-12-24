import importlib.metadata
import os
import subprocess
import sys

# Intent 9113: install the refreshed requirements in this Fix Agent runner
# before the same interpreter executes the probe. httpcore 1.0.9 keeps
# the refreshed h11 0.16.0 pin dependency-compatible.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

# Intent 9341: 64097 custom protocol adjudication from the runner window.
# Follow-up of fact 9297 (local 8888->127.0.0.1:64097 windows were pure payload
# echo).  Sends 0x01 config dump / 0x00 RequestCreateFlow(Reverse) / peer_info /
# 0x07 / 0x08 candidates on the same opened socket, with 127.0.0.1:1 and
# 3456 /version controls, and adjudicates echo vs real 568B/722B JSON.
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("DRAIN_S", "5.0")
env.setdefault("BURST_K", "12")
result = subprocess.run([sys.executable, "probe_9341.py"], env=env)
sys.exit(result.returncode)
