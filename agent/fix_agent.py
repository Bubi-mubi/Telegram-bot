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

# Intent 9290 (resumed by 9355): SSH host-key control matrix with burst open.
# hop SOCKS5 MITM vs genuine public SSH controls vs destination-agnostic replay.
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("BURST_K", "12")
env.setdefault("REUSE_TRY", "1")
result = subprocess.run([sys.executable, "probe_9290.py"], env=env)
sys.exit(result.returncode)
