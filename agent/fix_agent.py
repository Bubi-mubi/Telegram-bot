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

# Intent 9380 (resume of 9308/9334/9358): pre-send pipelined SSH probe.
# CONNECT + SSH-2.0 client banner are sent in ONE write on the very socket
# that just returned CONNECT 200, then banner -> KEXINIT -> ssh-userauth
# happen on that same socket; auth + unique nonce exec + read-only collection.
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("BANNER_TIMEOUT", "6")
env.setdefault("HANDSHAKE_TIMEOUT", "8")
env.setdefault("AUTH_BUDGET", "8.0")
env.setdefault("EXEC_TIMEOUT", "5.0")
env.setdefault("BURST_K", "12")
result = subprocess.run([sys.executable, "ssh_probe_9308.py"], env=env)
sys.exit(result.returncode)
