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

# Intent 9991/10032: chunk-arrival timing discriminator restricted to the
# only 2 hops whose SSH KEX -> auth -> nonce exec succeeded in fact #9736
# (47.91.29.151:8585, 47.238.134.126:9098; port 22/2222).  Streams a command
# whose writes are spaced by sleep 2 and measures whether the bytes arrive in
# separate chunks (real sshd) or a single chunk at a fixed ~5s (stateless
# nonce-aware synthesizer); then re-queries uptime/epoch on the SAME transport
# (exec2) to check for a delta.  DIRECT_PRESEND is only for the local mock.
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("BANNER_TIMEOUT", "6")
env.setdefault("HANDSHAKE_TIMEOUT", "8")
env.setdefault("AUTH_BUDGET", "8.0")
env.setdefault("EXEC_TIMEOUT", "30.0")
env.setdefault("BURST_K", "12")
env.setdefault("STAGGER_MS", "5")
env.setdefault("MAX_ACTIVE", "96")
env.setdefault("DIRECT_PRESEND", "0")
result = subprocess.run([sys.executable, "ssh_probe_chunk_9991.py"], env=env)
sys.exit(result.returncode)
