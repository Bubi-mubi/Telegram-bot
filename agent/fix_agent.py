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

# Intent 9488 (resume of 9424/9455/9473): decisive SSH exec-layer
# discriminator battery (ssh_probe_9424.py) -- pre-send pipelined SSH then
# one streaming battery exec (wc/rc/self-consistency/sleep8 timing/read-only)
# plus a second exec on the same transport.  EXEC_TIMEOUT is now actually
# honored by exec_stream; the client banner is sent only once.
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("BANNER_TIMEOUT", "6")
env.setdefault("HANDSHAKE_TIMEOUT", "8")
env.setdefault("AUTH_BUDGET", "8.0")
env.setdefault("EXEC_TIMEOUT", "25.0")
env.setdefault("BATTERY_BUDGET", "90.0")
env.setdefault("TIMING_SLEEP", "8")
env.setdefault("BURST_K", "12")
result = subprocess.run([sys.executable, "rawsyn_runner_9522.py"], env=env)
sys.exit(result.returncode)
