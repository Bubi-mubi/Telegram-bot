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

# Intent 10045 (resume of 10001/9981/10038): per-window SSH probe
# ssh_probe_window_9826.py -- only per=True hops, 12-port one-write presend
# piping, 3456 20B / 20001 window validation, KEXINIT -> host_key_sha256 ->
# KNOWN_REPLAY, first-credential-acceptance signature, exec battery + exec2.
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("BANNER_TIMEOUT", "6")
env.setdefault("HANDSHAKE_TIMEOUT", "8")
env.setdefault("AUTH_BUDGET", "8.0")
env.setdefault("EXEC_TIMEOUT", "30")
env.setdefault("BATTERY_BUDGET", "90")
env.setdefault("PROBE_WAIT", "2.5")
result = subprocess.run([sys.executable, "ssh_probe_window_9826.py"], env=env)
sys.exit(result.returncode)
