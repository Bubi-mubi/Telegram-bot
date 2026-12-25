import importlib.metadata
import os
import subprocess
import sys

# Intent 9929 (resume 10063/10047/10002/10080): install the pinned
# requirements in this Fix Agent runner before the same interpreter executes
# the 2-stage tunnel gate probe.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

# Intent 9929: open-port-as-tunnel-gate 2-stage chain probe
# (ssh_tunnel_probe_9929.py): classify opened port (CONNECT 200 / HTTP /
# 64097 opcode / 5005 AWPQ), presend "CONNECT 127.0.0.1:22 + SSH-2.0 banner"
# in one write, validate window via inner 3456 /version 20B + 20001,
# BufferedSocket -> paramiko FIXED_KEX -> host_key_sha256 -> next_auth pool
# login -> battery_cmd nonce exec -> read_files 3 paths (read-only).
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("HOP_GATE", "1")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("BANNER_TIMEOUT", "6")
env.setdefault("HANDSHAKE_TIMEOUT", "8")
env.setdefault("AUTH_BUDGET", "8.0")
env.setdefault("EXEC_TIMEOUT", "25.0")
env.setdefault("BATTERY_BUDGET", "90.0")
env.setdefault("PROBE_WAIT", "0.8")
result = subprocess.run([sys.executable, "ssh_tunnel_probe_9929.py"], env=env)
sys.exit(result.returncode)
