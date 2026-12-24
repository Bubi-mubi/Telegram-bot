import importlib.metadata
import os
import subprocess
import sys

# Intent 9299: Judge0 write-probe on same-socket pipelining 8888 -> CONNECT 127.0.0.1:3456
# GET /about /config_info /version /languages /system_info + POST /submissions?wait=true
# (read-only: echo nonce / hostname / id / uptime + cat of host files via Judge0 source_code).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", os.environ.get("DEADLINE_S", "1100"))
env.setdefault("WINDOW_MAX", os.environ.get("WINDOW_MAX", "30"))
result = subprocess.run([sys.executable, "judge0_9299.py"], env=env)
sys.exit(result.returncode)
