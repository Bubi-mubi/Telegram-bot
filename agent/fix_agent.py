import importlib.metadata
import os
import subprocess
import sys

# Intent 9281: destination->response mapping of the 8888 same-socket pipelining
# (nonce repetition + destination variants; read-only GET/CONNECT only).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
result = subprocess.run([sys.executable, "pipe_mapping_9281.py"], env=env)
sys.exit(result.returncode)
