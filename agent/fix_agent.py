import importlib.metadata
import os
import subprocess
import sys

# Intent 9332: pipe_mapping 9281 revised (single-socket SOCKS5 handshake budget;
# same socket reused for destination payload, nonce N1/N2 + destination variants).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
result = subprocess.run([sys.executable, "pipe_mapping_9332.py"], env=env)
sys.exit(result.returncode)
