import importlib.metadata
import os
import subprocess
import sys

# Intent 9168: install the refreshed requirements in this Fix Agent runner
# before the same interpreter executes ssh_probe_9140.py (direct single-hop
# 124.64.9.117:8888 -> CONNECT 127.0.0.1:22, no nested SOCKS5 hop).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("CONNECT_TIMEOUT", "2.5")
env.setdefault("INNER_TIMEOUT", "4")
env.setdefault("BANNER_TIMEOUT", "6")
env.setdefault("HANDSHAKE_TIMEOUT", "12")
env.setdefault("AUTH_TIMEOUT", "8")
result = subprocess.run([sys.executable, "ssh_probe_9140.py"], env=env)
sys.exit(result.returncode)
