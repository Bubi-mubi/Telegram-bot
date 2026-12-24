import importlib.metadata
import os
import subprocess
import sys

# Intent 9217: install the refreshed requirements in this Fix Agent runner
# before the same interpreter executes scan_9182.py (window-aware resume of the
# nested SOCKS5 -> 124.64.9.117:8888 -> CONNECT 127.0.0.1:port inner sweep for
# the remaining ports 16501-65535).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "1500")
env.setdefault("SCAN_PORTS", "16501-65535")
env.setdefault("INNER_TIMEOUT", "4.0")
env.setdefault("PASSIVE_WAIT", "0.5")
env.setdefault("INNER_CONCURRENCY", "300")
env.setdefault("PRIORITY_FIRST", "1")
# Intent 9235: resume at next_index=2400 from run 51593759304 (priority ports +
# 16501-18880 already swept); bound the closed-window polling wait so the sweep
# budget is not burned in window_closed polls, and sweep bigger chunks.
env.setdefault("SCAN_START", "2400")
env.setdefault("MAX_CLOSED_WAIT", "180")
env.setdefault("WINDOW_POLL", "3.0")
env.setdefault("CHUNK_SIZE", "2400")
result = subprocess.run([sys.executable, "scan_9182.py"], env=env)
sys.exit(result.returncode)
