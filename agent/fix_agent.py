import importlib.metadata
import os
import subprocess
import sys

# Intent 9450 (resume of 9324): 60934 nonce-variant truth determination with
# same-socket pipelined reuse of the window-opening socket.  The 9324 run
# (51629013213) consumed each window with the gate probe and then opened a NEW
# SOCKS connection per case (socks_ok=0), so the 196 nonce cases never ran.
# Now: the FIRST socks5_open that succeeds IS the window; on that same socket
# we pre-send CONNECT 127.0.0.1:60934 + the whole nonce-variant suite in ONE
# write (gate probe == case 1), plus rotating controls (closed 127.0.0.1:1,
# 65534, 3456, neighbour 60935).  A reflected nonce / varied headers switch
# later windows to read-only follow-up (20001 pprof, 20002, 3456).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", os.environ.get("DEADLINE_S", "1200"))
env.setdefault("WINDOW_MAX", os.environ.get("WINDOW_MAX", "120"))
env.setdefault("DRAIN_S", os.environ.get("DRAIN_S", "2.0"))
env.setdefault("SOCKS_TO", os.environ.get("SOCKS_TO", "6.0"))
result = subprocess.run([sys.executable, "scan_9324.py"], env=env)
sys.exit(result.returncode)
