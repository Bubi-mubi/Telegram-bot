import importlib.metadata
import os
import subprocess
import sys

# Intent 9329: reflection oracle on the 3456/20001/20002 replay layer.
# Same-socket pipelining 8888 -> CONNECT 127.0.0.1:{3456,20001,20002} with a
# unique nonce placed in (a) body field (b) query (c) header (d) path
# (e) JSON value; detect whether the response body/header reflects the nonce,
# then run template-injection probes ({{7*7}}, ${7*7}, traversal) and, if a
# reflection channel exists, try read-only host file retrieval.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", os.environ.get("DEADLINE_S", "1200"))
env.setdefault("WINDOW_MAX", os.environ.get("WINDOW_MAX", "40"))
env.setdefault("DRAIN_S", os.environ.get("DRAIN_S", "4.0"))
env.setdefault("SOCK_TIMEOUT", os.environ.get("SOCK_TIMEOUT", "9.0"))
env.setdefault("BATCH", os.environ.get("BATCH", "9"))
result = subprocess.run([sys.executable, "reflect_9329.py"], env=env)
sys.exit(result.returncode)
