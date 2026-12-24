import importlib.metadata
import os
import subprocess
import sys

# Intent 9243: B namespace (124.64.9.117:8888 -> CONNECT 127.0.0.1:25526
# abs-form) sweep on the GitHub Actions runner.  Reclassifies ranges_9226.json
# (57,290 ports), splits the 46 known-open ports out, live re-confirms them,
# then sweeps the remaining 57,244 ports with the dial-error body oracle,
# absolute-form Host/Connection: keep-alive headers and >= 6.5s timeouts.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "1800")
env.setdefault("OUTER_TIMEOUT", "6.5")
env.setdefault("CONNECT_TIMEOUT", "8.0")
env.setdefault("REQ_TIMEOUT", "6.5")
env.setdefault("NTHREADS", "12")
env.setdefault("CHUNK", "200")
result = subprocess.run([sys.executable, "scan_9226.py"], env=env)
sys.exit(result.returncode)
