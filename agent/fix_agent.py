import importlib.metadata
import os
import subprocess
import sys

# Intent 9324: 60934 Cloudflare HTTP 200 truth determination — is it a real
# front-end service or a fixed replay template?  On each 8888 CONNECT window,
# fire unique-nonce variants (query/path/Host header/custom header/abs-form),
# identical repeats, and same-timing controls (closed 127.0.0.1:1, known 3456,
# neighbour 60935, closed 65534) in one pipelined write and compare status,
# length, Cf-Ray/Etag/X-Request-Id and body hash for variation.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", os.environ.get("DEADLINE_S", "1200"))
env.setdefault("WINDOW_MAX", os.environ.get("WINDOW_MAX", "60"))
env.setdefault("DRAIN_S", os.environ.get("DRAIN_S", "4.0"))
result = subprocess.run([sys.executable, "scan_9324.py"], env=env)
sys.exit(result.returncode)
