import importlib.metadata
import os
import subprocess
import sys

# Intent 9113: install the refreshed requirements in this Fix Agent runner
# before the same interpreter executes the probe.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

# Intent 9702: fixed rerun of Intent 9187 hop-free UDP/KCP probe of 124.64.9.117 from the GitHub Actions
# runner (AS8075) -- full-band 1..65535 KCP PUSH probe + candidate connected
# probes (response/ICMP-unreachable discrimination) + SOCKS5 UDP ASSOCIATE
# relay probes.  Read-only.
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("TARGET", "124.64.9.117")
env.setdefault("OUT", "udp_kcp_9702.jsonl")
result = subprocess.run([sys.executable, "udp_kcp_9702.py"], env=env)
sys.exit(result.returncode)
