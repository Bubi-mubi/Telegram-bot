import importlib.metadata
import os
import subprocess
import sys

# Intent 9113: install the refreshed requirements in this Fix Agent runner
# before the same interpreter executes the probe. httpcore 1.0.9 keeps
# the refreshed h11 0.16.0 pin dependency-compatible.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

# Intent 9449: calibrate the GitHub Actions runner's own egress path.
# Fact #9445: direct_ctrl (runner direct github/gitlab/bitbucket:22) failed
# with Negotiation failed / EOFError, hinting the runner may egress via SOCKS5.
# runner_egress_9449.py checks: public IP, example.com hop-synthesis
# fingerprint, TLS cert, corrected vs legacy direct SSH host-key vs KNOWN_REAL,
# and a bounded 124.64.9.117:8888 direct-TCP window monitor.
env = dict(os.environ)
env.setdefault("DEADLINE_S", "260")
env.setdefault("WINDOW_POLL_S", "110")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HANDSHAKE_TIMEOUT", "8")
result = subprocess.run([sys.executable, "runner_egress_9449.py"], env=env)
sys.exit(result.returncode)
