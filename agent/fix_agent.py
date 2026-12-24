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

# Intent 9350 (resumed as 9413): SFTP-first directory-oracle path map
# (listdir_attr on /, /root, ./root, /root/../root and child paths;
# lstat/stat/read of discovered names; normalize/lstat/readlink/stat ext).
env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HANDSHAKE_TIMEOUT", "8")
env.setdefault("SFTP_TIMEOUT", "8")
result = subprocess.run([sys.executable, "ssh_probe_9350.py"], env=env)
sys.exit(result.returncode)
