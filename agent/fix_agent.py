import importlib.metadata
import subprocess
import sys

# Intent 9113: install the refreshed requirements in this Fix Agent runner
# before the same interpreter executes the probe. httpcore 1.0.9 keeps
# the refreshed h11 0.16.0 pin dependency-compatible.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

# Intent 9249: channel-order controlled SFTP retrieval probe
# (exec-first+SFTP-2nd / SFTP-first / exec-first+SFTP-3rd, one op per fresh connection).
result = subprocess.run([sys.executable, "ssh_probe_9249.py"])
sys.exit(result.returncode)
