import importlib.metadata
import subprocess
import sys

# Intent 9113: install the refreshed requirements in this Fix Agent runner
# before the same interpreter executes ssh_probe.py. httpcore 1.0.9 keeps
# the refreshed h11 0.16.0 pin dependency-compatible.
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

# Intent 9231: capability-matrix probe (one capability per fresh connection,
# capability issued as the FIRST channel).  The capability is chosen from the
# branch name (intent-9231-cap-<alias>) so each runner job tests only one.
result = subprocess.run([sys.executable, "ssh_probe_9231.py"])
sys.exit(result.returncode)
