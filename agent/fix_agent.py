import importlib.metadata
import subprocess
import sys

# Intent 9113: prove that the refreshed requirements are installed in this runner.
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

result = subprocess.run([sys.executable, "ssh_probe.py"])
sys.exit(result.returncode)
