import importlib.metadata
import subprocess
import sys

# Intent 9272: install requirements then run the high-band hollow-200 protocol
# truth probe (59699-65535, gate = wait for window open>0 before sweeping).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

result = subprocess.run([sys.executable, "scan_9272.py"])
sys.exit(result.returncode)
