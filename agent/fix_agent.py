import subprocess
import sys

# Existing push-triggered workflow entry point for the intent-9106 read-only probe.
result = subprocess.run([sys.executable, "ssh_probe.py"])
sys.exit(result.returncode)
