import subprocess
import sys

# The existing push-triggered workflow runs this entry point on the probe branch.
result = subprocess.run([sys.executable, "ssh_probe.py"])
sys.exit(result.returncode)
