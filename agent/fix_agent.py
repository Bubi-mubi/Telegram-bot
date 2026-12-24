import importlib.metadata
import os
import subprocess
import sys

# Intent 9272: install requirements then run the high-band hollow-200 protocol
# truth probe (59699-65535, gate = wait for window open>0 before probing).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
# Intent 9272 step 1 re-run: probe the exact 200_empty sample ports logged by
# run 51600957014 (hollow_200_sample) and their neighbours directly, with the
# same window-open gate (open>0 before probing).
sample = ("60900,60902,60907,60909,60916,60923,60930,60935,60937,60942,60944,"
          "60949,60951,60956,60958,60963,60965,60972,60977,60979,60986,60993,"
          "60998,61000,61007,61014,61021,61026,61028,61035,61040,61042,61047,"
          "61049,61054,61056,61063,61070,61075,61077,61082,61084,61089,61091,"
          "61098,61103,61105,61110,61112")
env.setdefault("TARGET_PORTS", sample)
result = subprocess.run([sys.executable, "scan_9272.py"], env=env)
sys.exit(result.returncode)
