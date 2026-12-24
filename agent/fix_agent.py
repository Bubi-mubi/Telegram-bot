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
# Intent 9300 step 3: remaining 97 of the 150 sample ports not probed by
# run 51610366243 (deadline exhausted at probe_n=32).
sample = ("60951,60952,60956,60955,60957,60958,60959,60963,60962,60964,60965,60966,60972,60971,60973,60977,6097"
          "6,60978,60979,60980,60986,60985,60987,60993,60992,60994,60998,60997,60999,61000,61001,61007,61006,61"
          "008,61014,61013,61015,61021,61020,61022,61026,61025,61027,61028,61029,61035,61034,61036,61040,61039,61041,61042,61043,61047,61046,61048,61049,61050,61054,61053,61055,61056,61057,61063,61062,61064,61070,61069,61071,61075,61074,61076,61077,61078,61082,61081,61083,61084,61085,61089,61088,61090,61091,61092,61098,61097,61099,61103,61102,61104,61105,61106,61110,61109,61111,61112,61113")
env.setdefault("TARGET_PORTS", sample)
env.setdefault("DEADLINE_S", "5400")
env.setdefault("TARGET_EXACT", "1")
result = subprocess.run([sys.executable, "scan_9272.py"], env=env)
sys.exit(result.returncode)
