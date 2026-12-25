import importlib.metadata
import os
import subprocess
import sys

# Intent 9852 (resume of 9800/9834): same B-namespace route surface, but
#   * the 23B sha8 e2ad795d7c02 template ('/alps/\r\nprofile\r\n_links'),
#     which was unregistered in the 9800 filter and caused 858 first_response
#     hit_candidate misclassifications in run 51760460648 (and 477 in run
#     51737583642), is added to SYNTH_LEN_SHA in route_probe_9852.py;
#   * hit_clean counter bug (never incremented) is fixed;
#   * the residual queue is resumed from the checkpoint idx left by run
#     51760460648 (q20002 3923..5550 = 1,628; q20001 577..6079 = 5,503).
# Logs are separated as R9852/STATE_9852/SUMMARY_9852.
# Hop-synthesis is possible (#9520).
subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)
for package in ("anyio", "certifi", "requests"):
    print(f"INSTALLED {package}=={importlib.metadata.version(package)}", flush=True)

env = dict(os.environ)
env.setdefault("DEADLINE_S", "1200")
env.setdefault("BURST_K", "12")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("RESP_TIMEOUT", "6")
env.setdefault("STATE_EVERY_S", "15")
env.setdefault("RESUME_IDX", "20002:3923,20001:577")
result = subprocess.run([sys.executable, "route_probe_9852.py"], env=env)
sys.exit(result.returncode)
