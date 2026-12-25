import importlib.metadata
import os
import subprocess
import sys

# Intent 9990 (route resume 9913b): the 56 q20001 items that were NEVER
# observed in ANY of runs 9800/9852/9873/9913 (fact #9985 / 9984) are consumed
# from a LIST (route_probe_9913b.py -> resume_items_9913b.json), replacing the
# index-based cursor whose _requeue() idx-=1 race lost 391 of 3,232 items in
# run 51776413959.  No index arithmetic: _take() pops the head of `pending`,
# a timeout puts the SAME item back (head for the first 3 tries, then tail),
# and an item is marked done only after an actual HTTP response.
# Logs: R9913B / STATE_9913B / SUMMARY_9913B (items list + outcome
# distribution: synthetic_baseline_eq / synth_fp / timeout / no_head / ...).
# On a clean hit the same runner does the read-only followups
# (agent.json, /etc/ssh/sshd_config, authorized_keys) via do_followups.
# Hop-synthesis is possible (#9520).
#
# (inherited from 9852) Intent 9852 (resume of 9800/9834): same B-namespace route surface, but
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
env.setdefault("DEADLINE_S", "2880")
env.setdefault("BURST_K", "12")
env.setdefault("OUTER_TIMEOUT", "6")
env.setdefault("HEAD_TIMEOUT", "8")
env.setdefault("RESP_TIMEOUT", "6")
env.setdefault("STATE_EVERY_S", "15")
env.setdefault("MAX_REQUEUE_HEAD", "3")
result = subprocess.run([sys.executable, "route_probe_9913b.py"], env=env)
sys.exit(result.returncode)
