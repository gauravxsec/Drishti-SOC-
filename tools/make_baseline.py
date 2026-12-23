# Drishti SOC - create NORMAL login history for training the ML model
# Owner: Yash (SOC Core Lead)
#
# Real "normal" data is best: log in to the lab VMs normally for a week.
# If you don't have enough, this script adds 300 normal-looking logins
# (mostly around college hours, 8 AM - 8 PM India time, from 4 known lab IPs)
# marked source='baseline'.
#
#   python tools/make_baseline.py
#   python -m detection.ml_anomaly train
import os
import random
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config  # noqa: E402
from server import db  # noqa: E402

KNOWN_IPS = ["192.168.43.10", "192.168.43.11", "192.168.43.12", "192.168.43.13"]  # <-- your team laptops' IPs
USERS = ["student", "kashish", "yash", "mohammad", "gaurav"]
IST = timezone(timedelta(hours=5, minutes=30))

db.init_db()
random.seed(7)
conn = sqlite3.connect(config.DB_PATH)
start = datetime.now(IST).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=30)
added = 0
while added < 300:
    hour = random.gauss(13.5, 2.2)               # most logins around 1:30 PM, fewer early/late
    if not (8 <= hour < 20):
        continue
    day = start + timedelta(days=random.randint(0, 29), hours=hour)
    ts = day.astimezone(timezone.utc).isoformat(timespec="seconds")
    user, ip = random.choice(USERS), random.choice(KNOWN_IPS)
    conn.execute("INSERT INTO events (timestamp, agent_time, host, os, source, event_type, user, src_ip, raw) "
                 "VALUES (?,?,?,?,?,?,?,?,?)", (ts, ts, "ubuntu-lab", "linux", "baseline", "login_success", user, ip,
                                                f"baseline: Accepted password for {user} from {ip}"))
    added += 1
conn.commit()
conn.close()
print(f"Added {added} normal logins. Now run:  python -m detection.ml_anomaly train")
