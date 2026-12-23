# Drishti SOC - machine learning: unusual login detection (Isolation Forest)
# Owner: Yash (SOC Core Lead)
#
# Idea: learn what NORMAL successful logins look like:
#   - time of day
#   - how familiar the IP address is (how often it was used before)
#   - how familiar the user name is
# A login at a strange hour, or from an IP / user never seen before, is flagged.
#
#   Train:  python -m detection.ml_anomaly train
#   Test:   python -m detection.ml_anomaly test
import os
import sys
from datetime import datetime, timezone, timedelta

import joblib
from sklearn.ensemble import IsolationForest

import config
from server import db

MODEL_PATH = os.path.join(config.DATA_DIR, "login_model.joblib")
_data = None
_model_mtime = 0
IST = timezone(timedelta(hours=5, minutes=30))


def features(ts, user, ip, stats):
    """Turn one login into numbers. stats = counts of past logins per IP and per user."""
    t = datetime.fromisoformat(ts).astimezone(IST)
    hour = t.hour + t.minute / 60
    total = max(stats["total"], 1)
    return [
        hour / 24,                                # time of day (0 = midnight, 0.5 = noon)
        stats["ips"].get(ip, 0) / total,          # 0 = IP never seen before
        stats["users"].get(user, 0) / total,      # 0 = user never seen before
    ]


def train():
    rows = db.query("SELECT timestamp, user, src_ip FROM events WHERE event_type='login_success' ORDER BY timestamp")
    if len(rows) < 30:
        print(f"Only {len(rows)} successful logins in the database. Need at least 30.")
        print("Tip: run  python tools/make_baseline.py  to add normal login history for training.")
        return
    stats = {"total": 0, "ips": {}, "users": {}}
    X = []
    for i, r in enumerate(rows):        # go through logins in time order, like the model saw them live
        if i >= 20:                     # skip the first 20 (counts are not meaningful yet)
            X.append(features(r["timestamp"], r["user"], r["src_ip"], stats))
        stats["total"] += 1
        stats["ips"][r["src_ip"]] = stats["ips"].get(r["src_ip"], 0) + 1
        stats["users"][r["user"]] = stats["users"].get(r["user"], 0) + 1
    model = IsolationForest(n_estimators=200, contamination=0.03, random_state=42)
    model.fit(X)
    joblib.dump({"model": model, "stats": stats}, MODEL_PATH)
    print(f"Model trained on {len(X)} logins ({len(stats['ips'])} known IPs, {len(stats['users'])} known users).")
    print("Saved to", MODEL_PATH)


def _load():
    global _data, _model_mtime
    if os.path.exists(MODEL_PATH) and os.path.getmtime(MODEL_PATH) != _model_mtime:
        _data = joblib.load(MODEL_PATH)
        _model_mtime = os.path.getmtime(MODEL_PATH)


def check(event):
    if event.get("event_type") != "login_success" or event.get("source") == "baseline":
        return []
    _load()
    if _data is None:
        return []          # no model trained yet
    model, stats = _data["model"], _data["stats"]
    ip, user = event.get("src_ip"), event.get("user")
    x = features(event["timestamp"], user, ip, stats)
    if model.predict([x])[0] == -1:
        score = model.decision_function([x])[0]
        reasons = []
        if ip not in stats["ips"]:
            reasons.append("IP never seen before")
        if user not in stats["users"]:
            reasons.append("user never seen before")
        t = datetime.fromisoformat(event["timestamp"]).astimezone(IST)
        reasons.append(f"login time {t.strftime('%H:%M')} IST")
        return [("ML-001", "Unusual Login Detected (Machine Learning)", "medium", "T1078",
                 f"Login by '{user}' from {ip} looks unusual compared to normal behaviour "
                 f"(anomaly score {score:.3f}; {', '.join(reasons)}).")]
    return []


def test():
    _load()
    if _data is None:
        print("No model found. Train first.")
        return
    model, stats = _data["model"], _data["stats"]
    known_ip = max(stats["ips"], key=stats["ips"].get)
    known_user = max(stats["users"], key=stats["users"].get)
    day = datetime.now(IST).replace(second=0, microsecond=0)
    cases = [
        ("Normal: 11:00 IST, known user, known IP", day.replace(hour=11, minute=0), known_user, known_ip),
        ("Normal: 16:30 IST, known user, known IP", day.replace(hour=16, minute=30), known_user, known_ip),
        ("Odd: 14:00 IST, known user, NEW IP", day.replace(hour=14, minute=0), known_user, "10.66.66.66"),
        ("Odd: 03:00 IST, known user, known IP", day.replace(hour=3, minute=0), known_user, known_ip),
        ("Odd: 02:30 IST, root, NEW IP", day.replace(hour=2, minute=30), "root", "10.66.66.66"),
    ]
    for name, t, user, ip in cases:
        x = features(t.isoformat(), user, ip, stats)
        print(f"{name:45s} -> {'ANOMALY' if model.predict([x])[0] == -1 else 'normal'}")


if __name__ == "__main__":
    db.init_db()
    {"train": train, "test": test}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: print(
        "Usage: python -m detection.ml_anomaly train|test"))()
