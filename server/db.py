# Drishti SOC - database layer (SQLite)
# Owner: Yash (SOC Core Lead)
import json
import sqlite3
import threading
from datetime import datetime, timezone, timedelta

import config

_lock = threading.Lock()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ago_iso(seconds):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def connect():
    conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = connect()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT, agent_time TEXT, host TEXT, os TEXT, source TEXT,
        event_type TEXT, user TEXT, src_ip TEXT, dst_ip TEXT, dst_port TEXT,
        process TEXT, command_line TEXT, event_id TEXT, raw TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
    CREATE INDEX IF NOT EXISTS idx_events_ip ON events(src_ip, event_type);

    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_key TEXT, title TEXT, severity TEXT, status TEXT,
        first_seen TEXT, last_seen TEXT, alert_count INTEGER
    );

    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT, rule_id TEXT, title TEXT, severity TEXT,
        technique TEXT, tactic TEXT, it_act TEXT, host TEXT, src_ip TEXT,
        user TEXT, description TEXT, event_ids TEXT, incident_id INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(timestamp);
    """)
    conn.commit()
    conn.close()


EVENT_FIELDS = ["agent_time", "host", "os", "source", "event_type", "user", "src_ip",
                "dst_ip", "dst_port", "process", "command_line", "event_id", "raw"]


def insert_event(event):
    """Save one event. The server's own clock is used as 'timestamp'."""
    row = {f: (str(event.get(f)) if event.get(f) is not None else None) for f in EVENT_FIELDS}
    row["agent_time"] = event.get("timestamp")
    row["timestamp"] = now_iso()
    with _lock:
        conn = connect()
        cur = conn.execute(
            f"INSERT INTO events (timestamp, {', '.join(EVENT_FIELDS)}) VALUES (?{', ?' * len(EVENT_FIELDS)})",
            [row["timestamp"]] + [row[f] for f in EVENT_FIELDS])
        conn.commit()
        row["id"] = cur.lastrowid
        conn.close()
    return row


def query(sql, params=()):
    conn = connect()
    rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    conn.close()
    return rows


SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def is_duplicate(rule_id, key):
    rows = query("SELECT id FROM alerts WHERE rule_id=? AND (src_ip=? OR host=?) AND timestamp>=? LIMIT 1",
                 (rule_id, key, key, ago_iso(config.DUPLICATE_SUPPRESS_SEC)))
    return len(rows) > 0


def insert_alert(alert):
    """Save an alert and attach it to an incident (same IP/host within 30 min)."""
    key = alert.get("src_ip") or alert.get("host") or "unknown"
    ts = now_iso()
    with _lock:
        conn = connect()
        inc = conn.execute("SELECT * FROM incidents WHERE incident_key=? AND last_seen>=? ORDER BY id DESC LIMIT 1",
                           (key, ago_iso(config.INCIDENT_WINDOW_SEC))).fetchone()
        if inc:
            inc_id = inc["id"]
            sev = alert["severity"] if SEV_RANK[alert["severity"]] > SEV_RANK[inc["severity"]] else inc["severity"]
            title = alert["title"] if SEV_RANK[alert["severity"]] > SEV_RANK[inc["severity"]] else inc["title"]
            conn.execute("UPDATE incidents SET last_seen=?, severity=?, title=?, alert_count=alert_count+1 WHERE id=?",
                         (ts, sev, title, inc_id))
        else:
            cur = conn.execute("INSERT INTO incidents (incident_key, title, severity, status, first_seen, last_seen, alert_count) "
                               "VALUES (?,?,?,?,?,?,1)", (key, alert["title"], alert["severity"], "open", ts, ts))
            inc_id = cur.lastrowid
        cur = conn.execute(
            "INSERT INTO alerts (timestamp, rule_id, title, severity, technique, tactic, it_act, host, src_ip, user, "
            "description, event_ids, incident_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ts, alert["rule_id"], alert["title"], alert["severity"], alert.get("technique"), alert.get("tactic"),
             alert.get("it_act"), alert.get("host"), alert.get("src_ip"), alert.get("user"),
             alert.get("description"), json.dumps(alert.get("event_ids", [])), inc_id))
        conn.commit()
        alert_id = cur.lastrowid
        conn.close()
    alert.update({"id": alert_id, "timestamp": ts, "incident_id": inc_id})
    return alert
