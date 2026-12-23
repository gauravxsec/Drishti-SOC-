# Drishti SOC - central server (FastAPI)
# Owner: Yash (SOC Core Lead)
#
# Start from the project folder:
#   uvicorn server.main:app --host 0.0.0.0 --port 8000
# Then open http://localhost:8000 in the browser.
import os
from collections import Counter
from typing import List

import requests
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

import config
from alerts import telegram_alert
from detection import engine
from detection.mitre import TACTIC_ORDER, TECHNIQUES
from reports import report_generator
from server import db

app = FastAPI(title="Drishti SOC")
db.init_db()

DASHBOARD_DIR = os.path.join(config.BASE_DIR, "dashboard")


def check_key(key):
    if key != config.API_KEY:
        raise HTTPException(status_code=401, detail="Wrong or missing API key")


# ---------- 1. Agents send logs here ----------
@app.post("/api/events")
def receive_events(events: List[dict], x_api_key: str = Header(default="")):
    check_key(x_api_key)
    new_alerts = 0
    for ev in events:
        saved = db.insert_event(ev)
        for alert in engine.analyze(saved):
            new_alerts += 1
            print(f"[ALERT] {alert['severity'].upper():8s} {alert['title']}  ({alert.get('src_ip') or alert.get('host')})")
            telegram_alert.notify(alert)
    return {"received": len(events), "new_alerts": new_alerts}


# ---------- 2. Dashboard reads data from here ----------
@app.get("/api/stats")
def stats():
    q = lambda sql, p=(): db.query(sql, p)[0]["n"]
    by_sev = {r["severity"]: r["n"] for r in db.query("SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity")}
    hosts = db.query("SELECT host, MAX(timestamp) AS last_seen, COUNT(*) AS n FROM events GROUP BY host")
    return {
        "events": q("SELECT COUNT(*) AS n FROM events"),
        "events_last_5_min": q("SELECT COUNT(*) AS n FROM events WHERE timestamp>=?", (db.ago_iso(300),)),
        "alerts": q("SELECT COUNT(*) AS n FROM alerts"),
        "open_incidents": q("SELECT COUNT(*) AS n FROM incidents WHERE status='open'"),
        "by_severity": {s: by_sev.get(s, 0) for s in ["low", "medium", "high", "critical"]},
        "hosts": hosts,
    }


@app.get("/api/alerts")
def alerts(limit: int = 50):
    return db.query("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))


@app.get("/api/alerts/timeline")
def alerts_timeline():
    """Number of alerts per minute for the last 60 minutes (for the line chart)."""
    rows = db.query("SELECT substr(timestamp, 1, 16) AS minute, COUNT(*) AS n FROM alerts "
                    "WHERE timestamp>=? GROUP BY minute ORDER BY minute", (db.ago_iso(3600),))
    return rows


@app.get("/api/events/recent")
def recent_events(limit: int = 30):
    return db.query("SELECT id, timestamp, host, os, source, event_type, user, src_ip, raw "
                    "FROM events ORDER BY id DESC LIMIT ?", (limit,))


@app.get("/api/incidents")
def incidents():
    return db.query("SELECT * FROM incidents ORDER BY id DESC LIMIT 50")


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: int):
    inc = db.query("SELECT * FROM incidents WHERE id=?", (incident_id,))
    if not inc:
        raise HTTPException(404, "Incident not found")
    return {"incident": inc[0],
            "alerts": db.query("SELECT * FROM alerts WHERE incident_id=? ORDER BY id", (incident_id,))}


@app.post("/api/incidents/{incident_id}/close")
def close_incident(incident_id: int):
    conn = db.connect()
    conn.execute("UPDATE incidents SET status='closed' WHERE id=?", (incident_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.get("/api/incidents/{incident_id}/report")
def incident_report(incident_id: int):
    pdf = report_generator.build_pdf(incident_id)
    if pdf is None:
        raise HTTPException(404, "Incident not found")
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=Drishti_Incident_{incident_id}.pdf"})


@app.get("/api/mitre")
def mitre():
    """Alert count for every technique, grouped by tactic (for the heatmap)."""
    counts = Counter(r["technique"] for r in db.query("SELECT technique FROM alerts"))
    result = []
    for tactic in TACTIC_ORDER:
        result.append({"tactic": tactic, "techniques": [
            {"id": tid, "name": name, "count": counts.get(tid, 0)}
            for tid, (name, tac) in TECHNIQUES.items() if tac == tactic]})
    return result


# ---------- 3. Red Button: ask the Kali attack runner to start the demo attack ----------
@app.post("/api/redbutton")
def red_button(scenario: str = "full_chain"):
    try:
        r = requests.post(f"{config.RUNNER_URL}/run/{scenario}", headers={"X-Token": config.RUNNER_TOKEN}, timeout=5)
        return r.json()
    except Exception as e:
        raise HTTPException(502, f"Could not reach the attack runner at {config.RUNNER_URL}: {e}")


@app.post("/api/reload-rules")
def reload_rules():
    return {"rules_loaded": engine.reload_rules()}


# ---------- 4. Serve the dashboard web page ----------
app.mount("/static", StaticFiles(directory=DASHBOARD_DIR), name="static")


@app.get("/")
def home():
    return FileResponse(os.path.join(DASHBOARD_DIR, "index.html"))
