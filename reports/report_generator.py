# Drishti SOC - CERT-In style incident report (PDF)
# Owner: Kashish (Dashboard & Reporting Lead)
#
# Test from the project folder:   python -m reports.report_generator 1
#   (creates data/incident_1.pdf for incident number 1)
import hashlib
import io
import json
import sys
from datetime import datetime, timedelta, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

import config
from server import db

IST = timezone(timedelta(hours=5, minutes=30))

RECOMMEND = {
    "T1110.001": "Block the source IP on the firewall; enforce strong passwords and account lockout.",
    "T1110.003": "Block the source IP; enforce account lockout; check all targeted accounts.",
    "T1110": "Reset the compromised password immediately; end active sessions; review what the account did.",
    "T1046": "Block the scanning IP; close ports that are not needed.",
    "T1136.001": "Disable or delete the unknown account; find out who created it.",
    "T1098": "Remove the user from the admin group; review all admin group members.",
    "T1053.005": "Delete the unknown scheduled task; check what program it runs.",
    "T1059.001": "Decode the PowerShell command and check it; isolate the machine if it is malicious.",
    "T1059.004": "Kill the shell process; isolate the machine; check for further access.",
    "T1070.001": "Treat as serious: preserve remaining evidence; check backups of logs.",
    "T1070.002": "Preserve remaining evidence; forward logs to a central server (already done by Drishti SOC).",
    "T1078": "Confirm with the user whether the login was genuine; reset the password if not.",
    "T1078.003": "Disable direct root login over SSH (PermitRootLogin no).",
    "T1003.008": "Assume password hashes are stolen: reset passwords of all users on the system.",
    "T1105": "Find and delete the downloaded file; scan the machine with antivirus.",
    "T1571": "Block the destination IP and port; check which program made the connection.",
    "T1071": "Block the IP on the firewall; check the machine for malware.",
    "T1033": "Usually follows a break-in: check what happened before and after.",
    "T1087.001": "Usually follows a break-in: check what happened before and after.",
}


def ist(ts):
    try:
        return datetime.fromisoformat(ts).astimezone(IST).strftime("%d-%m-%Y %H:%M:%S IST")
    except Exception:
        return str(ts)


def build_pdf(incident_id):
    inc = db.query("SELECT * FROM incidents WHERE id=?", (incident_id,))
    if not inc:
        return None
    inc = inc[0]
    alerts = db.query("SELECT * FROM alerts WHERE incident_id=? ORDER BY id", (incident_id,))
    event_ids = sorted({i for a in alerts for i in json.loads(a["event_ids"] or "[]") if i})
    linked = db.query(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(event_ids))})",
                      event_ids) if event_ids else []
    start = (datetime.fromisoformat(inc["first_seen"]) - timedelta(minutes=5)).isoformat(timespec="seconds")
    same_ip = db.query("SELECT * FROM events WHERE src_ip=? AND timestamp BETWEEN ? AND ? LIMIT 60",
                       (inc["incident_key"], start, inc["last_seen"]))
    events = sorted({e["id"]: e for e in linked + same_ip}.values(), key=lambda e: e["id"])
    hosts = sorted({e["host"] for e in events if e["host"]} | {a["host"] for a in alerts if a["host"]})
    oses = sorted({e["os"] for e in events if e["os"]})
    users = sorted({a["user"] for a in alerts if a["user"] and a["user"] != "None"})
    techniques = []
    for a in alerts:
        if a["technique"] and a["technique"] not in [t[0] for t in techniques]:
            techniques.append((a["technique"], a["tactic"], a["it_act"]))

    first = datetime.fromisoformat(inc["first_seen"])
    deadline = (first + timedelta(hours=6)).astimezone(IST).strftime("%d-%m-%Y %H:%M IST")

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"Incident Report #{incident_id}")
    ss = getSampleStyleSheet()
    H = ParagraphStyle("H", parent=ss["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=4, keepWithNext=1,
                       textColor=colors.HexColor("#14213D"))
    N = ParagraphStyle("N", parent=ss["Normal"], fontSize=9, leading=12)
    S = ParagraphStyle("S", parent=N, fontSize=8, leading=10)

    def table(rows, widths, header=True):
        data = [[Paragraph(str(c if c is not None else "-"), S) for c in r] for r in rows]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
        st = [("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]
        if header:
            st.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9E2F3")))
        else:
            st.append(("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F2F2F2")))
        t.setStyle(TableStyle(st))
        return t

    sev_color = {"low": "#2E86C1", "medium": "#B9770E", "high": "#CB4335", "critical": "#7B241C"}
    story = [
        Paragraph("<b>CYBER SECURITY INCIDENT REPORT</b>", ParagraphStyle("T", parent=ss["Title"], fontSize=16)),
        Paragraph("Prepared in CERT-In incident reporting style  |  Generated automatically by Drishti SOC", N),
        Spacer(1, 6),
        Paragraph(f"<font color='{sev_color.get(inc['severity'], 'black')}'><b>Severity: "
                  f"{inc['severity'].upper()}</b></font>  |  Incident #{inc['id']}  |  Status: {inc['status']}", N),
        Paragraph("1. Reporting Organisation", H),
        table([["Organisation", config.ORG_NAME], ["Contact", config.ORG_CONTACT],
               ["Report generated", datetime.now(IST).strftime("%d-%m-%Y %H:%M:%S IST")]], [45, 129], header=False),
        Paragraph("2. Incident Summary", H),
        table([["Incident title", inc["title"]], ["Type of incident", ", ".join(sorted({a['title'] for a in alerts}))],
               ["First detected", ist(inc["first_seen"])], ["Last activity", ist(inc["last_seen"])],
               ["Number of alerts", inc["alert_count"]],
               ["CERT-In 6-hour reporting deadline", deadline]], [45, 129], header=False),
        Paragraph("3. Affected Systems", H),
        table([["Host name(s)", ", ".join(hosts) or "-"], ["Operating system(s)", ", ".join(oses) or "-"],
               ["User account(s) involved", ", ".join(users) or "-"]], [45, 129], header=False),
        Paragraph("4. Source of Attack", H),
        table([["Source IP address", inc["incident_key"]]], [45, 129], header=False),
        Paragraph("5. Timeline of Alerts", H),
        table([["Time (IST)", "Alert", "Severity", "MITRE"]] +
              [[ist(a["timestamp"]), f"<b>{a['title']}</b><br/>{a['description']}", a["severity"].upper(),
                a["technique"]] for a in alerts], [30, 104, 18, 22]),
        Paragraph("6. MITRE ATT&amp;CK Techniques and IT Act, 2000 (indicative)", H),
        table([["Technique", "Tactic", "IT Act, 2000 (indicative - verify with faculty)"]] +
              [[t, tac, act] for t, tac, act in techniques], [24, 34, 116]),
        Paragraph("7. Recommended Actions", H),
    ]
    for t, _, _ in techniques:
        if t in RECOMMEND:
            story.append(Paragraph(f"&bull; <b>{t}:</b> {RECOMMEND[t]}", N))

    story.append(Paragraph("8. Evidence (log entries linked to the alerts)", H))
    raw_lines = [f"{e['timestamp']} | {e['host']} | {e['source']} | {e['raw']}" for e in events][:40]
    evidence_hash = hashlib.sha256("\n".join(raw_lines).encode()).hexdigest()
    if raw_lines:
        story.append(table([["Received (IST)", "Host", "Log entry"]] +
                           [[ist(e["timestamp"]), e["host"], (e["raw"] or "")[:300].replace("<", "&lt;")]
                            for e in events[:40]], [30, 26, 118]))
    story.append(Spacer(1, 4))
    story.append(Paragraph(f"SHA-256 hash of the evidence above (to show it was not changed later): "
                           f"<font face='Courier'>{evidence_hash}</font>", S))
    story.append(Spacer(1, 8))
    story.append(Paragraph("<i>This report was generated by Drishti SOC in a college lab for learning purposes. "
                           "IT Act sections are indicative only and are not a legal opinion.</i>", S))
    doc.build(story)
    return buf.getvalue()


if __name__ == "__main__":
    inc_id = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    pdf = build_pdf(inc_id)
    if pdf is None:
        print(f"Incident {inc_id} not found.")
    else:
        out = f"{config.DATA_DIR}/incident_{inc_id}.pdf"
        open(out, "wb").write(pdf)
        print("Report saved:", out)
