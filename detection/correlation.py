# Drishti SOC - correlation rules (link several events together)
# Owner: Yash (SOC Core Lead)
import config
from server import db


def _count(sql, params):
    return db.query(sql, params)[0]["n"]


def check(event):
    """Return a list of (rule_id, title, severity, technique, description)."""
    found = []
    ip = event.get("src_ip")
    etype = event.get("event_type")
    if not ip or ip in ("-", "None"):
        return found

    # C-001 Brute force: many failed logins from one IP in a short time
    if etype == "login_failed":
        n = _count("SELECT COUNT(*) AS n FROM events WHERE event_type='login_failed' AND src_ip=? AND timestamp>=?",
                   (ip, db.ago_iso(config.BRUTE_FORCE_WINDOW_SEC)))
        if n >= config.BRUTE_FORCE_THRESHOLD:
            found.append(("C-001", "Brute Force Attack (many failed logins)", "medium", "T1110.001",
                          f"{n} failed logins from {ip} in the last {config.BRUTE_FORCE_WINDOW_SEC} seconds "
                          f"on host {event.get('host')}."))

        # C-004 Password spraying: failures for many DIFFERENT users from one IP
        users = _count("SELECT COUNT(DISTINCT user) AS n FROM events WHERE event_type='login_failed' "
                       "AND src_ip=? AND timestamp>=?", (ip, db.ago_iso(300)))
        if users >= 5:
            found.append(("C-004", "Password Spraying (many usernames tried)", "high", "T1110.003",
                          f"{ip} tried {users} different usernames in the last 5 minutes."))

    # C-002 Successful brute force: a login success after many failures from same IP
    if etype == "login_success":
        n = _count("SELECT COUNT(*) AS n FROM events WHERE event_type='login_failed' AND src_ip=? AND timestamp>=?",
                   (ip, db.ago_iso(300)))
        if n >= config.BRUTE_FORCE_THRESHOLD:
            found.append(("C-002", "Successful Brute Force - Account Compromised", "critical", "T1110",
                          f"User '{event.get('user')}' logged in from {ip} after {n} failed attempts "
                          f"in the last 5 minutes. The password was probably guessed."))

    # C-003 Port scan: firewall blocked many different ports from one IP
    if etype == "firewall_block":
        ports = _count("SELECT COUNT(DISTINCT dst_port) AS n FROM events WHERE event_type='firewall_block' "
                       "AND src_ip=? AND timestamp>=?", (ip, db.ago_iso(config.PORT_SCAN_WINDOW_SEC)))
        if ports >= config.PORT_SCAN_THRESHOLD:
            found.append(("C-003", "Port Scan Detected", "medium", "T1046",
                          f"{ip} tried {ports} different ports on {event.get('host')} "
                          f"in the last {config.PORT_SCAN_WINDOW_SEC} seconds."))
    return found
