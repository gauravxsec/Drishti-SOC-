# Drishti SOC - detection engine: runs every check on every new event
# Owner: Yash (SOC Core Lead)
from detection import correlation, ml_anomaly, rule_engine, threat_intel
from detection.it_act_mapping import lookup as it_act_lookup
from detection.mitre import describe
from server import db

RULES = rule_engine.load_rules()


def reload_rules():
    global RULES
    RULES = rule_engine.load_rules()
    return len(RULES)


def analyze(event):
    """Check one saved event. Returns the list of NEW alerts created."""
    hits = []

    # 1) Sigma-style rules (one event at a time)
    for rule in RULES:
        if rule_engine.matches(event, rule):
            details = f" [host: {event.get('host')}, user: {event.get('user')}"
            if event.get("command_line"):
                details += f", command: {str(event.get('command_line'))[:150]}"
            if event.get("dst_ip"):
                details += f", destination: {event.get('dst_ip')}:{event.get('dst_port')}"
            hits.append((rule["id"], rule["title"], rule.get("level", "medium"),
                         rule_engine.technique_of(rule), rule.get("description", "") + details + "]"))

    # 2) Correlation (several events together), 3) threat intel, 4) machine learning
    for module in (correlation, threat_intel, ml_anomaly):
        try:
            hits.extend(module.check(event))
        except Exception as e:                       # one broken module must not stop the others
            print(f"[engine] {module.__name__} error: {e}")

    alerts = []
    for rule_id, title, severity, technique, description in hits:
        key = event.get("src_ip") or event.get("host")
        if db.is_duplicate(rule_id, key):
            continue                                  # same alert recently - don't spam
        name, tactic = describe(technique)
        alert = {
            "rule_id": rule_id, "title": title, "severity": severity.lower(),
            "technique": technique, "tactic": tactic, "it_act": it_act_lookup(technique),
            "host": event.get("host"), "src_ip": event.get("src_ip"), "user": event.get("user"),
            "description": description, "event_ids": [event.get("id")],
        }
        alerts.append(db.insert_alert(alert))
    return alerts
