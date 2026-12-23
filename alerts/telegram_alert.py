# Drishti SOC - send alerts to Telegram
# Owner: Kashish (Dashboard & Reporting Lead)
#
# Test from the project folder:   python -m alerts.telegram_alert
import threading

import requests

import config

ICON = {"low": "[LOW]", "medium": "[MEDIUM]", "high": "[HIGH]", "critical": "[CRITICAL]"}
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _send(text):
    url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        r = requests.post(url, data={"chat_id": config.TELEGRAM_CHAT_ID, "text": text}, timeout=10)
        if r.status_code != 200:
            print("[telegram] error:", r.text)
    except Exception as e:
        print("[telegram] could not send:", e)


def notify(alert):
    """Send an alert if Telegram is set up and the severity is high enough."""
    if not config.TELEGRAM_BOT_TOKEN or not config.TELEGRAM_CHAT_ID:
        return
    if RANK.get(alert["severity"], 0) < RANK.get(config.TELEGRAM_MIN_SEVERITY, 3):
        return
    text = (f"DRISHTI SOC ALERT {ICON.get(alert['severity'], '')}\n"
            f"{alert['title']}\n"
            f"Host: {alert.get('host')}   Source IP: {alert.get('src_ip')}\n"
            f"MITRE: {alert.get('technique')} ({alert.get('tactic')})\n"
            f"IT Act: {alert.get('it_act')}\n"
            f"Incident #{alert.get('incident_id')} - open the dashboard for details.")
    threading.Thread(target=_send, args=(text,), daemon=True).start()   # don't slow down the server


if __name__ == "__main__":
    if not config.TELEGRAM_BOT_TOKEN:
        print("Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in config.py first.")
    else:
        _send("Drishti SOC: Telegram test message. If you can read this, alerts are working!")
        print("Test message sent. Check your phone.")
