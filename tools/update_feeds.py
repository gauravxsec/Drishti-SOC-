# Drishti SOC - download free threat intelligence (abuse.ch Feodo Tracker IP blocklist)
# Owner: Yash (SOC Core Lead)
#
#   python tools/update_feeds.py
# Run it once a day (needs internet). The server picks up the new list automatically.
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config  # noqa: E402

FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
OUT = os.path.join(config.DATA_DIR, "feodo_blocklist.txt")
CUSTOM = os.path.join(config.DATA_DIR, "custom_blocklist.txt")

try:
    with urllib.request.urlopen(FEED_URL, timeout=20) as r:
        text = r.read().decode("utf-8", errors="ignore")
    ips = [l for l in text.splitlines() if l and not l.startswith("#")]
    with open(OUT, "w") as f:
        f.write(text)
    print(f"Downloaded {len(ips)} malicious IPs from abuse.ch -> {OUT}")
except Exception as e:
    print("Download failed (check internet):", e)

if not os.path.exists(CUSTOM):
    with open(CUSTOM, "w") as f:
        f.write("# Our own blocklist - one IP per line.\n"
                "# For the demo, put the Kali attacker VM's IP here to show a threat-intel hit.\n")
    print("Created", CUSTOM)
