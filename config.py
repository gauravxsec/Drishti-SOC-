# ============================================================
#  Drishti SOC - shared settings (one file for the whole team)
#  Owner: Yash (SOC Core Lead) - ask him before changing anything here
#  Change the values marked  <-- CHANGE  before running.
# ============================================================
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

# Secret key the agents must send with every request.
# Use the same value in agents/linux_agent.py and agents/windows_agent.py
API_KEY = "drishti-lab-key-2027"          # <-- CHANGE (any long random text)

# SQLite database file (created automatically)
DB_PATH = os.path.join(DATA_DIR, "drishti.db")

# Telegram alerts (leave empty to switch Telegram off)
TELEGRAM_BOT_TOKEN = ""                    # <-- CHANGE (from @BotFather)
TELEGRAM_CHAT_ID = ""                      # <-- CHANGE (from getUpdates)
TELEGRAM_MIN_SEVERITY = "high"             # send alerts of this level and above

# Attack Lab runner on the Kali VM (used by the Red Button)
RUNNER_URL = "http://192.168.43.50:9000"   # <-- CHANGE (Kali VM IP)
RUNNER_TOKEN = "redbutton-2027"            # <-- CHANGE (same as attack_lab/attack_runner.py)

# Detection tuning
BRUTE_FORCE_THRESHOLD = 5      # failed logins ...
BRUTE_FORCE_WINDOW_SEC = 60    # ... within this many seconds
PORT_SCAN_THRESHOLD = 8        # different ports blocked (UFW logs only ~10 per burst)...
PORT_SCAN_WINDOW_SEC = 60      # ... within this many seconds
DUPLICATE_SUPPRESS_SEC = 300   # same alert for same IP/host is not repeated for 5 minutes
INCIDENT_WINDOW_SEC = 1800     # alerts from same IP/host within 30 min = one incident

# Organisation details printed on incident reports
ORG_NAME = "Drishti SOC Lab - Dr. D. Y. Patil ACS College, Pimpri"
ORG_CONTACT = "Team Drishti SOC (S.Y.B.Sc Cyber & Digital Science)"

# ------------------------------------------------------------
# Private settings: create a file called local_config.py next to this file
# and put secrets there (Telegram token, real IPs). It is NOT uploaded to
# GitHub (.gitignore), and anything in it replaces the values above.
# Example local_config.py:
#     TELEGRAM_BOT_TOKEN = "123456:ABC..."
#     TELEGRAM_CHAT_ID = "-1001234567890"
#     RUNNER_URL = "http://192.168.43.50:9000"
# ------------------------------------------------------------
try:
    from local_config import *  # noqa: F401,F403
except ImportError:
    pass
