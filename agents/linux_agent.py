#!/usr/bin/env python3
# Drishti SOC - Linux log agent
# Owner: Mohammad (Lab & Collection Lead)
#
# Runs on the Ubuntu VM. Watches /var/log/auth.log and /var/log/ufw.log,
# turns each interesting line into a JSON event and sends it to the server.
# Uses only built-in Python (no pip install needed).
#
#   sudo python3 linux_agent.py --server http://SERVER-IP:8000
import argparse
import json
import os
import re
import socket
import time
import urllib.request
from datetime import datetime, timezone

SERVER = "http://192.168.43.20:8000"      # <-- CHANGE to the server laptop's IP
API_KEY = "drishti-lab-key-2027"          # <-- must match config.py on the server
HOST = socket.gethostname()
FILES = {"/var/log/auth.log": "auth.log", "/var/log/ufw.log": "ufw.log"}
SEND_EVERY = 2                             # seconds

# ---- patterns: (event_type, regular expression) ----
PATTERNS = [
    ("login_failed",  re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")),
    ("login_success", re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")),
    ("user_created",  re.compile(r"useradd\[\d+\]: new user: name=(?P<user>[^,\s]+)")),
    ("user_added_to_admin", re.compile(r"usermod\[\d+\]: add '(?P<user>[^']+)' to group '(?:sudo|admin|wheel)'")),
    ("user_added_to_admin", re.compile(r"gpasswd\[\d+\]: user (?P<user>\S+) added by \S+ to group (?:sudo|admin|wheel)")),
    ("sudo_command",  re.compile(r"sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")),
    ("firewall_block", re.compile(r"\[UFW BLOCK\].*SRC=(?P<ip>[\d.]+) DST=(?P<dst>[\d.]+).*?(?:DPT=(?P<port>\d+))?")),
]

# remember which IP each user logged in from, so later sudo/useradd lines can be linked to it
last_login_ip = {}
last_sudo_user = None


def parse(line, source):
    global last_sudo_user
    for event_type, pattern in PATTERNS:
        m = pattern.search(line)
        if not m:
            continue
        d = m.groupdict()
        event = {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "host": HOST, "os": "linux", "source": source, "event_type": event_type,
                 "user": d.get("user"), "src_ip": d.get("ip"), "raw": line.strip()[:1000]}
        if event_type == "firewall_block":
            port = re.search(r"DPT=(\d+)", line)
            event.update({"dst_ip": d.get("dst"), "dst_port": port.group(1) if port else None, "user": None})
        if event_type == "login_success":
            last_login_ip[d["user"]] = d["ip"]
        if event_type == "sudo_command":
            event["command_line"] = d["cmd"].strip()
            event["src_ip"] = last_login_ip.get(d["user"])        # IP of that user's SSH session
            last_sudo_user = d["user"]
        if event_type in ("user_created", "user_added_to_admin"):
            event["src_ip"] = last_login_ip.get(last_sudo_user)   # done by the last sudo user
        return event
    return None                                                     # not interesting


def send(events):
    req = urllib.request.Request(SERVER + "/api/events", data=json.dumps(events).encode(),
                                 headers={"Content-Type": "application/json", "X-API-Key": API_KEY})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


class Follower:
    """Reads new lines from a file, like 'tail -f'. Handles log rotation."""

    def __init__(self, path):
        self.path, self.f, self.inode = path, None, None

    def lines(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        if self.f is None or st.st_ino != self.inode or st.st_size < self.f.tell():
            first_open = self.f is None
            if self.f:
                self.f.close()
            self.f = open(self.path, "r", errors="ignore")
            self.inode = st.st_ino
            if first_open:
                self.f.seek(0, os.SEEK_END)     # start from the end: only NEW lines
        return self.f.readlines()


def main():
    print(f"Drishti Linux agent on {HOST} -> {SERVER}")
    followers = {path: Follower(path) for path in FILES}
    queue = []
    while True:
        for path, follower in followers.items():
            for line in follower.lines():
                event = parse(line, FILES[path])
                if event:
                    queue.append(event)
        if queue:
            try:
                reply = send(queue[:500])
                print(f"sent {len(queue[:500])} events, new alerts: {reply.get('new_alerts')}")
                queue = queue[500:]
            except Exception as e:
                print("server not reachable, will retry:", e)
                queue = queue[-5000:]            # keep at most 5000 waiting events
        time.sleep(SEND_EVERY)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Drishti SOC log agent")
    ap.add_argument("--server", default=SERVER, help="server address, e.g. http://192.168.43.20:8000")
    ap.add_argument("--key", default=API_KEY, help="API key (same as config.py)")
    args = ap.parse_args()
    SERVER, API_KEY = args.server.rstrip("/"), args.key
    main()
