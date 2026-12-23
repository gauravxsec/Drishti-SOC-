# Drishti SOC - send FAKE test events to the server (no VMs needed)
# Used by everyone to test the server, rules and dashboard before the lab is ready.
#
#   python tools/send_test_events.py                 (runs every scenario)
#   python tools/send_test_events.py bruteforce      (runs one scenario)
# Scenarios: bruteforce, portscan, linux_post, windows, normal
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone

SERVER = "http://localhost:8000"      # change if the server runs on another laptop
API_KEY = "drishti-lab-key-2027"      # must match config.py

ATTACKER = "192.168.43.66"
LINUX = "ubuntu-lab"
WIN = "WIN-LAB"


def ev(**kw):
    kw.setdefault("timestamp", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return kw


def send(events):
    req = urllib.request.Request(SERVER + "/api/events", data=json.dumps(events).encode(),
                                 headers={"Content-Type": "application/json", "X-API-Key": API_KEY})
    with urllib.request.urlopen(req, timeout=10) as r:
        print("  server replied:", r.read().decode())


def bruteforce():
    print("Scenario: SSH brute force followed by a successful login")
    for i in range(8):
        send([ev(host=LINUX, os="linux", source="auth.log", event_type="login_failed", user="demo",
                 src_ip=ATTACKER, raw=f"sshd[1{i}]: Failed password for demo from {ATTACKER} port 4{i}122 ssh2")])
        time.sleep(0.3)
    send([ev(host=LINUX, os="linux", source="auth.log", event_type="login_success", user="demo",
             src_ip=ATTACKER, raw=f"sshd[200]: Accepted password for demo from {ATTACKER} port 45000 ssh2")])


def portscan():
    print("Scenario: port scan blocked by the firewall")
    batch = [ev(host=LINUX, os="linux", source="ufw.log", event_type="firewall_block", src_ip=ATTACKER,
                dst_ip="192.168.43.20", dst_port=str(p),
                raw=f"[UFW BLOCK] IN=enp0s3 SRC={ATTACKER} DST=192.168.43.20 PROTO=TCP DPT={p}")
             for p in [21, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 8080]]
    send(batch)


def linux_post():
    print("Scenario: attacker creates a backdoor user and reads /etc/shadow")
    send([
        ev(host=LINUX, os="linux", source="auth.log", event_type="sudo_command", user="demo", src_ip=ATTACKER,
           command_line="/usr/sbin/useradd -m backdoor",
           raw="sudo: demo : TTY=pts/0 ; PWD=/home/demo ; USER=root ; COMMAND=/usr/sbin/useradd -m backdoor"),
        ev(host=LINUX, os="linux", source="auth.log", event_type="user_created", user="backdoor", src_ip=ATTACKER,
           raw="useradd[300]: new user: name=backdoor, UID=1002, GID=1002, home=/home/backdoor, shell=/bin/sh"),
        ev(host=LINUX, os="linux", source="auth.log", event_type="user_added_to_admin", user="backdoor",
           src_ip=ATTACKER, raw="usermod[301]: add 'backdoor' to group 'sudo'"),
        ev(host=LINUX, os="linux", source="auth.log", event_type="sudo_command", user="demo", src_ip=ATTACKER,
           command_line="/usr/bin/cat /etc/shadow",
           raw="sudo: demo : TTY=pts/0 ; PWD=/home/demo ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"),
    ])


def windows():
    print("Scenario: suspicious activity on the Windows VM")
    send([
        ev(host=WIN, os="windows", source="Sysmon", event_type="process_start", user="WIN-LAB\\student",
           process="C:\\Windows\\System32\\whoami.exe", command_line="whoami /all", event_id="1",
           raw="Sysmon 1: whoami /all"),
        ev(host=WIN, os="windows", source="Sysmon", event_type="process_start", user="WIN-LAB\\student",
           process="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
           command_line="powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA",
           event_id="1", raw="Sysmon 1: powershell.exe -NoProfile -EncodedCommand VwByAGkAdABl..."),
        ev(host=WIN, os="windows", source="Security", event_type="user_created", user="drishti_test",
           event_id="4720", raw="4720: A user account was created: drishti_test"),
        ev(host=WIN, os="windows", source="Security", event_type="user_added_to_admin", user="drishti_test",
           event_id="4732", raw="4732: drishti_test added to Administrators"),
        ev(host=WIN, os="windows", source="Sysmon", event_type="network_connection", user="WIN-LAB\\student",
           process="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
           dst_ip=ATTACKER, dst_port="4444", event_id="3", raw=f"Sysmon 3: powershell.exe -> {ATTACKER}:4444"),
    ])


def normal():
    print("Scenario: normal activity (should NOT create alerts)")
    send([ev(host=LINUX, os="linux", source="auth.log", event_type="login_success", user="student",
             src_ip="192.168.43.10", raw="sshd[400]: Accepted password for student from 192.168.43.10 port 50000 ssh2"),
          ev(host=WIN, os="windows", source="Sysmon", event_type="process_start", user="WIN-LAB\\student",
             process="C:\\Windows\\notepad.exe", command_line="notepad.exe", event_id="1", raw="Sysmon 1: notepad.exe")])


SCENARIOS = {"normal": normal, "portscan": portscan, "bruteforce": bruteforce, "linux_post": linux_post,
             "windows": windows}

if __name__ == "__main__":
    names = sys.argv[1:] or list(SCENARIOS)
    for n in names:
        SCENARIOS[n]()
        time.sleep(1)
    print("Done. Open the dashboard to see the alerts.")
