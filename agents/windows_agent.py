# Drishti SOC - Windows log agent
# Owner: Mohammad (Lab & Collection Lead)
#
# Runs on the Windows VM. Every few seconds it asks Windows (through PowerShell)
# for new Security and Sysmon events, turns them into JSON and sends them to the server.
# Uses only built-in Python (no pip install needed).
#
#   Run in a Command Prompt opened "as Administrator":
#   python windows_agent.py --server http://SERVER-IP:8000
import argparse
import json
import socket
import subprocess
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

SERVER = "http://192.168.43.20:8000"      # <-- CHANGE to the server laptop's IP
API_KEY = "drishti-lab-key-2027"          # <-- must match config.py on the server
HOST = socket.gethostname()
POLL_EVERY = 3                             # seconds

LOGS = {
    "Security": [4624, 4625, 4720, 4732, 1102],
    "Microsoft-Windows-Sysmon/Operational": [1, 3],
}
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SKIP_USERS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-", ""}


def powershell(script):
    full = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='SilentlyContinue'; " + script
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", full],
                         capture_output=True, timeout=60)
    return out.stdout.decode("utf-8", errors="ignore").strip()


def latest_record_id(log):
    out = powershell(f"(Get-WinEvent -LogName '{log}' -MaxEvents 1).RecordId")
    return int(out) if out.isdigit() else 0


def read_new(log, ids, after_id):
    """Return (list of event XML strings, newest record id)."""
    id_filter = " or ".join(f"EventID={i}" for i in ids)
    xpath = f"*[System[({id_filter}) and EventRecordID > {after_id}]]"
    script = (f"$ev = Get-WinEvent -LogName '{log}' -FilterXPath \"{xpath}\" -MaxEvents 500; "
              "if ($ev) { ConvertTo-Json -Compress -InputObject @($ev | Sort-Object RecordId | "
              "ForEach-Object { $_.ToXml() }) }")
    out = powershell(script)
    if not out:
        return [], after_id
    xmls = json.loads(out)
    if isinstance(xmls, str):
        xmls = [xmls]
    newest = after_id
    for x in xmls:
        rid = ET.fromstring(x).find("e:System/e:EventRecordID", NS).text
        newest = max(newest, int(rid))
    return xmls, newest


def parse(xml_text):
    """Turn one Windows event (XML) into a Drishti event, or None if not interesting."""
    root = ET.fromstring(xml_text)
    eid = int(root.find("e:System/e:EventID", NS).text)
    channel = root.find("e:System/e:Channel", NS).text
    data = {d.get("Name"): (d.text or "") for d in root.iter("{%s}Data" % NS["e"])}
    for el in root.iter():                      # event 1102 keeps its data in <UserData>
        tag = el.tag.split("}")[-1]
        if tag in ("SubjectUserName",) and tag not in data:
            data[tag] = el.text or ""

    ev = {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"), "host": HOST, "os": "windows",
          "source": "Sysmon" if "Sysmon" in channel else "Security", "event_id": str(eid)}
    ip = data.get("IpAddress")
    ip = None if ip in (None, "", "-") else ip

    if eid == 4625:
        ev.update(event_type="login_failed", user=data.get("TargetUserName"), src_ip=ip,
                  raw=f"4625 failed logon: user={data.get('TargetUserName')} ip={ip} type={data.get('LogonType')}")
    elif eid == 4624:
        user = data.get("TargetUserName", "")
        if data.get("LogonType") not in ("2", "3", "7", "10", "11") or user.upper() in SKIP_USERS \
                or user.endswith("$") or user.upper().startswith(("DWM-", "UMFD-")):
            return None
        ev.update(event_type="login_success", user=user, src_ip=ip,
                  raw=f"4624 logon: user={user} ip={ip} type={data.get('LogonType')}")
    elif eid == 4720:
        ev.update(event_type="user_created", user=data.get("TargetUserName"),
                  raw=f"4720 user created: {data.get('TargetUserName')} by {data.get('SubjectUserName')}")
    elif eid == 4732:
        if data.get("TargetUserName", "").lower() not in ("administrators", "remote desktop users"):
            return None
        member = data.get("MemberName") if data.get("MemberName") not in (None, "", "-") else data.get("MemberSid")
        ev.update(event_type="user_added_to_admin", user=member,
                  raw=f"4732 {member} added to {data.get('TargetUserName')} by {data.get('SubjectUserName')}")
    elif eid == 1102:
        ev.update(event_type="log_cleared", user=data.get("SubjectUserName"),
                  raw=f"1102 Security log cleared by {data.get('SubjectUserName')}")
    elif eid == 1:
        ev.update(event_type="process_start", user=data.get("User"), process=data.get("Image"),
                  command_line=data.get("CommandLine"),
                  raw=f"Sysmon 1: {data.get('CommandLine', '')[:500]}")
    elif eid == 3:
        ev.update(event_type="network_connection", user=data.get("User"), process=data.get("Image"),
                  dst_ip=data.get("DestinationIp"), dst_port=data.get("DestinationPort"),
                  raw=f"Sysmon 3: {data.get('Image')} -> {data.get('DestinationIp')}:{data.get('DestinationPort')}")
    else:
        return None
    return ev


def send(events):
    req = urllib.request.Request(SERVER + "/api/events", data=json.dumps(events).encode(),
                                 headers={"Content-Type": "application/json", "X-API-Key": API_KEY})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def main():
    print(f"Drishti Windows agent on {HOST} -> {SERVER}")
    last = {log: latest_record_id(log) for log in LOGS}          # start from NOW, not old history
    print("Starting after record IDs:", last)
    if last["Microsoft-Windows-Sysmon/Operational"] == 0:
        print("WARNING: no Sysmon events found. Is Sysmon installed? Are you running as Administrator?")
    queue = []
    loop = 0
    while True:
        loop += 1
        if loop % 20 == 0:                   # if a log was cleared, record IDs can restart from 1
            for log in LOGS:
                current = latest_record_id(log)
                if 0 < current < last[log]:
                    print(f"{log} was cleared - starting again from the beginning")
                    last[log] = 0
        for log, ids in LOGS.items():
            try:
                xmls, last[log] = read_new(log, ids, last[log])
                for x in xmls:
                    ev = parse(x)
                    if ev:
                        queue.append(ev)
            except Exception as e:
                print(f"could not read {log}: {e}")
        if queue:
            try:
                reply = send(queue[:500])
                print(f"sent {len(queue[:500])} events, new alerts: {reply.get('new_alerts')}")
                queue = queue[500:]
            except Exception as e:
                print("server not reachable, will retry:", e)
                queue = queue[-5000:]
        time.sleep(POLL_EVERY)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Drishti SOC log agent")
    ap.add_argument("--server", default=SERVER, help="server address, e.g. http://192.168.43.20:8000")
    ap.add_argument("--key", default=API_KEY, help="API key (same as config.py)")
    args = ap.parse_args()
    SERVER, API_KEY = args.server.rstrip("/"), args.key
    main()
