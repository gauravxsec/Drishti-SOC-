# Drishti SOC - threat intelligence (known bad IP addresses)
# Owner: Yash (SOC Core Lead)
#
# Two lists are used:
#   data/feodo_blocklist.txt  - downloaded from abuse.ch by tools/update_feeds.py
# The lists are re-read automatically whenever one of the files changes.
#   data/custom_blocklist.txt - our own list (one IP per line, # for comments)
import os

import config

FILES = [os.path.join(config.DATA_DIR, "feodo_blocklist.txt"),
         os.path.join(config.DATA_DIR, "custom_blocklist.txt")]

_bad_ips = set()
_file_times = None


def _mtimes():
    return [os.path.getmtime(p) if os.path.exists(p) else 0 for p in FILES]


def _load():
    global _bad_ips, _file_times
    ips = set()
    for path in FILES:
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        ips.add(line.split()[0])
    _bad_ips = ips
    _file_times = _mtimes()


def is_bad(ip):
    if _file_times != _mtimes():          # a list file changed -> load it again
        _load()
    return ip in _bad_ips


def check(event):
    found = []
    for field in ("src_ip", "dst_ip"):
        ip = event.get(field)
        if ip and is_bad(ip):
            found.append(("TI-001", "Known Malicious IP Address", "high", "T1071",
                          f"{field} {ip} is on a threat intelligence blocklist "
                          f"(host {event.get('host')}, event {event.get('event_type')})."))
    return found
