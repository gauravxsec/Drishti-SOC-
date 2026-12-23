# Drishti SOC

A lightweight Security Operations Center with an integrated Attack Simulation Lab
and automated incident reporting. College mini project, S.Y.B.Sc Cyber & Digital Science,
Dr. D. Y. Patil ACS College, Pimpri.

Team: Gaurav Gore (Attack Lead), Mohammad Kasara (Lab & Collection Lead),
Yash Wankhede (SOC Core Lead: server + detection), Kashish Chaudhary (Dashboard & Reporting Lead).
Guide: Mrs. Shraddha Khorgade.

## Quick start (server laptop)
    python -m venv venv
    venv\Scripts\activate            (Windows)   |   source venv/bin/activate   (Linux)
    pip install -r requirements.txt
    uvicorn server.main:app --host 0.0.0.0 --port 8000
Open http://localhost:8000

## Test without any VMs
    python tools/send_test_events.py
    python tools/test_rules.py

## Folder guide
| Folder / file | Owner | What is inside |
|---|---|---|
| attack_lab/attack_runner.py, win_attacks.ps1, wordlist.txt | Gaurav | Red Button attack runner (Kali), Windows test script |
| agents/, attack_lab/sysmon_config.xml | Mohammad | Linux and Windows log agents, Sysmon config (lab VMs) |
| config.py, server/, detection/ (except it_act_mapping.py), start_server.bat, reset_demo.bat | Yash | Server, database, detection engine, rules, ML, threat intel |
| dashboard/, reports/, alerts/, detection/it_act_mapping.py | Kashish | Dashboard, PDF incident reports, Telegram alerts, IT Act mapping |
| tools/ | Yash (send_test_events.py: everyone) | Test scripts, baseline data, feed updater |

Attack scripts must only be used against the team's own lab virtual machines.
