# MITRE ATT&CK techniques used by Drishti SOC
# Owner: Yash (SOC Core Lead)
# Format:  technique ID : (technique name, tactic)
TECHNIQUES = {
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1110":     ("Brute Force (successful)", "Credential Access"),
    "T1046":     ("Network Service Discovery (Port Scan)", "Discovery"),
    "T1033":     ("System Owner/User Discovery", "Discovery"),
    "T1087.001": ("Account Discovery: Local Account", "Discovery"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1098":     ("Account Manipulation (added to admin group)", "Persistence"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1059.001": ("Command Interpreter: PowerShell", "Execution"),
    "T1059.004": ("Command Interpreter: Unix Shell", "Execution"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion"),
    "T1070.002": ("Clear Linux System Logs", "Defense Evasion"),
    "T1078":     ("Valid Accounts (unusual login)", "Initial Access"),
    "T1078.003": ("Valid Accounts: Local Accounts (root login)", "Initial Access"),
    "T1003.008": ("OS Credential Dumping: /etc/shadow", "Credential Access"),
    "T1105":     ("Ingress Tool Transfer", "Command and Control"),
    "T1571":     ("Non-Standard Port", "Command and Control"),
    "T1071":     ("Communication with Known Malicious IP", "Command and Control"),
}

TACTIC_ORDER = ["Initial Access", "Execution", "Persistence", "Defense Evasion",
                "Credential Access", "Discovery", "Command and Control"]


def describe(technique):
    name, tactic = TECHNIQUES.get(technique, ("Unknown technique", "Unknown"))
    return name, tactic
