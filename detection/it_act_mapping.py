# Mapping of attack techniques to the Information Technology Act, 2000
# Owner: Kashish (Dashboard & Reporting Lead)
#
# NOTE: This mapping is INDICATIVE, for awareness and reporting practice only.
#       It is not a legal opinion. Verify with the Cyber Law faculty.
#
# Format:  technique ID : "sections - short reason"
IT_ACT = {
    "T1110.001": "Sec 43(a), 66 - attempt to access a computer without permission",
    "T1110.003": "Sec 43(a), 66 - attempt to access a computer without permission",
    "T1110":     "Sec 43(a), 66 - unauthorised access to a computer system",
    "T1046":     "Sec 43(a), 66 - probing a computer system without permission",
    "T1033":     "Sec 43(b), 66 - collecting information from a computer without permission",
    "T1087.001": "Sec 43(b), 66 - collecting information from a computer without permission",
    "T1136.001": "Sec 43(a), 43(i), 66 - unauthorised change to a computer system",
    "T1098":     "Sec 43(a), 43(i), 66 - unauthorised change of access rights",
    "T1053.005": "Sec 43(c), 43(i), 66 - planting persistent code / altering the system",
    "T1059.001": "Sec 43(c), 66 - running hidden or malicious code",
    "T1059.004": "Sec 43(c), 66 - running hidden or malicious code",
    "T1070.001": "Sec 43(i), 66 - deleting information (logs) from a computer",
    "T1070.002": "Sec 43(i), 66 - deleting information (logs) from a computer",
    "T1078":     "Sec 43(a), 66, 66C - possible misuse of another person's login",
    "T1078.003": "Sec 43(a), 66 - unauthorised use of a privileged account",
    "T1003.008": "Sec 43(b), 66, 66C - copying password data (identity theft risk)",
    "T1105":     "Sec 43(c), 66 - introducing a computer contaminant",
    "T1571":     "Sec 43(c), 66 - possible malware / remote control channel",
    "T1071":     "Sec 43(c), 66 - communication with a known malicious system",
}

DEFAULT = "Sec 43, 66 - verify with Cyber Law faculty"


def lookup(technique):
    return IT_ACT.get(technique, DEFAULT)
