# Drishti SOC - Sigma-style rule engine
# Owner: Yash (SOC Core Lead)
#
# Reads every .yml file in detection/rules/ and checks each event against it.
# Supported (a simple subset of the Sigma format):
#   field: value               -> field equals value (not case-sensitive)
#   field: [a, b]              -> field equals a OR b
#   field|contains: [a, b]     -> field contains a OR b
#   field|startswith / |endswith / |re   (re = regular expression)
#   condition: selection   OR   selection and not filter
import glob
import os
import re

import yaml

RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")


def load_rules():
    rules = []
    for path in sorted(glob.glob(os.path.join(RULES_DIR, "*.yml"))):
        with open(path, encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        rule["_file"] = os.path.basename(path)
        rules.append(rule)
    return rules


def _match_value(actual, modifier, expected):
    actual = "" if actual is None else str(actual).lower()
    expected = str(expected).lower()
    if modifier == "contains":
        return expected in actual
    if modifier == "startswith":
        return actual.startswith(expected)
    if modifier == "endswith":
        return actual.endswith(expected)
    if modifier == "re":
        return re.search(expected, actual) is not None
    return actual == expected


def _match_block(event, block):
    """All fields in a block must match (AND). A list of values = any one (OR)."""
    for key, expected in block.items():
        field, _, modifier = key.partition("|")
        values = expected if isinstance(expected, list) else [expected]
        if not any(_match_value(event.get(field), modifier, v) for v in values):
            return False
    return True


def matches(event, rule):
    det = rule["detection"]
    condition = det.get("condition", "selection").strip()
    selected = _match_block(event, det["selection"])
    if condition == "selection":
        return selected
    if condition == "selection and not filter":
        return selected and not _match_block(event, det.get("filter", {}))
    raise ValueError(f"Unsupported condition in {rule['_file']}: {condition}")


def technique_of(rule):
    """Read the technique ID from tags like attack.t1059.001"""
    for tag in rule.get("tags", []):
        if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", tag.lower()):
            return tag.split(".", 1)[1].upper()
    return None
