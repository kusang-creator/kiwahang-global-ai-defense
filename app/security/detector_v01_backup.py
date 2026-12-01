import re

RULES = {
    "sql injection": 80,
    "union select": 80,
    "<script": 60,
    "php shell": 90,
    "etc/passwd": 90,
    "base64_decode": 50,
    "eval(": 50,
    "powershell -enc": 80,
    "credential dump": 90,
}


def analyze_event(event_type, description):
    text = f"{event_type} {description}".lower()

    matched = [
        indicator
        for indicator in RULES
        if indicator in text
    ]

    traversal_pattern = r"(?:\.\./){2,}"
    if re.search(traversal_pattern, text):
        matched.append("directory traversal")

    risk_score = min(
        100,
        sum(RULES[indicator] for indicator in matched if indicator in RULES)
        + (60 if "directory traversal" in matched else 0)
    )

    if risk_score >= 80:
        severity = "critical"
    elif risk_score >= 50:
        severity = "high"
    elif risk_score >= 20:
        severity = "medium"
    else:
        severity = "low"

    return {
        "risk_score": risk_score,
        "severity": severity,
        "matched_indicators": matched
    }
