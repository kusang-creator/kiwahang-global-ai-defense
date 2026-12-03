import re

THREAT_RULES = {
    "sql_injection": {
        "patterns": [
            r"\bunion\s+select\b",
            r"\bor\s+1\s*=\s*1\b",
            r"\bdrop\s+table\b",
        ],
        "score": 80,
    },
    "xss": {
        "patterns": [
            r"<script\b",
            r"javascript\s*:",
            r"\bonerror\s*=",
        ],
        "score": 60,
    },
    "command_injection": {
        "patterns": [
            r";\s*cat\s+/etc/passwd",
            r"\|\s*whoami\b",
            r"\bping\s+-c\s+\d+",
        ],
        "score": 70,
    },
    "directory_traversal": {
        "patterns": [
            r"(?:\.\./){2,}",
            r"(?:\.\.\\){2,}",
        ],
        "score": 60,
    },
}


def analyze_intelligence(event_type, description):
    text = f"{event_type} {description}".lower()
    detected = []

    for threat_name, rule in THREAT_RULES.items():
        for pattern in rule["patterns"]:
            if re.search(pattern, text, re.IGNORECASE):
                detected.append(threat_name)
                break

    risk_score = min(
        100,
        sum(THREAT_RULES[name]["score"] for name in detected)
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
        "detected_threats": detected,
    }
