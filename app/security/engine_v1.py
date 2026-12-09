
import re

THREAT_RULES = {
    "sql_injection": {
        "patterns": [
            r"\bunion\s+select\b",
            r"\bor\s+1\s*=\s*1\b",
            r"\bdrop\s+table\b",
        ],
        "score": 80,
        "description": "Possible SQL injection pattern detected",
    },
    "xss": {
        "patterns": [
            r"<script\b",
            r"javascript\s*:",
            r"\bonerror\s*=",
        ],
        "score": 60,
        "description": "Possible cross-site scripting pattern detected",
    },
    "command_injection": {
        "patterns": [
            r";\s*cat\s+/etc/passwd",
            r"\|\s*whoami\b",
            r"\bping\s+-c\s+\d+",
        ],
        "score": 70,
        "description": "Possible command injection pattern detected",
    },
    "directory_traversal": {
        "patterns": [
            r"(?:\.\./){2,}",
            r"(?:\.\.\\){2,}",
        ],
        "score": 60,
        "description": "Possible directory traversal pattern detected",
    },
    "credential_exposure": {
        "patterns": [
            r"\bcredential\s+dump\b",
            r"\bpassword\s+exposure\b",
        ],
        "score": 70,
        "description": "Possible credential exposure indicator detected",
    },
}

BENIGN_CONTEXT = [
    r"\btutorial\b",
    r"\bdocumentation\b",
    r"\bdocumented\b",
    r"\bguide\b",
    r"\bexplains?\b",
    r"\bsyntax\b",
    r"\beducational\b",
    r"\bfor\s+example\b",
    r"\bexample\s+of\b",
]


def get_severity(score):
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def analyze_engine(event_type, description):
    text = f"{event_type} {description}".lower()

    incident_context = [
        r"\bdetected\b",
        r"\bconfirmed\b",
        r"\bsuspicious\b",
        r"\battack\b",
        r"\bincident\b",
        r"\bmalicious\b",
        r"\bexploit\b",
        r"\bunauthorized\b",
        r"\bblocked\b",
        r"\balert\b",
    ]

    has_benign_context = any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in BENIGN_CONTEXT
    )

    has_incident_context = any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in incident_context
    )

    if has_benign_context and not has_incident_context:
        return {
            "risk_score": 0,
            "severity": "low",
            "detected_threats": [],
        }
    detected = []

    for name, rule in THREAT_RULES.items():
        matched = any(
            re.search(pattern, text, re.IGNORECASE)
            for pattern in rule["patterns"]
        )

        if matched:
            detected.append({
                "threat": name,
                "score": rule["score"],
                "evidence": rule["description"],
            })

    risk_score = min(
        100,
        sum(item["score"] for item in detected)
    )

    return {
        "risk_score": risk_score,
        "severity": get_severity(risk_score),
        "detected_threats": detected,
    }

