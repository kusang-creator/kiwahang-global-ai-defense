import re

THREAT_RULES = {
    "sql_injection": {
        "patterns": [
            r"\bunion\s+select\b",
            r"\bor\s+1\s*=\s*1\b",
            r"\bdrop\s+table\b",
        ],
        "score": 80,
        "confidence": 85,
        "description": "Possible SQL injection pattern detected",
    },
    "xss": {
        "patterns": [
            r"<script\b",
            r"javascript\s*:",
            r"\bonerror\s*=",
        ],
        "score": 60,
        "confidence": 85,
        "description": "Possible cross-site scripting pattern detected",
    },
    "command_injection": {
        "patterns": [
            r";\s*cat\s+/etc/passwd",
            r"\|\s*whoami\b",
        ],
        "score": 70,
        "confidence": 85,
        "description": "Possible command injection pattern detected",
    },
    "directory_traversal": {
        "patterns": [
            r"(?:\.\./){2,}",
            r"(?:\.\.\\){2,}",
        ],
        "score": 60,
        "confidence": 85,
        "description": "Possible directory traversal pattern detected",
    },
    "credential_exposure": {
        "patterns": [
            r"\bcredential\s+dump\b",
            r"\bpassword\s+exposure\b",
        ],
        "score": 70,
        "confidence": 85,
        "description": "Possible credential exposure indicator detected",
    },
    "phishing": {
        "patterns": [
            r"\bverify\s+your\s+(?:account|password)\b",
            r"\b(?:steal|harvest)\s+(?:login\s+)?credentials\b",
        ],
        "score": 70,
        "confidence": 80,
        "description": "Possible phishing or credential theft indicator detected",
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

INCIDENT_CONTEXT = [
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


DIRECTORY_TRAVERSAL_BENIGN_CONTEXT = [
    r"\bdeveloper\s+configured\b",
    r"\bproject\s+folder\b",
    r"\brelative\s+path\b",
]


def get_severity(score):
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def get_confidence_level(score):
    if score >= 85:
        return "high"
    if score >= 65:
        return "moderate"
    if score > 0:
        return "low"
    return "none"


def analyze_engine(event_type, description):
    text = f"{event_type} {description}".lower()

    has_benign_context = any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in BENIGN_CONTEXT
    )

    has_incident_context = any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in INCIDENT_CONTEXT
    )

    if has_benign_context and not has_incident_context:
        return {
            "risk_score": 0,
            "severity": "low",
            "confidence_score": 0,
            "confidence_level": "none",
            "detected_threats": [],
        }

    detected = []

    for name, rule in THREAT_RULES.items():
        matched_pattern = None

        for pattern in rule["patterns"]:
            if re.search(pattern, text, re.IGNORECASE):
                matched_pattern = pattern
                break

        if matched_pattern:
            if (
                name == "directory_traversal"
                and not has_incident_context
                and any(
                    re.search(pattern, text, re.IGNORECASE)
                    for pattern in DIRECTORY_TRAVERSAL_BENIGN_CONTEXT
                )
            ):
                continue

            confidence = rule["confidence"]

            if has_incident_context:
                confidence += 10

            if has_benign_context:
                confidence -= 15

            confidence = max(0, min(100, confidence))

            detected.append({
                "threat": name,
                "score": rule["score"],
                "confidence_score": confidence,
                "confidence_level": get_confidence_level(confidence),
                "evidence": rule["description"],
                "matched_pattern": matched_pattern,
            })

    risk_score = min(
        100,
        sum(item["score"] for item in detected)
    )

    confidence_score = (
        round(
            sum(item["confidence_score"] for item in detected)
            / len(detected)
        )
        if detected else 0
    )

    return {
        "risk_score": risk_score,
        "severity": get_severity(risk_score),
        "confidence_score": confidence_score,
        "confidence_level": get_confidence_level(confidence_score),
        "detected_threats": detected,
    }
