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
        "benign_context": [
            r"\btutorial\b",
            r"\bdocumentation\b",
            r"\bdocumented\b",
            r"\bguide\b",
            r"\bexplains?\b",
            r"\bsyntax\b",
            r"\beducational\b",
            r"\bfor\s+example\b",
            r"\bexample\s+of\b",
        ],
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
        "benign_context": [
            r"\btutorial\b",
            r"\bdocumentation\b",
            r"\bdocumented\b",
            r"\bguide\b",
            r"\bexplains?\b",
            r"\bsyntax\b",
            r"\beducational\b",
            r"\bfor\s+example\b",
            r"\bexample\s+of\b",
        ],
    },
    "command_injection": {
        "patterns": [
            r";\s*cat\s+/etc/passwd",
            r"\|\s*whoami\b",
        ],
        "score": 70,
        "confidence": 85,
        "description": "Possible command injection pattern detected",
        "benign_context": [
            r"\btutorial\b",
            r"\bdocumentation\b",
            r"\bdocumented\b",
            r"\bguide\b",
            r"\bexplains?\b",
            r"\bsyntax\b",
            r"\beducational\b",
            r"\bfor\s+example\b",
            r"\bexample\s+of\b",
            r"\bexample\s+command\b",
        ],
    },
    "directory_traversal": {
        "patterns": [
            r"(?:\.\./){2,}",
            r"(?:\.\.\\){2,}",
        ],
        "score": 60,
        "confidence": 85,
        "description": "Possible directory traversal pattern detected",
        "benign_context": [
            r"\bdeveloper\s+configured\b",
            r"\bproject\s+folder\b",
            r"\brelative\s+path\b",
        ],
    },
    "credential_exposure": {
        "patterns": [
            r"\bcredential\s+dump\b",
            r"\bpassword\s+exposure\b",
        ],
        "score": 70,
        "confidence": 85,
        "description": "Possible credential exposure indicator detected",
        "benign_context": [
            r"\btutorial\b",
            r"\bdocumentation\b",
            r"\bdocumented\b",
            r"\bguide\b",
            r"\bexplains?\b",
            r"\bsyntax\b",
            r"\beducational\b",
            r"\bfor\s+example\b",
            r"\bexample\s+of\b",
        ],
    },
    "phishing": {
        "patterns": [
            r"\bverify\s+your\s+(?:account|password)\b",
            r"\b(?:steal|harvest)\s+(?:login\s+)?credentials\b",
        ],
        "score": 70,
        "confidence": 80,
        "description": "Possible phishing or credential theft indicator detected",
        "benign_context": [
            r"\btutorial\b",
            r"\bdocumentation\b",
            r"\bdocumented\b",
            r"\bguide\b",
            r"\bexplains?\b",
            r"\beducational\b",
            r"\bfor\s+example\b",
            r"\bexample\s+of\b",
        ],
    },
}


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
    r"\balert\b(?!\s*\()",
]


def normalize_text(event_type, description):
    combined = f"{event_type or ''} {description or ''}"
    combined = re.sub(r"\s+", " ", combined)
    return combined.strip().lower()


def has_context(text, patterns):
    return any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in patterns
    )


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
    event_context = normalize_text(event_type, "")
    description_text = normalize_text("", description)

    sentences = [
        sentence.strip()
        for sentence in re.split(r"(?<=[.!?])\s+|\n+", description_text)
        if sentence.strip()
    ]

    if not sentences:
        sentences = [""]

    detected = []

    for name, rule in THREAT_RULES.items():
        detection = None

        for sentence in sentences:
            context_text = f"{event_context} {sentence}".strip()

            matched_pattern = None

            for pattern in rule["patterns"]:
                if re.search(pattern, context_text, re.IGNORECASE):
                    matched_pattern = pattern
                    break

            if not matched_pattern:
                continue

            # Benign educational context must come from the
            # description sentence, not the event-type label.
            benign_context = has_context(
                sentence,
                rule.get("benign_context", [])
            )

            incident_context = has_context(
                context_text,
                INCIDENT_CONTEXT
            )

            structured_sql = (
                name == "sql_injection"
                and re.search(
                    r"\bunion\s+select\b.{0,120}\bfrom\s+[a-z_][a-z0-9_]*\b",
                    context_text,
                    re.IGNORECASE,
                )
            )

            if benign_context and not incident_context and not structured_sql:
                continue

            confidence = rule["confidence"]

            if incident_context:
                confidence += 10

            if benign_context:
                confidence -= 15

            confidence = max(0, min(100, confidence))

            detection = {
                "threat": name,
                "score": rule["score"],
                "confidence_score": confidence,
                "confidence_level": get_confidence_level(confidence),
                "evidence": rule["description"],
                "matched_pattern": matched_pattern,
            }
            break

        if detection:
            detected.append(detection)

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
