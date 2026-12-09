from app.security.engine_v1 import analyze_engine


def analyze_intelligence(event_type, description):
    result = analyze_engine(event_type, description)

    return {
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "confidence_score": result["confidence_score"],
        "confidence_level": result["confidence_level"],
        "detected_threats": [
            item["threat"]
            for item in result["detected_threats"]
        ],
    }
