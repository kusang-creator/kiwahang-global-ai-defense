from app.security.engine_v2 import analyze_engine


def analyze_threat(event_type, description):
    result = analyze_engine(event_type, description)

    return {
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "confidence_score": result["confidence_score"],
        "confidence_level": result["confidence_level"],
        "detected_threats": [
            {
                "threat": item["threat"],
                "score": item["score"],
                "confidence_score": item["confidence_score"],
                "confidence_level": item["confidence_level"],
                "evidence": item["evidence"],
                "matched_pattern": item["matched_pattern"],
            }
            for item in result["detected_threats"]
        ],
    }
