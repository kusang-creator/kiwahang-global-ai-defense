from app.security.engine_v1 import analyze_engine


def analyze_threat(event_type, description):
    result = analyze_engine(event_type, description)

    return {
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "detected_threats": [
            {
                "threat": item["threat"],
                "score": item["score"],
                "evidence": item["evidence"],
            }
            for item in result["detected_threats"]
        ],
    }
