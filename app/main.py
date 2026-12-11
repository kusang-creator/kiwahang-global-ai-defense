from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, validator

from app.database.init_db import initialize_database
from app.database.events import (
    log_event,
    get_events,
    log_analysis,
    get_event_by_id,
)
from app.database.investigations import (
    get_investigation,
    update_investigation_status,
)
from app.security.detector import analyze_event
from app.security.intelligence import analyze_intelligence
from app.security.threat_intelligence import analyze_threat


app = FastAPI(title="KIWAHANG Sentinel Core")


@app.on_event("startup")
def startup_database():
    initialize_database()

app.mount("/static", StaticFiles(directory="app/dashboard"), name="static")


class SecurityEvent(BaseModel):
    event_type: str = Field(..., min_length=1, max_length=100)
    description: str = Field(..., min_length=1, max_length=5000)
    source: str = Field(default="unknown", min_length=1, max_length=100)
    severity: Literal["low", "medium", "high", "critical"] = "low"

    @validator("event_type", "description", "source")
    def validate_required_text(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("This field must not be empty")
        return value


class InvestigationUpdate(BaseModel):
    status: Literal["New", "Investigating", "Resolved"]
    note: str | None = Field(default=None, max_length=500)
    assigned_to: str | None = Field(default=None, max_length=100)
    summary: str | None = Field(default=None, max_length=1000)

    @validator("note", "assigned_to", "summary", pre=True)
    def normalize_optional_text(cls, value):
        if isinstance(value, str):
            value = value.strip()
            return value or None
        return value


@app.get("/")
def home():
    return {
        "project": "KIWAHANG GLOBAL AI DEFENSE",
        "status": "running",
        "version": "0.1.0",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/events")
def read_events(
    severity: Literal["low", "medium", "high", "critical"] | None = None,
):
    events = get_events()
    return {
        "events": [
            event for event in events
            if severity is None or event["severity"] == severity
        ]
    }


@app.get("/events/{event_id}")
def read_event_details(event_id: int):
    event = get_event_by_id(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Security event not found")
    return {"event": event}


@app.get("/events/{event_id}/investigation")
def read_investigation(event_id: int):
    investigation = get_investigation(event_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Security event not found")
    return {"investigation": investigation}


@app.patch("/events/{event_id}/investigation")
def change_investigation(event_id: int, update: InvestigationUpdate):
    investigation = update_investigation_status(
        event_id=event_id,
        new_status=update.status,
        note=update.note,
        assigned_to=update.assigned_to,
        summary=update.summary,
    )

    if investigation is None:
        raise HTTPException(status_code=404, detail="Security event not found")

    return {
        "message": "Investigation updated",
        "investigation": investigation,
    }


@app.post("/events")
def create_event(event: SecurityEvent):
    event_id = log_event(
        event.event_type,
        event.description,
        event.source,
        event.severity,
    )
    return {"message": "Event saved", "event_id": event_id}


@app.post("/analyze")
def analyze_security_event(event: SecurityEvent):
    result = analyze_event(event.event_type, event.description)

    event_id = log_analysis(
        event.event_type,
        event.description,
        event.source,
        result["risk_score"],
        result["severity"],
        result["matched_indicators"],
    )

    return {
        **result,
        "saved_event_id": event_id,
        "saved": True,
    }


@app.get("/dashboard", include_in_schema=False)
def security_dashboard():
    from pathlib import Path
    from fastapi.responses import FileResponse

    dashboard_file = Path(__file__).resolve().parent / "dashboard" / "index.html"
    return FileResponse(dashboard_file)


@app.post("/intelligence/analyze")
def analyze_with_intelligence(event: SecurityEvent):
    result = analyze_intelligence(event.event_type, event.description)

    event_id = log_analysis(
        event.event_type,
        event.description,
        event.source,
        result["risk_score"],
        result["severity"],
        result["detected_threats"],
    )

    return {
        **result,
        "saved_event_id": event_id,
        "saved": True,
    }


@app.post("/threat-intelligence/analyze")
def analyze_with_threat_intelligence(event: SecurityEvent):
    result = analyze_threat(event.event_type, event.description)

    event_id = log_analysis(
        event.event_type,
        event.description,
        event.source,
        result["risk_score"],
        result["severity"],
        [item["threat"] for item in result["detected_threats"]],
    )

    return {
        **result,
        "saved_event_id": event_id,
        "saved": True,
    }
