from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response, Depends
from app.security.auth_store import (
    login_lock_remaining,
    record_login_attempt,
)
from app.security.auth import (
    ADMIN_USERNAME,
    COOKIE_SECURE,
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE,
    create_session,
    get_session_payload,
    require_auth,
    require_csrf,
    revoke_current_session,
    verify_admin_password,
)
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
from app.security.ioc_api import router as ioc_router
from app.security.ioc_correlation import correlate_event


app = FastAPI(title="KIWAHANG Sentinel Core")
app.include_router(ioc_router)


@app.on_event("startup")
def startup_database():
    initialize_database()

app.mount("/static", StaticFiles(directory="app/dashboard"), name="static")


class AdminLogin(BaseModel):
    username: str = Field(..., min_length=1, max_length=100)
    password: str = Field(..., min_length=1, max_length=200)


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
    username: str = Depends(require_auth),
):
    events = get_events()
    return {
        "events": [
            event for event in events
            if severity is None or event["severity"] == severity
        ]
    }


@app.get("/events/{event_id}")
def read_event_details(event_id: int, username: str = Depends(require_auth)):
    event = get_event_by_id(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Security event not found")
    return {"event": event}


@app.get("/events/{event_id}/ioc-matches")
def read_event_ioc_matches(event_id: int, username: str = Depends(require_auth)):
    event = get_event_by_id(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Security event not found")

    return {
        "event_id": event_id,
        **correlate_event(event),
    }


@app.get("/events/{event_id}/investigation")
def read_investigation(event_id: int, username: str = Depends(require_auth)):
    investigation = get_investigation(event_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Security event not found")
    return {"investigation": investigation}


@app.patch("/events/{event_id}/investigation")
def change_investigation(
    event_id: int,
    update: InvestigationUpdate,
    username: str = Depends(require_csrf),
):
    investigation = update_investigation_status(
        event_id=event_id,
        new_status=update.status,
        note=update.note,
        assigned_to=update.assigned_to,
        summary=update.summary,
        assigned_to_provided="assigned_to" in update.__fields_set__,
        summary_provided="summary" in update.__fields_set__,
    )

    if investigation is None:
        raise HTTPException(status_code=404, detail="Security event not found")

    return {
        "message": "Investigation updated",
        "investigation": investigation,
    }


@app.post("/events")
def create_event(event: SecurityEvent, username: str = Depends(require_csrf)):
    event_id = log_event(
        event.event_type,
        event.description,
        event.source,
        event.severity,
    )
    return {"message": "Event saved", "event_id": event_id}


@app.post("/analyze")
def analyze_security_event(event: SecurityEvent, username: str = Depends(require_csrf)):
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
def analyze_with_intelligence(event: SecurityEvent, username: str = Depends(require_csrf)):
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
def analyze_with_threat_intelligence(event: SecurityEvent, username: str = Depends(require_csrf)):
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


@app.post("/auth/login")
def admin_login(
    request: Request,
    credentials: AdminLogin,
    response: Response,
):
    client_key = request.client.host if request.client else "unknown"
    lock_remaining = login_lock_remaining(client_key)

    if lock_remaining > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(lock_remaining)},
        )

    if not verify_admin_password(credentials.username, credentials.password):
        record_login_attempt(client_key, False)
        raise HTTPException(status_code=401, detail="Invalid username or password")

    record_login_attempt(client_key, True)
    token, csrf_token = create_session()
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    return {"authenticated": True, "csrf_token": csrf_token}


@app.get("/auth/session")
def auth_session(request: Request):
    payload = get_session_payload(request)
    return {
        "authenticated": True,
        "username": payload["sub"],
        "csrf_token": payload["csrf"],
    }


@app.post("/auth/logout")
def admin_logout(
    request: Request,
    response: Response,
    username: str = Depends(require_csrf),
):
    revoke_current_session(request)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        secure=COOKIE_SECURE,
        httponly=True,
        samesite="strict",
    )
    return {"authenticated": False, "message": "Logged out"}
