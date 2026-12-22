import logging
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response, Depends
from app.security.auth_store import (
    reserve_login_attempt,
    finalize_login_attempt,
    cleanup_expired_sessions,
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
    revoke_created_session,
    verify_admin_password,
)
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from pydantic import BaseModel, Field, StrictStr, validator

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

@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    if request.url.path == "/dashboard" or (request.url.path.startswith("/static/") and request.url.path.endswith(".html")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )

    return response


app.include_router(ioc_router)


@app.on_event("startup")
def startup_database():
    initialize_database()
    try:
        deleted_count = cleanup_expired_sessions()
        if deleted_count:
            logging.info(
                "Session cleanup removed %s expired or old revoked records",
                deleted_count,
            )
    except Exception:
        logging.exception("Session cleanup failed during startup")

app.mount("/static", StaticFiles(directory=str(Path(__file__).resolve().parent / "dashboard")), name="static")


class AdminLogin(BaseModel):
    username: StrictStr = Field(..., min_length=1, max_length=100)
    password: StrictStr = Field(..., min_length=1, max_length=200)

    @validator("username")
    def validate_username(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Username must not be empty")
        return value

    @validator("password")
    def validate_password(cls, value):
        if not value.strip():
            raise ValueError("Password must not be empty")
        return value


class SecurityEvent(BaseModel):
    event_type: StrictStr = Field(..., min_length=1, max_length=100)
    description: StrictStr = Field(..., min_length=1, max_length=5000)
    source: StrictStr = Field(default="unknown", min_length=1, max_length=100)
    severity: Literal["low", "medium", "high", "critical"] = "low"

    @validator("event_type", "description", "source")
    def validate_required_text(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("This field must not be empty")
        return value


class InvestigationUpdate(BaseModel):
    status: Literal["New", "Investigating", "Resolved"]
    note: StrictStr | None = Field(default=None, max_length=500)
    assigned_to: StrictStr | None = Field(default=None, max_length=100)
    summary: StrictStr | None = Field(default=None, max_length=1000)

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
        confidence_score=result["confidence_score"],
    )

    return {
        **result,
        "saved_event_id": event_id,
        "saved": True,
    }


@app.get("/dashboard", include_in_schema=False)
def security_dashboard(username: str = Depends(require_auth)):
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
        confidence_score=result["confidence_score"],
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
        confidence_score=result["confidence_score"],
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
    reservation_id, lock_remaining = reserve_login_attempt(client_key)

    if reservation_id is None:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(lock_remaining)},
        )

    try:
        password_valid = verify_admin_password(credentials.username, credentials.password)
    except Exception:
        try:
            finalize_login_attempt(reservation_id, client_key, False)
        except Exception:
            logging.exception("Failed to finalize login attempt after password verification error")
        raise

    if not password_valid:
        finalize_login_attempt(reservation_id, client_key, False)
        raise HTTPException(status_code=401, detail="Invalid username or password")

    try:
        token, csrf_token = create_session()
    except Exception:
        try:
            finalize_login_attempt(reservation_id, client_key, False)
        except Exception:
            logging.exception("Failed to finalize login attempt after session creation error")
        raise

    try:
        finalize_login_attempt(reservation_id, client_key, True)
    except Exception:
        try:
            revoke_created_session(token)
        except Exception:
            logging.exception("Failed to revoke session after login finalization error")
        raise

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
