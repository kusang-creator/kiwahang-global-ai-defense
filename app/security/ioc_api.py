from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, Field, StrictStr, validator

from app.database.iocs import (
    add_ioc,
    get_ioc,
    list_iocs,
    set_ioc_active,
)
from app.security.auth import require_auth, require_csrf


router = APIRouter(
    prefix="/intelligence/iocs",
    tags=["Threat Intelligence"],
)


IOCType = Literal["ip", "domain", "url", "hash"]


class IOCCreate(BaseModel):
    ioc_type: IOCType
    ioc_value: StrictStr = Field(..., min_length=1, max_length=4096)
    source: StrictStr = Field(default="manual", min_length=1, max_length=200)
    confidence: int | None = Field(default=None, ge=0, le=100)
    notes: StrictStr | None = Field(default=None, max_length=2000)

    @validator("ioc_value", "source")
    def validate_text(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("This field must not be empty")
        return value

    @validator("confidence", pre=True)
    def validate_confidence(cls, value):
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int)
        ):
            raise ValueError("Confidence must be an integer")
        return value

    @validator("notes")
    def normalize_notes(cls, value):
        if isinstance(value, str):
            return value.strip() or None
        return value


class IOCStatusUpdate(BaseModel):
    is_active: bool

    @validator("is_active", pre=True)
    def validate_active_status(cls, value):
        if not isinstance(value, bool):
            raise ValueError("is_active must be true or false")
        return value


@router.get("")
def read_iocs(
    ioc_type: IOCType | None = None,
    active_only: bool = True,
    limit: int = Query(default=100, ge=1, le=500),
    username: str = Depends(require_auth),
):
    try:
        items = list_iocs(
            ioc_type=ioc_type,
            active_only=active_only,
            limit=limit,
        )
        return {"iocs": items, "count": len(items)}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/{ioc_id}")
def read_ioc(
    ioc_id: int = Path(..., ge=1),
    username: str = Depends(require_auth),
):
    item = get_ioc(ioc_id)

    if item is None:
        raise HTTPException(status_code=404, detail="IOC not found")

    return {"ioc": item}


@router.post("", status_code=201)
def create_ioc(
    data: IOCCreate,
    username: str = Depends(require_csrf),
):
    try:
        item = add_ioc(
            ioc_type=data.ioc_type,
            ioc_value=data.ioc_value,
            source=data.source,
            confidence=data.confidence,
            notes=data.notes,
        )
        return {"message": "IOC saved", "ioc": item}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.patch("/{ioc_id}/status")
def update_ioc_status(
    data: IOCStatusUpdate,
    ioc_id: int = Path(..., ge=1),
    username: str = Depends(require_csrf),
):
    item = set_ioc_active(ioc_id, data.is_active)

    if item is None:
        raise HTTPException(status_code=404, detail="IOC not found")

    return {"message": "IOC status updated", "ioc": item}
