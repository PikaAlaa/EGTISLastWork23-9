"""POST /gps/check: software-only GPS track check (design gps-track-check-v1). Nothing is stored."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from app.core.rate_limit import limiter
from app.core.security import verify_api_key
from app.core.settings import settings
from app.engines.gps_track import MAX_BYTES, TrackError, check_track

router = APIRouter(prefix='/gps', tags=['gps'])


class GpsCheckRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    content: str = Field(max_length=MAX_BYTES)
    format: Literal['gpx', 'nmea', 'csv'] | None = None
    mode: Literal['walk', 'vehicle', 'ship', 'aircraft'] = 'vehicle'


@router.post('/check', dependencies=[Depends(verify_api_key)])
@limiter.limit(settings.rate_limit)
def gps_check(request: Request, payload: GpsCheckRequest):
    try:
        return check_track(payload.content, payload.format, payload.mode)
    except TrackError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
