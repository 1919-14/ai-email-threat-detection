"""Persist sender IP trace and geolocation on ``email`` / ``sender_geo``."""

from __future__ import annotations

import logging
from decimal import Decimal, InvalidOperation

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Email, SenderGeo
from app.intel.geo import GeoLocation, GeoLocator, ThreatIntelClient
from app.intel.headers import HeaderAnalysis, analyze_headers

logger = logging.getLogger(__name__)

MAX_COUNTRY_CHARS = 80
MAX_CITY_CHARS = 120


def _coordinate(value: float | None, *, limit: float) -> Decimal | None:
    if value is None:
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    if numeric != numeric or abs(numeric) > limit:  # NaN guard
        return None
    try:
        return Decimal(f"{numeric:.6f}").quantize(Decimal("0.000001"))
    except InvalidOperation:
        return None


def _truncate(value: str | None, limit: int) -> str | None:
    if not value:
        return None
    return value.strip()[:limit] or None


def enrich_sender_headers(
    session: Session,
    email_row: Email,
    raw_headers: str,
    *,
    geolocator: GeoLocator | None = None,
) -> HeaderAnalysis:
    """Analyze raw headers, store ``email.sender_ip`` and upsert ``sender_geo``.

    Missing geodata is not an error: the row still records the sender IP and
    leaves country/city/coordinates empty. When no public sender IP is found,
    no geo row is kept so the API/UI can honestly show ``unavailable``.
    """
    analysis = analyze_headers(raw_headers)
    email_row.sender_ip = analysis.sender_ip
    geo_row = session.scalar(select(SenderGeo).where(SenderGeo.email_id == email_row.email_id))
    if analysis.sender_ip is None:
        if geo_row is not None:
            session.delete(geo_row)
        email_row.sender_geo = None
        return analysis

    client = ThreatIntelClient(geolocator) if geolocator is not None else ThreatIntelClient()
    location: GeoLocation | None = client.geolocate(analysis.sender_ip)
    if geo_row is None:
        geo_row = SenderGeo(email_id=email_row.email_id)
        session.add(geo_row)
    email_row.sender_geo = geo_row
    geo_row.sender_ip = analysis.sender_ip
    if location is None:
        geo_row.country = None
        geo_row.city = None
        geo_row.latitude = None
        geo_row.longitude = None
    else:
        geo_row.country = _truncate(location.country, MAX_COUNTRY_CHARS)
        geo_row.city = _truncate(location.city, MAX_CITY_CHARS)
        geo_row.latitude = _coordinate(location.latitude, limit=90.0)
        geo_row.longitude = _coordinate(location.longitude, limit=180.0)
    return analysis
