"""GeoLite2 geolocation behind a small interface.

``ThreatIntelClient.geolocate(ip)`` returns a :class:`GeoLocation` or ``None``.
When the GeoLite2-City database or the ``geoip2`` package is missing the
client degrades to an "unavailable" result: missing geodata never fails an
email report or raises during parsing.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class GeoLocation:
    ip: str
    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None


class GeoLocator(Protocol):
    def locate(self, ip: str) -> GeoLocation | None: ...


class NullGeoLocator:
    """Used when no MaxMind database or reader is configured."""

    def locate(self, ip: str) -> GeoLocation | None:
        return None


@lru_cache(maxsize=4)
def _cached_reader(path: str) -> Any:
    from geoip2.database import Reader

    return Reader(path)


class MaxMindGeoLocator:
    """Read city/country coordinates from a local GeoLite2-City.mmdb file."""

    def __init__(self, db_path: str | Path, *, reader_factory: Any | None = None) -> None:
        self._path = Path(db_path)
        self._reader_factory = reader_factory

    def _reader(self) -> Any:
        if self._reader_factory is not None:
            return self._reader_factory(str(self._path))
        return _cached_reader(str(self._path))

    def locate(self, ip: str) -> GeoLocation | None:
        if not self._path.is_file():
            return None
        if not ip:
            return None
        try:
            response = self._reader().city(ip)
        except Exception as exc:  # unknown IP, corrupt DB, missing dependency
            logger.info(
                "geo_lookup_unavailable",
                extra={"error_type": type(exc).__name__},
            )
            return None

        country = getattr(getattr(response, "country", None), "name", None)
        if not country:
            country = getattr(getattr(response, "country", None), "iso_code", None)
        city = getattr(getattr(response, "city", None), "name", None)
        location = getattr(response, "location", None)
        latitude = getattr(location, "latitude", None)
        longitude = getattr(location, "longitude", None)
        return GeoLocation(
            ip=ip,
            country=country or None,
            city=city or None,
            latitude=float(latitude) if latitude is not None else None,
            longitude=float(longitude) if longitude is not None else None,
        )


def get_geolocator(settings: Settings | None = None) -> GeoLocator:
    """Build the configured locator; returns ``NullGeoLocator`` when unavailable."""
    config = settings or get_settings()
    path = Path(config.geoip_db_path)
    if not path.is_file():
        return NullGeoLocator()
    try:
        import geoip2.database  # noqa: F401
    except ImportError:
        logger.warning("geoip2_not_installed")
        return NullGeoLocator()
    return MaxMindGeoLocator(path)


class ThreatIntelClient:
    """Small intel facade; currently exposes geolocation behind ``GeoLocator``."""

    def __init__(self, geolocator: GeoLocator | None = None) -> None:
        self._geolocator: GeoLocator = geolocator or get_geolocator()

    def geolocate(self, ip: str | None) -> GeoLocation | None:
        if not ip:
            return None
        try:
            return self._geolocator.locate(ip)
        except Exception as exc:
            logger.warning(
                "geo_lookup_failed",
                extra={"error_type": type(exc).__name__},
            )
            return None
