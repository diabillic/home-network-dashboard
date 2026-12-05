"""Where an IP is, from a local copy of DB-IP's free "IP to City Lite" database, and whose network it
is, from its "IP to ASN Lite" one (both CC BY 4.0, https://db-ip.com): no lookup leaves the agent. The file lives next to the state file and is
refreshed every `refresh_days`. DB-IP publishes one file a month; early in a month the new one may
not be out yet, so last month's is the fallback.
"""

from __future__ import annotations

import gzip
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

log = logging.getLogger(__name__)

DBIP_URL = "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz"
ASN_URL = "https://download.db-ip.com/free/dbip-asn-lite-{month}.mmdb.gz"
WORLD = os.path.join(os.path.dirname(__file__), "web", "world.json")


def _fetch(url: str) -> bytes:
    import requests

    r = requests.get(url, timeout=120)
    r.raise_for_status()
    return r.content


def _open_reader(path: str):
    import maxminddb  # only needed in the container

    return maxminddb.open_database(path)


def _centroids() -> dict[str, list[float]]:
    with open(WORLD, encoding="utf-8") as fh:
        return json.load(fh).get("centroids") or {}


def _months(now: float) -> list[str]:
    d = datetime.fromtimestamp(now, timezone.utc)
    prev = (d.year - 1, 12) if d.month == 1 else (d.year, d.month - 1)
    return [f"{d.year}-{d.month:02d}", f"{prev[0]}-{prev[1]:02d}"]


class GeoIP:
    def __init__(self, path: str, refresh_days: int = 30, url: str = DBIP_URL, fetch: Callable[[str], bytes] | None = None,
                 open_reader: Callable[[str], Any] | None = None, centroids: dict[str, list[float]] | None = None,
                 clock: Callable[[], float] = time.time):
        self.path, self.refresh_days, self.url, self.clock = path, refresh_days, url, clock
        self.fetch, self.open_reader = fetch or _fetch, open_reader or _open_reader
        self._centroids = centroids
        self.lock = threading.Lock()
        self.reader = None
        if os.path.exists(path):
            self._open()

    @property
    def centroids(self) -> dict[str, list[float]]:
        if self._centroids is None:
            try:
                self._centroids = _centroids()
            except (OSError, ValueError):
                log.exception("couldn't read the country centroids")
                self._centroids = {}
        return self._centroids

    def _open(self) -> None:
        try:
            reader = self.open_reader(self.path)
        except Exception:
            log.exception("couldn't open the GeoIP database %s", self.path)
            return
        with self.lock:
            old, self.reader = self.reader, reader
        if old is not None and hasattr(old, "close"):
            old.close()

    def refresh_if_due(self) -> bool:
        """Download a fresh database if there's none or it's older than refresh_days. Never raises."""
        try:
            if os.path.exists(self.path) and self.clock() - os.path.getmtime(self.path) < self.refresh_days * 86400:
                return False
        except OSError:
            pass
        for month in _months(self.clock()):
            url = self.url.format(month=month)
            try:
                data = gzip.decompress(self.fetch(url))
                tmp = self.path + ".tmp"
                with open(tmp, "wb") as fh:
                    fh.write(data)
                os.replace(tmp, self.path)
            except Exception as exc:
                log.warning("GeoIP download %s failed: %s", url, exc)
                continue
            log.info("GeoIP database updated from %s (%d MB)", url, len(data) // 1_000_000)
            self._open()
            return True
        return False

    def _record(self, ip: str) -> dict | None:
        with self.lock:
            reader = self.reader
        if reader is None:
            return None
        try:
            return reader.get(ip) or {}
        except Exception:  # a malformed address or a damaged file
            return None

    def city(self, ip: str) -> str | None:
        """The city's English name, if the database has one."""
        rec = self._record(ip) or {}
        return ((rec.get("city") or {}).get("names") or {}).get("en") or None

    def asn(self, ip: str) -> str | None:
        """`AS24940 Hetzner Online GmbH`, from the ASN database, if it knows the address."""
        rec = self._record(ip) or {}
        number, org = rec.get("autonomous_system_number"), rec.get("autonomous_system_organization")
        if not number:
            return None
        return f"AS{number} {org}" if org else f"AS{number}"

    def locate(self, ip: str) -> tuple[float | None, float | None, str | None]:
        """(lat, lon, country code): the city's coordinates, else the country's centroid, else nothing."""
        rec = self._record(ip)
        if rec is None:
            return None, None, None
        cc = (rec.get("country") or {}).get("iso_code")
        loc = rec.get("location") or {}
        lat, lon = loc.get("latitude"), loc.get("longitude")
        if lat is not None and lon is not None:
            return lat, lon, cc
        centroid = self.centroids.get(cc or "")
        if centroid:
            return centroid[1], centroid[0], cc
        return None, None, cc if cc else None
