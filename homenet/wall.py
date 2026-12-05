"""The wall's live feed: UniFi firewall hits and CrowdSec alerts in one bounded buffer.

Every hit from a source with a place on the map is an event; the page keeps one row per source and
moves it to the top on each. Only some events fly an arc: a source drawn in the last `dedupe_seconds`
flies again only for a stronger category (banned > web firewall > UniFi firewall > allowed in).
CrowdSec alerts reach the agent a sync later than the UniFi line for the same attacker, so a purple arc
can be followed by a red one. Each event carries the source's last 24 hours as of that hit: times seen,
distinct ports and first seen, kept in memory (they start over when the agent restarts). Every UniFi hit
is counted for the totals; CrowdSec's totals come from the alert history.
"""

from __future__ import annotations

import bisect
import re
import threading
import time
from collections import Counter, deque

CATEGORIES = ("ban", "waf", "fw", "ok")  # strongest first
STRENGTH = {c: i for i, c in enumerate(CATEGORIES)}
COUNTED = ("fw", "ok")  # kept in wall_counts; ban/waf come from the alerts table
CROWDSEC = {"banned": "ban", "blocked": "waf"}  # "flagged" isn't for the wall
FIRST_LOOK = 30  # sources a page gets when it opens, enough to fill the side panel
HISTORY_SECONDS = 86400
HISTORY_MAX = 10000  # hits kept per source; a flood counts up to here
SWEEP_EVERY = 500  # hits between sweeps of sources not seen for a day


def scenario_words(scenario: str) -> str:
    """`crowdsecurity/ssh-bf` -> `ssh brute force`; a CVE keeps its name."""
    short = (scenario or "").rsplit("/", 1)[-1]
    if short.upper().startswith("CVE-"):
        return short
    return re.sub(r"-bf$", " brute force", short).replace("-", " ").replace("_", " ")


def crowdsec_why(category: str, created: float, until: float | None, events: int, uri: str) -> str:
    """`ban 4 h · 12 events`, `blocked · /wp-login.php`."""
    n = f"{events} event{'s' if events != 1 else ''}"
    if category == "waf":
        return f"blocked · {uri}" if uri else f"blocked · {n}"
    if until is None or until <= created:
        return f"ban · {n}"
    seconds = until - created
    length = f"{round(seconds / 3600)} h" if seconds >= 3600 - 60 else f"{max(1, round(seconds / 60))} min"
    return f"ban {length} · {n}"


class WallFeed:
    def __init__(self, cap: int = 5000, dedupe_seconds: int = 600, clock=time.time):
        self.dedupe_seconds, self.clock = dedupe_seconds, clock
        self.events: deque[dict] = deque(maxlen=cap)
        self.seq = 0
        self.seen: dict[str, tuple[float, int]] = {}  # source -> (when last drawn, its strength)
        self.history: dict[str, dict] = {}  # source -> {"times": sorted hit times, "ports": {port: last}}
        self.notes = 0
        self.pending: Counter = Counter()  # (minute, category) -> hits not yet in the database
        self.cs_cursor: float | None = None
        self.lock = threading.Lock()

    def _note(self, src: str, at: float, port: int | None) -> tuple[int, int, float]:
        """Record a hit in the source's history; (times seen, distinct ports, first seen) in the last day."""
        cutoff = max(self.clock(), at) - HISTORY_SECONDS
        h = self.history.setdefault(src, {"times": [], "ports": {}})
        times, ports = h["times"], h["ports"]
        bisect.insort(times, at)
        del times[:max(bisect.bisect_left(times, cutoff), len(times) - HISTORY_MAX)]
        if port is not None:
            ports[port] = max(at, ports.get(port, at))
        for p in [p for p, t in ports.items() if t < cutoff]:
            del ports[p]
        self.notes += 1
        if self.notes % SWEEP_EVERY == 0:
            for s in [s for s, v in self.history.items() if not v["times"] or v["times"][-1] < cutoff]:
                del self.history[s]
        return len(times), len(ports), times[0] if times else at

    def add(self, category: str, src: str, what: str, why: str, lat: float | None, lon: float | None,
            cn: str | None, at: float | None = None, city: str | None = None, asn: str | None = None,
            port: int | None = None, zones: str | None = None, dest: str | None = None) -> bool:
        """Count the hit, note it in the source's history and, if it has a place on the map, buffer it.
        True if it flies an arc: not drawn recently as strong or stronger."""
        at = self.clock() if at is None else at
        strength = STRENGTH[category]
        with self.lock:
            if category in COUNTED:
                self.pending[(int(at // 60) * 60, category)] += 1
            seen, ports, first = self._note(src, at, port)
            if lat is None or lon is None:
                return False
            for s in [s for s, (t, _) in self.seen.items() if at - t > self.dedupe_seconds]:
                del self.seen[s]
            last = self.seen.get(src)
            fly = last is None or last[1] > strength
            if fly:
                self.seen[src] = (at, strength)
            self.seq += 1
            self.events.append({"seq": self.seq, "at": at, "category": category, "src": src, "what": what,
                                "why": why, "lat": lat, "lon": lon, "cn": cn, "city": city, "asn": asn,
                                "seen": seen, "ports": ports, "first": first, "fly": fly,
                                "zones": zones, "dest": dest})
            return fly

    def since(self, after: int | None, limit: int = 200) -> dict:
        """Events after the cursor, oldest first, at most `limit`. No cursor, or one from before the
        agent restarted (larger than ours): the latest event of each of the last few sources, so the
        page starts fresh."""
        with self.lock:
            if after is None or after > self.seq:
                latest, cursor = {}, self.seq
                for e in reversed(self.events):
                    if e["src"] not in latest:
                        latest[e["src"]] = e
                        if len(latest) == FIRST_LOOK:
                            break
                events = list(reversed(latest.values()))
            else:
                events = [e for e in self.events if e["seq"] > after][:limit]
                cursor = events[-1]["seq"] if events else self.seq  # capped: the rest come next time
            return {"cursor": cursor, "events": [dict(e) for e in events]}

    def drain_counts(self) -> list[tuple[int, str, int]]:
        with self.lock:
            rows = [(minute, cat, n) for (minute, cat), n in self.pending.items()]
            self.pending.clear()
        return rows

    def pull_crowdsec(self, store, geo=None, asn_db=None) -> int:
        """Add the alerts CrowdSec's sync stored since the last call. The first call only takes the cursor.
        With a GeoIP database (`geo`), sources are placed by it, as UniFi's are, so the arc, the city and
        the country agree; CrowdSec's own place is the fallback. The network is CrowdSec's, else DB-IP's."""
        live = store.live(self.cs_cursor)
        first, self.cs_cursor = self.cs_cursor is None, live["cursor"]
        if first:
            return 0
        added = 0
        for e in reversed(live["events"]):  # live() is newest first
            category = CROWDSEC.get(e.get("category"))
            if category is None:
                continue
            src = e.get("source") or ""
            lat, lon, cn, city = e.get("lat"), e.get("lon"), e.get("cn"), None
            if geo is not None and src:
                g_lat, g_lon, g_cn = geo.locate(src)
                if g_lat is not None and g_lon is not None:
                    lat, lon, cn, city = g_lat, g_lon, g_cn, geo.city(src)
            asn = (" ".join(p for p in (f"AS{e['asNumber']}" if e.get("asNumber") else "", e.get("asName") or "") if p)
                   or (asn_db.asn(src) if asn_db is not None and src else None))
            at = e.get("at")
            why = crowdsec_why(category, at or self.clock(), e.get("until"), int(e.get("events") or 1),
                               e.get("uri") or "")
            if self.add(category, src, scenario_words(e.get("scenario") or ""), why, lat, lon, cn, at=at,
                        city=city, asn=asn or None):
                added += 1
        return added
