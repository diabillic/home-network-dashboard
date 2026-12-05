"""The wall's live feed: UniFi firewall hits and CrowdSec alerts in one bounded buffer.

One arc per source: a source seen in the last `dedupe_seconds` is drawn again only for a stronger
category (banned > web firewall > UniFi firewall > allowed in). CrowdSec alerts reach the agent a
sync later than the UniFi line for the same attacker, so a magenta arc can be followed by a red one.
Every UniFi hit is counted for the totals whether it's drawn or not; CrowdSec's totals come from
the alert history.
"""

from __future__ import annotations

import threading
import time
from collections import Counter, deque

CATEGORIES = ("ban", "waf", "fw", "ok")  # strongest first
STRENGTH = {c: i for i, c in enumerate(CATEGORIES)}
COUNTED = ("fw", "ok")  # kept in wall_counts; ban/waf come from the alerts table
CROWDSEC = {"banned": "ban", "blocked": "waf"}  # "flagged" isn't for the wall
FIRST_LOOK = 30  # events a page gets when it opens, enough to fill the side panel


class WallFeed:
    def __init__(self, cap: int = 5000, dedupe_seconds: int = 600, clock=time.time):
        self.dedupe_seconds, self.clock = dedupe_seconds, clock
        self.events: deque[dict] = deque(maxlen=cap)
        self.seq = 0
        self.seen: dict[str, tuple[float, int]] = {}  # source -> (when last drawn, its strength)
        self.pending: Counter = Counter()  # (minute, category) -> hits not yet in the database
        self.cs_cursor: float | None = None
        self.lock = threading.Lock()

    def add(self, category: str, src: str, label: str, lat: float | None, lon: float | None, cn: str | None,
            at: float | None = None, city: str | None = None, asn: str | None = None) -> bool:
        """Count the hit, and buffer it for drawing unless the source was drawn recently as strong or
        stronger, or it has no place on the map. True if buffered."""
        at = self.clock() if at is None else at
        strength = STRENGTH[category]
        with self.lock:
            if category in COUNTED:
                self.pending[(int(at // 60) * 60, category)] += 1
            if lat is None or lon is None:
                return False
            for s in [s for s, (t, _) in self.seen.items() if at - t > self.dedupe_seconds]:
                del self.seen[s]
            last = self.seen.get(src)
            if last is not None and last[1] <= strength:
                return False
            self.seen[src] = (at, strength)
            self.seq += 1
            self.events.append({"seq": self.seq, "at": at, "category": category, "src": src, "label": label,
                                "lat": lat, "lon": lon, "cn": cn, "city": city, "asn": asn})
            return True

    def since(self, after: int | None, limit: int = 200) -> dict:
        """Events after the cursor, oldest first, at most `limit`. No cursor, or one from before the
        agent restarted (larger than ours): the latest few, so the page starts fresh."""
        with self.lock:
            if after is None or after > self.seq:
                events, cursor = list(self.events)[-FIRST_LOOK:], self.seq
            else:
                events = [e for e in self.events if e["seq"] > after][:limit]
                cursor = events[-1]["seq"] if events else self.seq  # capped: the rest come next time
            return {"cursor": cursor, "events": [dict(e) for e in events]}

    def drain_counts(self) -> list[tuple[int, str, int]]:
        with self.lock:
            rows = [(minute, cat, n) for (minute, cat), n in self.pending.items()]
            self.pending.clear()
        return rows

    def pull_crowdsec(self, store, geo=None) -> int:
        """Add the alerts CrowdSec's sync stored since the last call. The first call only takes the cursor.
        With a GeoIP database (`geo`), sources are placed by it, as UniFi's are, so the arc, the city and
        the country agree; CrowdSec's own place is the fallback."""
        live = store.live(self.cs_cursor)
        first, self.cs_cursor = self.cs_cursor is None, live["cursor"]
        if first:
            return 0
        added = 0
        for e in reversed(live["events"]):  # live() is newest first
            category = CROWDSEC.get(e.get("category"))
            if category is None:
                continue
            label = (e.get("scenario") or "").rsplit("/", 1)[-1]
            src = e.get("source") or ""
            lat, lon, cn, city = e.get("lat"), e.get("lon"), e.get("cn"), None
            if geo is not None and src:
                g_lat, g_lon, g_cn = geo.locate(src)
                if g_lat is not None and g_lon is not None:
                    lat, lon, cn, city = g_lat, g_lon, g_cn, geo.city(src)
            if self.add(category, src, label, lat, lon, cn, at=e.get("at"), city=city, asn=e.get("asName")):
                added += 1
        return added
