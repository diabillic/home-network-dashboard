"""Environment-driven configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw and raw.strip() else default


def _list(name: str, default: str = "") -> list[str]:
    raw = os.environ.get(name, default)
    return [p.strip() for p in raw.replace("\n", ",").split(",") if p.strip()]


def _coord(name: str, limit: float) -> float | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        raise SystemExit(f"{name} must be a number, got {raw!r}") from None
    if not -limit <= value <= limit:
        raise SystemExit(f"{name} must be between -{limit:g} and {limit:g}, got {raw}")
    return value


@dataclass
class Config:
    # CrowdSec Local API, read as a registered machine (watcher): `cscli machines add`
    lapi_url: str
    machine_id: str
    password: str
    # CrowdSec's Prometheus endpoint (prometheus.enabled, level full); empty: no runtime metrics
    metrics_url: str = ""

    poll_seconds: int = 60
    history_days: int = 30  # how far back the first sync reads
    retention_days: int = 90  # alerts are kept here this long, even after CrowdSec flushes them
    state_path: str = "/data/state.json"
    db_path: str = ""

    # The web dashboard (read-only). Basic auth when a password is set.
    dashboard_port: int = 8080
    dashboard_password: str = ""

    notify_urls: list[str] = field(default_factory=list)
    renotify_hours: int = 12
    down_minutes: int = 10  # CrowdSec must be unreachable this long before it's reported

    # Agent bus: MCP endpoint for the Discord bot, and where to hand it alerts
    bus_token: str = ""
    bus_port: int = 8765
    bot_alert_url: str = ""

    # The wall: the UDM's firewall syslog (UDP; off without an allowed sender) and where home is
    syslog_port: int = 5514
    syslog_allow: list[str] = field(default_factory=list)
    home_lat: float | None = None
    home_lon: float | None = None
    geoip_refresh_days: int = 30
    geoip_path: str = ""
    # Zones and port-forward targets for the wall, from the UniFi MCP server (off without a URL)
    unifi_mcp_url: str = ""
    unifi_mcp_token: str = ""
    unifi_site: str = "default"

    def __post_init__(self) -> None:
        data = os.path.dirname(self.state_path) or "."
        if not self.db_path:
            self.db_path = os.path.join(data, "alerts.db")
        if not self.geoip_path:
            self.geoip_path = os.path.join(data, "dbip-city-lite.mmdb")

    @classmethod
    def from_env(cls) -> "Config":
        url = os.environ.get("CROWDSEC_LAPI_URL", "").strip()
        password = os.environ.get("CROWDSEC_PASSWORD", "").strip()
        if not url or not password:
            raise SystemExit("CROWDSEC_LAPI_URL and CROWDSEC_PASSWORD are required")
        return cls(
            lapi_url=url.rstrip("/"),
            machine_id=os.environ.get("CROWDSEC_MACHINE_ID", "").strip() or "crowdsec-dashboard",
            password=password,
            metrics_url=os.environ.get("CROWDSEC_METRICS_URL", "").strip(),
            poll_seconds=max(15, _int("POLL_SECONDS", 60)),
            history_days=_int("HISTORY_DAYS", 30),
            retention_days=_int("RETENTION_DAYS", 90),
            state_path=os.environ.get("STATE_PATH", "/data/state.json"),
            db_path=os.environ.get("DB_PATH", "").strip(),
            dashboard_port=_int("DASHBOARD_PORT", 8080),
            dashboard_password=os.environ.get("DASHBOARD_PASSWORD", "").strip(),
            notify_urls=_list("NOTIFY_URLS"),
            renotify_hours=_int("RENOTIFY_HOURS", 12),
            down_minutes=_int("DOWN_MINUTES", 10),
            bus_token=os.environ.get("AGENT_BUS_TOKEN", "").strip(),
            bus_port=_int("AGENT_BUS_PORT", 8765),
            bot_alert_url=os.environ.get("BOT_ALERT_URL", "").strip(),
            syslog_port=_int("SYSLOG_PORT", 5514),
            syslog_allow=_list("SYSLOG_ALLOW"),
            home_lat=_coord("HOME_LAT", 90),
            home_lon=_coord("HOME_LON", 180),
            geoip_refresh_days=max(1, _int("GEOIP_REFRESH_DAYS", 30)),
            geoip_path=os.environ.get("GEOIP_PATH", "").strip(),
            unifi_mcp_url=os.environ.get("UNIFI_MCP_URL", "").strip(),
            unifi_mcp_token=os.environ.get("UNIFI_MCP_TOKEN", "").strip(),
            unifi_site=os.environ.get("UNIFI_SITE", "").strip() or "default",
        )
