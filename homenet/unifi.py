"""Port forwards, networks and firewall zones from the UniFi MCP server, so the wall can say which zones
a connection crossed and where a port forward sent it. The UDM's log line can't: a forward's line
carries the public address, not the internal one.

Read every `refresh_seconds` (10 minutes) with read-only tools; the last good copy is kept while the
server can't be reached, and the wall falls back to what the log line says.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
import urllib.request
from dataclasses import dataclass, field

from .syslog import Hit

log = logging.getLogger(__name__)

EXTERNAL, GATEWAY = "External", "Gateway"  # UniFi's own zone names for the internet and the gateway


@dataclass(frozen=True)
class Directory:
    forwards: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> (internal address, port)
    networks: tuple = ()  # (ip_network, zone name), most specific first

    def zone_of(self, ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((zone for net, zone in self.networks if addr.version == net.version and addr in net), None)

    def forward(self, name: str) -> tuple[str, str] | None:
        return self.forwards.get(name)


def build(forwards: list, vlans: list, networks: dict, zones: list) -> Directory:
    """From list_port_forwards, list_vlans (subnets), list_integration_networks (network -> zone id) and
    list_firewall_zones (zone id -> name). Networks are matched by name; one without a zone is its own."""
    zone_names = {z.get("id"): z.get("name") for z in zones or []}
    zone_by_network = {n.get("name"): zone_names.get(n.get("zoneId")) for n in (networks or {}).get("data", [])}
    nets = []
    for v in vlans or []:
        try:
            net = ipaddress.ip_network(v.get("ip_subnet") or "", strict=False)
        except ValueError:
            continue
        nets.append((net, zone_by_network.get(v.get("name")) or v.get("name") or "Internal"))
    nets.sort(key=lambda n: n[0].prefixlen, reverse=True)
    fwds = {f["name"]: (f.get("fwd") or "", str(f.get("fwd_port") or f.get("dst_port") or ""))
            for f in forwards or [] if f.get("name") and f.get("enabled", True) and f.get("fwd")}
    return Directory(fwds, tuple(nets))


def route(hit: Hit, directory: Directory | None) -> tuple[str, str | None]:
    """("External → Internal", "10.20.0.5:443"): the zones crossed, and the internal address if there is one."""
    if hit.category == "ok":
        target = directory.forward(hit.rule) if directory else None
        if not target:
            return f"{EXTERNAL} → port forward", None
        ip, port = target
        return f"{EXTERNAL} → {directory.zone_of(ip) or 'Internal'}", f"{ip}:{port}" if port else ip
    if not hit.chain.endswith("_LOCAL") and hit.dst and directory:
        zone = directory.zone_of(hit.dst)
        if zone:
            return f"{EXTERNAL} → {zone}", hit.dst
    return f"{EXTERNAL} → {GATEWAY}", None


class McpClient:
    """Just enough of MCP over streamable HTTP to call a tool: a session per call, JSON or SSE replies."""

    def __init__(self, url: str, token: str, timeout: float = 30):
        self.url, self.token, self.timeout = url, token, timeout

    def _post(self, body: dict, session: str | None) -> tuple[str | None, dict | None]:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if session:
            headers["Mcp-Session-Id"] = session
        req = urllib.request.Request(self.url, json.dumps(body).encode(), headers)
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            session = r.headers.get("Mcp-Session-Id") or session
        if "id" not in body:
            return session, None
        chunks = [line[5:].strip() for line in raw.splitlines() if line.startswith("data:")] or [raw]
        for chunk in reversed(chunks):
            try:
                msg = json.loads(chunk)
            except ValueError:
                continue
            if msg.get("id") == body["id"]:
                return session, msg
        raise ValueError("no reply from the MCP server")

    def call_tool(self, name: str, args: dict):
        session, _ = self._post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "homenet-dashboard", "version": "1"}}}, None)
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}, session)
        _, msg = self._post({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                             "params": {"name": name, "arguments": args}}, session)
        if "error" in msg:
            raise ValueError(f"{name}: {msg['error'].get('message', 'error')}")
        result = msg.get("result") or {}
        text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        if result.get("isError"):
            raise ValueError(f"{name}: {text[:200]}")
        return json.loads(text)


class UnifiDirectory:
    def __init__(self, client, site: str = "default", refresh_seconds: int = 600):
        self.client, self.site, self.refresh_seconds = client, site, refresh_seconds
        self.current: Directory | None = None

    def refresh(self) -> bool:
        """Read the four lists and swap them in. Never raises; False keeps the last copy."""
        args = {"site_id": self.site}
        try:
            parts = [self.client.call_tool(name, args) for name in
                     ("list_port_forwards", "list_vlans", "list_integration_networks", "list_firewall_zones")]
            self.current = build(*parts)
        except Exception as exc:
            log.warning("UniFi directory refresh failed: %s", exc)
            return False
        log.info("UniFi directory: %d port forward(s), %d network(s)", len(self.current.forwards),
                 len(self.current.networks))
        return True

    def start(self) -> None:
        def loop() -> None:
            while True:
                self.refresh()
                threading.Event().wait(self.refresh_seconds)
        threading.Thread(target=loop, name="unifi-directory", daemon=True).start()
