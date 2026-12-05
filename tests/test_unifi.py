"""The wall's UniFi directory: zones and port-forward targets from the UniFi MCP server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from homenet.syslog import Hit
from homenet.unifi import Directory, McpClient, UnifiDirectory, build, route

FORWARDS = [{"name": "NPM 443 NAT", "fwd": "10.20.0.5", "fwd_port": "443", "proto": "tcp", "enabled": True},
            {"name": "old", "fwd": "10.66.10.5", "fwd_port": "80", "proto": "tcp", "enabled": False}]
VLANS = [{"name": "Default", "ip_subnet": "10.20.0.1/23"}, {"name": "IoT", "ip_subnet": "10.66.10.1/23"},
         {"name": "WAN only", "ip_subnet": None}]
NETWORKS = {"data": [{"name": "Default", "zoneId": "z-int"}, {"name": "IoT", "zoneId": "z-iot"}]}
ZONES = [{"id": "z-int", "name": "Internal"}, {"id": "z-iot", "name": "IoT"}, {"id": "z-gw", "name": "Gateway"}]


def directory():
    return build(FORWARDS, VLANS, NETWORKS, ZONES)


def test_build_maps_subnets_to_zones_and_forwards_to_targets():
    d = directory()
    assert d.zone_of("10.20.1.106") == "Internal" and d.zone_of("10.66.11.2") == "IoT"
    assert d.zone_of("192.168.1.5") is None and d.zone_of("junk") is None
    assert d.forward("NPM 443 NAT") == ("10.20.0.5", "443") and d.forward("old") is None
    assert d.forward("missing") is None


def test_a_network_without_a_zone_is_its_own_zone():
    d = build([], [{"name": "Lab Network", "ip_subnet": "10.30.0.1/24"}], {"data": []}, [])
    assert d.zone_of("10.30.0.9") == "Lab Network"


def test_route_names_the_zones_and_the_forward_target():
    d = directory()
    assert route(Hit("ok", "203.0.113.9", "tcp", 443, "NPM 443 NAT"), d) == ("External → Internal", "10.20.0.5:443")
    assert route(Hit("fw", "203.0.113.7", "tcp", 23, "Block All Traffic", "WAN_LOCAL", "198.51.100.1"), d) == (
        "External → Gateway", None)
    assert route(Hit("fw", "203.0.113.7", "tcp", 80, "", "WAN_IN", "10.66.10.40"), d) == ("External → IoT", "10.66.10.40")


def test_route_without_the_directory():
    assert route(Hit("ok", "203.0.113.9", "tcp", 443, "NPM 443 NAT"), None) == ("External → port forward", None)
    assert route(Hit("ok", "203.0.113.9", "tcp", 443, "gone"), directory()) == ("External → port forward", None)
    assert route(Hit("fw", "203.0.113.7", "tcp", 23, "", "WAN_LOCAL", "198.51.100.1"), None) == ("External → Gateway", None)


class FakeClient:
    def __init__(self):
        self.fail = False
        self.calls = []

    def call_tool(self, name, args):
        self.calls.append((name, args))
        if self.fail:
            raise OSError("unreachable")
        return {"list_port_forwards": FORWARDS, "list_vlans": VLANS, "list_integration_networks": NETWORKS,
                "list_firewall_zones": ZONES}[name]


def test_refresh_keeps_the_last_good_copy():
    client = FakeClient()
    u = UnifiDirectory(client, site="default")
    assert u.current is None
    assert u.refresh() is True and u.current.zone_of("10.20.0.5") == "Internal"
    assert all(args == {"site_id": "default"} for _, args in client.calls)
    client.fail = True
    assert u.refresh() is False and u.current.forward("NPM 443 NAT") == ("10.20.0.5", "443")


class Mcp(BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Mcp.seen.append((body["method"], self.headers.get("Authorization"), self.headers.get("Mcp-Session-Id")))
        if "id" not in body:
            self.send_response(202); self.end_headers(); return
        if body["method"] == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "fake"}}
        else:
            text = json.dumps([{"name": body["params"]["name"], "args": body["params"]["arguments"]}])
            result = {"content": [{"type": "text", "text": text}]}
        payload = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Mcp-Session-Id", "s-1")
        self.end_headers()
        self.wfile.write(f"event: message\ndata: {payload}\n\n".encode())

    def log_message(self, *a):
        pass


def test_mcp_client_speaks_streamable_http():
    server = HTTPServer(("127.0.0.1", 0), Mcp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        c = McpClient(f"http://127.0.0.1:{server.server_address[1]}/mcp", "tok")
        assert c.call_tool("list_vlans", {"site_id": "default"}) == [{"name": "list_vlans", "args": {"site_id": "default"}}]
        methods = [m for m, _, _ in Mcp.seen]
        assert methods == ["initialize", "notifications/initialized", "tools/call"]
        assert all(auth == "Bearer tok" for _, auth, _ in Mcp.seen) and Mcp.seen[-1][2] == "s-1"
    finally:
        server.shutdown()
