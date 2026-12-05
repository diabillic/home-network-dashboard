"""The wall: UniFi syslog, GeoIP, and the merged live feed."""

import gzip
import json
import socket
import time
from datetime import datetime, timezone

import pytest

from homenet.collector import Snapshot
from homenet.config import Config
from homenet.dashboard import serve
from homenet.geoip import ASN_URL, GeoIP
from homenet.store import Store
from homenet.wall import WallFeed, crowdsec_why, scenario_words
from homenet.services import what
from homenet.syslog import Hit, SyslogListener, is_internet, parse_line
from test_agent import BAN, NOW, alert, get

def wait_until(pred, timeout=2.0):
    end = time.time() + timeout
    while time.time() < end and not pred():
        time.sleep(0.02)
    return pred()


DROP = ('<13>Dec  4 17:02:36 udm udm [WAN_LOCAL-D-2147483647] DESCR="[WAN_LOCAL]Block All Traffic" IN=eth10 OUT= '
        'MAC=00:00:5e:00:53:01 SRC=203.0.113.7 DST=198.51.100.1 LEN=40 TOS=00 PREC=0xA0 TTL=245 ID=54321 PROTO=TCP '
        'SPT=51123 DPT=8080 WINDOW=1024 RES=0x00 SYN URGP=0')
FORWARD = ('<13>Dec  4 17:01:16 udm udm [PREROUTING-DNAT-3] DESCR="PortForward DNAT [NPM 443 NAT]" IN=eth10 OUT= '
           'MAC=00:00:5e:00:53:01 SRC=203.0.113.9 DST=198.51.100.1 LEN=60 PROTO=TCP SPT=41142 DPT=443')


# --- syslog ---

def test_parse_line_reads_drops_and_port_forwards():
    assert parse_line(DROP) == Hit("fw", "203.0.113.7", "tcp", 8080, "Block All Traffic", "WAN_LOCAL", "198.51.100.1")
    assert parse_line(DROP.replace("-D-", "-R-")).rule == "Block All Traffic"
    assert parse_line(FORWARD) == Hit("ok", "203.0.113.9", "tcp", 443, "NPM 443 NAT", "PREROUTING", "198.51.100.1")
    assert parse_line(DROP.replace("SRC=203.0.113.7", "SRC=2001:db8::1")).src == "2001:db8::1"


def test_a_drop_without_a_rule_name_still_counts():
    assert parse_line(DROP.replace('DESCR="[WAN_LOCAL]Block All Traffic" ', "")).rule == ""
    assert parse_line(DROP.replace("[WAN_LOCAL]Block All Traffic", "Drop scanners")).rule == "Drop scanners"
    assert parse_line(DROP.replace("PROTO=TCP", "PROTO=UDP")).proto == "udp"


def test_a_hit_says_why_in_words():
    assert parse_line(DROP).why == "rule: Block All Traffic"
    assert parse_line(FORWARD).why == "forward: NPM 443 NAT"
    assert Hit("fw", "203.0.113.7", "tcp", 22, "").why == ""


def test_ports_are_named():
    assert what("tcp", 23) == "tcp/23 telnet" and what("udp", 5060) == "udp/5060 sip"
    assert what("tcp", 3389) == "tcp/3389 rdp" and what("tcp", 443) == "tcp/443 https"
    assert what("tcp", 49152) == "tcp/49152"  # not a well-known one
    assert what("icmp", None) == "icmp"


def test_parse_line_skips_everything_else():
    assert parse_line(FORWARD.replace("PREROUTING-DNAT-3", "POSTROUTING-MASQUERADE-4")) is None
    assert parse_line(FORWARD.replace("SRC=203.0.113.9", "SRC=10.1.2.3")) is None  # hairpin from the LAN
    assert parse_line("<14>Dec  4 udm udm CEF:0|Ubiquiti|UniFi Network|11.1.61|203|Blocked by Firewall|4|src=10.1.2.3") is None
    assert parse_line("<30>Dec  4 udm udm systemd[1]: Stopping ulogd2.service") is None
    assert parse_line(DROP.replace(" DPT=8080", "")) is None
    assert parse_line("") is None


def test_is_internet():
    for ip in ("203.0.113.7", "8.8.8.8", "2001:db8::1", "2606:4700::1111"):
        assert is_internet(ip), ip
    for ip in ("10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
               "224.0.0.1", "0.0.0.0", "fd00::1", "fe80::1", "ff02::1", "::1", "not-an-ip"):
        assert not is_internet(ip), ip


def test_listener_survives_junk_and_ignores_strangers():
    got = []
    lis = SyslogListener(0, ["127.0.0.1"], lambda hit, at: got.append(hit), host="127.0.0.1")
    lis.start()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for pkt in (b"\xff\xfe\x00junk", DROP.encode()[:40], (FORWARD + "\n" + DROP).encode()):
        s.sendto(pkt, ("127.0.0.1", lis.bound_port))
    assert wait_until(lambda: len(got) == 2)
    assert [h.category for h in got] == ["ok", "fw"]
    lis.stop()
    other = SyslogListener(0, ["192.0.2.1"], lambda hit, at: got.append(hit), host="127.0.0.1")
    other.start()
    s.sendto(DROP.encode(), ("127.0.0.1", other.bound_port))
    time.sleep(0.3)
    assert len(got) == 2  # 127.0.0.1 isn't allowed there
    other.stop()


def test_listener_keeps_going_when_the_sink_fails():
    calls = []

    def sink(hit, at):
        calls.append(hit)
        raise RuntimeError("boom")
    lis = SyslogListener(0, ["127.0.0.1"], sink, host="127.0.0.1")
    lis.start()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(DROP.encode(), ("127.0.0.1", lis.bound_port))
    s.sendto(FORWARD.encode(), ("127.0.0.1", lis.bound_port))
    assert wait_until(lambda: len(calls) == 2)
    lis.stop()


# --- GeoIP ---

class FakeReader:
    def __init__(self, records):
        self.records = records

    def get(self, ip):
        return self.records.get(ip)


def test_refresh_falls_back_to_last_month_and_never_raises(tmp_path):
    asked = []

    def fetch(url):
        asked.append(url)
        if "2026-12" in url:
            raise OSError("404")
        return gzip.compress(b"MMDB")
    clock = lambda: datetime(2026, 12, 1, 3, tzinfo=timezone.utc).timestamp()  # noqa: E731
    g = GeoIP(str(tmp_path / "city.mmdb"), fetch=fetch, open_reader=lambda p: FakeReader({}), clock=clock)
    assert g.refresh_if_due() is True
    assert [u.rsplit("-", 2)[-2:] for u in asked] == [["2026", "12.mmdb.gz"], ["2026", "11.mmdb.gz"]]
    assert (tmp_path / "city.mmdb").read_bytes() == b"MMDB"
    assert g.refresh_if_due() is False  # fresh now

    def offline(url):
        raise OSError("offline")
    dead = GeoIP(str(tmp_path / "none.mmdb"), fetch=offline, clock=clock)
    assert dead.refresh_if_due() is False and dead.locate("203.0.113.7") == (None, None, None)


def test_locate_uses_city_then_country_centroid(tmp_path):
    reader = FakeReader({"203.0.113.7": {"location": {"latitude": 52.37, "longitude": 4.9}, "country": {"iso_code": "NL"}},
                         "203.0.113.8": {"country": {"iso_code": "DE"}}})
    (tmp_path / "c.mmdb").write_bytes(b"x")
    g = GeoIP(str(tmp_path / "c.mmdb"), open_reader=lambda p: reader, centroids={"DE": [10.4, 51.1]})
    assert g.locate("203.0.113.7") == (52.37, 4.9, "NL")
    assert g.locate("203.0.113.8") == (51.1, 10.4, "DE")
    assert g.locate("203.0.113.9") == (None, None, None)


def test_city_names_the_place_when_the_database_knows_it(tmp_path):
    reader = FakeReader({"203.0.113.7": {"city": {"names": {"en": "Amsterdam", "de": "Amsterdam"}}},
                         "203.0.113.8": {"country": {"iso_code": "DE"}}})
    (tmp_path / "c.mmdb").write_bytes(b"x")
    g = GeoIP(str(tmp_path / "c.mmdb"), open_reader=lambda p: reader)
    assert g.city("203.0.113.7") == "Amsterdam"
    assert g.city("203.0.113.8") is None and g.city("203.0.113.9") is None and g.city("junk") is None
    assert GeoIP(str(tmp_path / "none.mmdb")).city("203.0.113.7") is None  # no database yet


def test_the_asn_database_names_the_network(tmp_path):
    reader = FakeReader({"203.0.113.7": {"autonomous_system_number": 24940,
                                         "autonomous_system_organization": "Hetzner Online GmbH"},
                         "203.0.113.8": {"autonomous_system_number": 64500}})
    (tmp_path / "a.mmdb").write_bytes(b"x")
    g = GeoIP(str(tmp_path / "a.mmdb"), url=ASN_URL, open_reader=lambda p: reader)
    assert g.asn("203.0.113.7") == "AS24940 Hetzner Online GmbH"
    assert g.asn("203.0.113.8") == "AS64500" and g.asn("203.0.113.9") is None


def test_the_asn_database_downloads_from_its_own_url(tmp_path):
    asked = []
    clock = lambda: datetime(2026, 12, 9, tzinfo=timezone.utc).timestamp()  # noqa: E731
    g = GeoIP(str(tmp_path / "a.mmdb"), url=ASN_URL, fetch=lambda u: asked.append(u) or gzip.compress(b"MMDB"),
              open_reader=lambda p: FakeReader({}), clock=clock)
    assert g.refresh_if_due() and asked == ["https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz"]


def test_a_broken_database_file_is_survived(tmp_path):
    (tmp_path / "c.mmdb").write_bytes(b"not a database")

    def bad(path):
        raise ValueError("corrupt")
    g = GeoIP(str(tmp_path / "c.mmdb"), open_reader=bad)
    assert g.locate("203.0.113.7") == (None, None, None)


# --- the merged feed and totals ---

class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


def crowdsec_alerts():
    """One banned, one blocked by AppSec, one only flagged."""
    return [alert(1, decision=BAN, ip="203.0.113.21"), alert(2, ip="203.0.113.22"),
            alert(3, kind="crowdsec", ip="203.0.113.23", scenario="crowdsecurity/http-probing")]


def hit(f, category="fw", src="203.0.113.7", port=22, lat=1, lon=2, **kw):
    return f.add(category, src, f"tcp/{port}", "rule: Block All Traffic", lat, lon, "NL", port=port, **kw)


def test_strongest_category_per_source_flies_within_ten_minutes():
    clock = Clock(1000.0)
    f = WallFeed(clock=clock)
    assert hit(f)
    assert not hit(f, port=23)                  # same strength: an event, no arc
    assert hit(f, "ban")                        # upgrade
    assert not hit(f, "waf")                    # weaker than ban
    clock.now += 601
    assert hit(f)                               # window over
    assert [e["fly"] for e in f.since(0)["events"]] == [True, False, True, False, True]
    assert sum(n for _, c, n in f.drain_counts() if c == "fw") == 3 and f.drain_counts() == []


def test_history_counts_hits_ports_and_first_seen_over_a_day():
    clock = Clock(100_000.0)
    f = WallFeed(clock=clock)
    hit(f, port=22)
    clock.now += 60
    hit(f, port=23)
    hit(f, port=23)
    last = f.since(0)["events"][-1]
    assert (last["seen"], last["ports"], last["first"]) == (3, 2, 100_000.0)
    clock.now += 86_400 - 30                    # the first hit is now more than a day old
    hit(f, port=80)
    last = f.since(0)["events"][-1]
    assert (last["seen"], last["ports"], last["first"]) == (3, 2, 100_060.0)
    other = f.since(0)["events"][0]
    assert (other["seen"], other["ports"]) == (1, 1)  # each event keeps the history as it was then


def test_hits_without_a_place_count_in_the_history():
    f = WallFeed()
    assert not hit(f, lat=None, lon=None)
    assert f.since(0)["events"] == [] and f.drain_counts()[0][1:] == ("fw", 1)
    hit(f, port=23)
    (e,) = f.since(0)["events"]
    assert (e["seen"], e["ports"]) == (2, 2)


def test_old_sources_are_forgotten():
    clock = Clock(100_000.0)
    f = WallFeed(clock=clock)
    for i in range(10):
        hit(f, src=f"203.0.113.{i}")
    clock.now += 86_401
    for i in range(600):                        # enough calls for a sweep
        hit(f, src="198.51.100.1")
    assert set(f.history) == {"198.51.100.1"}


def test_first_look_is_the_latest_event_of_each_source():
    f = WallFeed()
    for i in range(40):
        hit(f, src=f"203.0.113.{i}")
    for _ in range(50):
        hit(f, src="203.0.113.5", port=23)      # a busy scanner can't fill the page
    first = f.since(None)
    srcs = [e["src"] for e in first["events"]]
    assert len(srcs) == 30 and len(set(srcs)) == 30 and srcs[-1] == "203.0.113.5"
    assert first["events"][-1]["seen"] == 51 and first["cursor"] == 90
    hit(f, "ok", src="203.0.113.50", port=443)
    assert [e["src"] for e in f.since(90)["events"]] == ["203.0.113.50"]
    assert len(f.since(999)["events"]) == 30    # page outlived a restart


def test_events_carry_what_why_city_and_network():
    f = WallFeed()
    f.add("fw", "203.0.113.7", "tcp/23 telnet", "rule: Block All Traffic", 1, 2, "NL", city="Amsterdam",
          asn="AS64500 EXAMPLE-NET", port=23)
    (e,) = f.since(0)["events"]
    assert (e["what"], e["why"], e["city"], e["asn"]) == ("tcp/23 telnet", "rule: Block All Traffic", "Amsterdam",
                                                           "AS64500 EXAMPLE-NET")


def test_events_carry_the_route():
    f = WallFeed()
    f.add("ok", "203.0.113.9", "tcp/443 https", "forward: NPM 443 NAT", 1, 2, "US", port=443,
          zones="External → Internal", dest="10.20.0.5:443")
    hit(f, src="203.0.113.10")
    forward, drop = f.since(0)["events"]
    assert (forward["zones"], forward["dest"]) == ("External → Internal", "10.20.0.5:443")
    assert (drop["zones"], drop["dest"]) == (None, None)


def test_config_reads_the_unifi_mcp_settings(monkeypatch):
    for k, v in {"CROWDSEC_LAPI_URL": "http://lapi:8080", "CROWDSEC_PASSWORD": "pw",
                 "UNIFI_MCP_URL": "http://mcp:8772/mcp", "UNIFI_MCP_TOKEN": "tok"}.items():
        monkeypatch.setenv(k, v)
    cfg = Config.from_env()
    assert (cfg.unifi_mcp_url, cfg.unifi_mcp_token, cfg.unifi_site) == ("http://mcp:8772/mcp", "tok", "default")
    monkeypatch.setenv("UNIFI_SITE", "lab")
    assert Config.from_env().unifi_site == "lab"


def test_buffer_and_responses_are_capped():
    f = WallFeed(cap=50)
    for i in range(300):
        hit(f, src=f"src{i}")
    assert len(f.since(0, limit=200)["events"]) == 50
    big = WallFeed()
    for i in range(300):
        hit(big, src=f"src{i}")
    events = big.since(0)["events"]
    assert len(events) == 200 and events[0]["seq"] == 1  # oldest first, the rest on the next poll


def test_scenarios_and_crowdsec_reasons_in_words():
    assert scenario_words("crowdsecurity/ssh-bf") == "ssh brute force"
    assert scenario_words("crowdsecurity/http-probing") == "http probing"
    assert scenario_words("crowdsecurity/CVE-2017-9841") == "CVE-2017-9841"
    assert crowdsec_why("ban", 1000.0, 1000.0 + 4 * 3600 - 30, 12, "") == "ban 4 h · 12 events"
    assert crowdsec_why("ban", 1000.0, 1000.0 + 1800, 1, "") == "ban 30 min · 1 event"
    assert crowdsec_why("ban", 1000.0, None, 3, "") == "ban · 3 events"
    assert crowdsec_why("waf", 1000.0, None, 1, "/wp-login.php") == "blocked · /wp-login.php"
    assert crowdsec_why("waf", 1000.0, None, 5, "") == "blocked · 5 events"


def test_pull_crowdsec_maps_categories_and_never_replays(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    store.upsert(crowdsec_alerts()[:1])  # already there when the agent starts
    f = WallFeed()
    assert f.pull_crowdsec(store) == 0  # first call only takes the cursor
    store.upsert(crowdsec_alerts()[1:], now=time.time() + 1)
    assert f.pull_crowdsec(store) == 1  # the flagged one isn't for the wall
    (event,) = f.since(0)["events"]
    assert (event["category"], event["src"], event["what"], event["why"]) == (
        "waf", "203.0.113.22", "vpatch env access", "blocked · /.env")
    assert (event["cn"], event["asn"], event["seen"]) == ("NL", "AS64500 EXAMPLE-NET", 1)


class FakeGeo:
    def __init__(self, places):
        self.places = places

    def locate(self, ip):
        return self.places.get(ip, (None, None, None, None))[:3]

    def city(self, ip):
        return self.places.get(ip, (None, None, None, None))[3]

    def asn(self, ip):
        return "AS64511 DB-IP-NET" if ip in self.places else None


def test_pull_crowdsec_places_sources_with_the_same_database_as_unifi(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    f = WallFeed()
    f.pull_crowdsec(store)
    store.upsert([alert(1, decision=BAN, ip="203.0.113.21"), alert(2, ip="203.0.113.22", cn="FI")], now=NOW + 1)
    geo = FakeGeo({"203.0.113.22": (40.7, -74.2, "US", "Newark")})  # DB-IP knows .22 only
    assert f.pull_crowdsec(store, geo=geo, asn_db=geo) == 2
    known, unknown = sorted(f.since(0)["events"], key=lambda e: e["src"], reverse=True)
    assert (known["lat"], known["lon"], known["cn"], known["city"]) == (40.7, -74.2, "US", "Newark")
    assert unknown["src"] == "203.0.113.21" and unknown["cn"] == "NL" and unknown["city"] is None  # CrowdSec's place
    assert unknown["why"].startswith("ban 4 h") and known["asn"] == "AS64500 EXAMPLE-NET"  # CrowdSec's AS first


def test_pull_crowdsec_falls_back_to_db_ip_for_the_network(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    f = WallFeed()
    f.pull_crowdsec(store)
    a = alert(1, ip="203.0.113.22")
    a["source"].pop("as_name"), a["source"].pop("as_number")
    store.upsert([a], now=time.time() + 1)
    f.pull_crowdsec(store, asn_db=FakeGeo({"203.0.113.22": (1, 2, "US", None)}))
    assert f.since(0)["events"][0]["asn"] == "AS64511 DB-IP-NET"


def test_wall_totals(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    store.upsert(crowdsec_alerts())
    now = time.time()
    minute = int(now // 60) * 60
    store.add_wall_counts([(minute, "fw", 5), (minute, "ok", 1)])
    store.add_wall_counts([(minute, "fw", 2), (minute - 2 * 86400, "fw", 100)])  # the last is too old
    assert store.wall_totals(now=now) == {"ban": 1, "waf": 1, "fw": 7, "ok": 1}
    store.prune(1, now=now)
    assert store.wall_totals(hours=24 * 30, now=now)["fw"] == 7


# --- settings and the wall's API ---

def test_config_reads_wall_settings(monkeypatch):
    monkeypatch.setenv("CROWDSEC_LAPI_URL", "http://lapi:8080")
    monkeypatch.setenv("CROWDSEC_PASSWORD", "pw")
    monkeypatch.setenv("STATE_PATH", "/data/state.json")
    c = Config.from_env()
    assert (c.syslog_port, c.syslog_allow, c.home_lat, c.home_lon, c.geoip_refresh_days) == (5514, [], None, None, 30)
    assert c.geoip_path.replace("\\", "/") == "/data/dbip-city-lite.mmdb"
    monkeypatch.setenv("SYSLOG_ALLOW", "198.51.100.1")
    monkeypatch.setenv("HOME_LAT", "40.5")
    monkeypatch.setenv("HOME_LON", "-73.9")
    monkeypatch.setenv("GEOIP_REFRESH_DAYS", "7")
    c = Config.from_env()
    assert (c.syslog_allow, c.home_lat, c.home_lon, c.geoip_refresh_days) == (["198.51.100.1"], 40.5, -73.9, 7)
    for bad in ("north", "91"):
        monkeypatch.setenv("HOME_LAT", bad)
        with pytest.raises(SystemExit):
            Config.from_env()


def test_wall_api(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    feed = WallFeed()
    feed.add("fw", "203.0.113.7", "tcp/22 ssh", "rule: Block All Traffic", 52.4, 4.9, "NL", port=22)
    server = serve(0, store, Snapshot(), "", 90 * 24, {"revision": "test"}, host="127.0.0.1", feed=feed,
                   home={"lat": 40.5, "lon": -73.9})
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        live = json.loads(get(base + "/api/wall/live")[2])
        assert live["cursor"] == 1 and live["events"][0]["src"] == "203.0.113.7"
        assert json.loads(get(base + "/api/wall/live?after=1")[2])["events"] == []
        assert json.loads(get(base + "/api/wall/live?after=junk")[2])["cursor"] == 1
        totals = json.loads(get(base + "/api/wall/totals")[2])
        assert set(totals["totals"]) == {"ban", "waf", "fw", "ok"} and totals["home"] == {"lat": 40.5, "lon": -73.9}
        assert totals["attribution"] == "IP geolocation by DB-IP"
        status, headers, body = get(base + "/wall")
        assert status == 200 and headers["Content-Type"].startswith("text/html") and b"/wall.js" in body
        assert get(base + "/wall.js")[0] == 200 and get(base + "/wall.css")[0] == 200
        status, headers, font = get(base + "/flags.woff2")  # flag emoji on Windows, which has none
        assert status == 200 and headers["Content-Type"] == "font/woff2" and font[:4] == b"wOF2"
        assert "font-src 'self'" in headers["Content-Security-Policy"]
        assert b"/flags.woff2" in get(base + "/wall.css")[2]
        assert b'href="/wall"' in get(base + "/")[2]
    finally:
        server.shutdown()
