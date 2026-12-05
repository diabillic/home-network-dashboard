import base64
import json
import time
import urllib.error
import urllib.request

import pytest

from homenet import metrics as prom
from homenet.collector import Collector, Snapshot
from homenet.config import Config
from homenet.dashboard import serve
from homenet.lapi import Lapi, LapiError, go_duration
from homenet.state import State
from homenet.store import Store, decision_rows, row

NOW = 1_800_000_000.0


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def alert(n, ago=60, kind="waf", ip="203.0.113.7", cn="NL", decision=None, scenario="crowdsecurity/vpatch-env-access",
          lat=52.3824, lon=4.9004):
    return {
        "id": n, "uuid": f"u-{n}", "created_at": iso(NOW - ago), "start_at": iso(NOW - ago), "kind": kind,
        "scenario": scenario, "message": f"WAF block: {scenario} from {ip}", "machine_id": "localhost",
        "events_count": 1, "simulated": False,
        "source": {"scope": "Ip", "value": ip, "ip": ip, "cn": cn, "as_name": "EXAMPLE-NET", "as_number": "64500",
                   "range": "203.0.113.0/24", "latitude": lat, "longitude": lon},
        "meta": [{"key": "target_uri", "value": '["/.env"]'}],
        "events": [{"timestamp": iso(NOW - ago), "meta": [{"key": "target_fqdn", "value": "app.example.com"},
                                                           {"key": "uri", "value": "/.env"}]}],
        "decisions": [decision] if decision else None,
    }


BAN = {"duration": "3h59m30s", "id": 9, "origin": "crowdsec", "scenario": "crowdsecurity/appsec-vpatch",
       "scope": "Ip", "simulated": False, "type": "ban", "value": "203.0.113.7"}

METRICS = """
# HELP cs_info Information about Crowdsec.
cs_info{version="v1.8.1-abc"} 0
process_start_time_seconds 1.7999e+09
cs_active_decisions{action="ban",origin="CAPI",reason="http:scan"} 17000
cs_active_decisions{action="ban",origin="lists",reason="tor-exit-nodes"} 2000
cs_active_decisions{action="ban",origin="crowdsec",reason="crowdsecurity/appsec-vpatch"} 4
cs_filesource_hits_total{acquis_type="npmplus",datasource_type="file",source="/logs/access.log"} 1500
cs_parser_hits_ko_total{acquis_type="npmplus",source="/logs/access.log",type="file"} 1500
cs_parser_hits_total{source="/logs/access.log",type="file"} 1500
cs_filesource_hits_total{acquis_type="npmplus",datasource_type="file",source="/logs/error.log"} 900
cs_parser_hits_ko_total{acquis_type="npmplus",source="/logs/error.log",type="file"} 900
cs_filesource_hits_total{acquis_type="nginx",datasource_type="file",source="/logs/other.log"} 300
cs_parser_hits_ok_total{acquis_type="nginx",source="/logs/other.log",type="file"} 290
cs_parser_hits_ko_total{acquis_type="nginx",source="/logs/other.log",type="file"} 10
cs_parser_hits_ok_total{acquis_type="appsec",source="appsec",type="appsec"} 2000
cs_parser_hits_total{source="appsec",type="appsec"} 2000
cs_appsec_reqs_total{appsec_engine="appsec",source="172.18.0.2"} 179493
cs_appsec_block_total{appsec_engine="appsec",source="172.18.0.2"} 446
cs_appsec_rule_hits{appsec_engine="appsec",rule_name="crowdsecurity/vpatch-env-access",source="x",type="inband"} 64
cs_lapi_bouncer_requests_total{bouncer="proxy",method="GET",route="/v1/decisions"} 49764
cs_lapi_machine_requests_total{machine="localhost",method="GET",route="/v1/heartbeat"} 646
cs_node_wl_hits_ok_total{name="crowdsecurity/whitelists",source="appsec"} 1553
"""


def cfg(tmp_path, **kw):
    return Config(lapi_url="http://lapi.invalid:8080", machine_id="dash", password="pw", state_path=str(tmp_path / "state.json"),
                  metrics_url=kw.pop("metrics_url", "http://lapi.invalid:6060/metrics"), **kw)


def test_go_duration():
    assert go_duration("3h48m36s") == 3 * 3600 + 48 * 60 + 36
    assert go_duration("-1h2m") == -3720
    assert go_duration("150ms") == pytest.approx(0.15)
    assert go_duration("") == 0


def test_metrics_summary_flags_sources_that_never_parse():
    s = prom.summarize(prom.parse(METRICS))
    assert s["version"] == "v1.8.1-abc"
    assert s["decisions"]["total"] == 19004
    assert s["decisions"]["byOrigin"][0] == {"name": "CAPI", "count": 17000}
    by_source = {x["source"]: x for x in s["sources"]}
    assert by_source["/logs/access.log"]["notParsing"] is True
    assert by_source["/logs/error.log"]["notParsing"] is False and by_source["/logs/error.log"]["errorLog"]
    assert by_source["/logs/access.log"]["type"] == "npmplus"
    assert by_source["/logs/other.log"] == {"source": "/logs/other.log", "type": "nginx", "read": 300, "parsed": 290,
                                            "unparsed": 10, "errorLog": False, "notParsing": False}
    assert by_source["appsec"]["read"] == 2000 and not by_source["appsec"]["notParsing"]
    assert s["appsec"]["blocked"] == 446 and s["appsec"]["topRules"][0]["count"] == 64
    assert s["bouncers"] == [{"name": "proxy", "count": 49764}]
    assert s["whitelisted"] == 1553


def test_row_extracts_source_target_and_decision():
    r = row(alert(1, decision=BAN, kind="crowdsec"), NOW)
    assert r["ip"] == "203.0.113.7" and r["cn"] == "NL" and r["as_number"] == "64500"
    assert r["target"] == "app.example.com" and r["uri"] == "/.env"
    assert r["decision"] == "ban" and r["decision_until"] == pytest.approx(NOW + 3 * 3600 + 59 * 60 + 30)
    assert r["created_at"] == NOW - 60
    assert (r["lat"], r["lon"]) == (52.382, 4.9)
    assert row(alert(2, lat=0, lon=0), NOW)["lat"] is None  # CrowdSec's "no coordinates"
    assert row(alert(3, lat=None, lon=None), NOW)["lon"] is None


def test_alert_detail_keeps_timing_decisions_context_and_events(tmp_path):
    a = alert(1, kind="crowdsec", decision=BAN, scenario="crowdsecurity/http-probing")
    a.update(stop_at=iso(NOW - 30), capacity=10, leakspeed="10s", scenario_version="0.4", events_count=45,
             events=[{"timestamp": iso(NOW - 60 + i), "meta": [{"key": "http_verb", "value": "GET"},
                                                               {"key": "http_path", "value": f"/p{i}" + "x" * 600}]}
                     for i in range(45)])
    store = Store(str(tmp_path / "a.db"))
    store.upsert([a], NOW)
    got = store.alert("u-1")
    d = got["detail"]
    assert got["machine"] == "localhost" and got["events"] == 45
    assert (d["startedAt"], d["stoppedAt"], d["capacity"], d["leakspeed"]) == (NOW - 60, NOW - 30, 10, "10s")
    assert d["decisions"] == [{"type": "ban", "origin": "crowdsec", "scope": "Ip", "value": "203.0.113.7",
                               "duration": 14370.0, "until": NOW + 14370, "simulated": False}]
    assert d["context"] == [["target_uri", ["/.env"]]]
    assert len(d["events"]) == 20 and d["events"][0]["at"] == NOW - 60
    assert d["events"][1]["meta"][0] == ["http_verb", "GET"] and len(d["events"][1]["meta"][1][1]) == 500
    assert "detail" not in store.alerts(24, now=NOW)[0]  # lists stay small
    assert store.alert("nope") is None


def test_alerts_tool_returns_compact_details(tmp_path):
    from homenet.__main__ import bus_tools
    from homenet.bus import Runtime

    a = alert(1, kind="crowdsec", decision=BAN)
    a["events"] = [{"timestamp": iso(NOW - 60 + i), "meta": [{"key": "http_path", "value": f"/p{i}"},
                                                           {"key": "IsoCode", "value": "NL"}]} for i in range(25)]
    store = Store(str(tmp_path / "a.db"))
    store.upsert([a, alert(2, ago=120)], time.time())
    tools = {t.name: t for t in bus_tools(cfg(tmp_path), Runtime("crowdsec"), store, Snapshot())}
    fn = tools["crowdsec_alerts"].fn
    assert set(tools["crowdsec_alerts"].input_schema["properties"]) >= {"details", "events", "uuid"}

    got = fn()["alerts"]
    first = next(x for x in got if x["uuid"] == "u-1")
    d = first["detail"]
    assert first["machine"] == "localhost" and d["context"] == {"target_uri": ["/.env"]}
    assert d["eventsKept"] == 20 and d["decisions"][0]["type"] == "ban"
    assert [e["meta"] for e in d["events"]] == [{"http_path": f"/p{i}"} for i in range(3)]  # GeoIP noise dropped
    assert len(fn(events=0)["alerts"][0]["detail"]["events"]) == 0
    assert "detail" not in fn(details=False)["alerts"][0]
    assert fn(limit=1)["total"] == 2 and [x["uuid"] for x in fn(limit=1, offset=1)["alerts"]] == ["u-2"]
    one = fn(uuid="u-1")["alert"]
    assert len(one["detail"]["events"]) == 20 and one["detail"]["events"][19]["meta"] == {"http_path": "/p19"}
    assert fn(uuid="nope") == {"alert": None}


def test_store_map_groups_places_and_categories(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    store.upsert([alert(1), alert(2, lat=52.3901, lon=4.9011),  # same 0.1° cell
                  alert(3, kind="crowdsec", decision=BAN),
                  alert(4, kind="crowdsec", cn="US", lat=0, lon=0),  # no coordinates: placed by country
                  alert(5, cn="", lat=0, lon=0),  # nowhere to put it
                  alert(6, ago=3 * 86400)], NOW)
    m = store.map(24, NOW)
    assert m["total"] == 5 and m["unlocated"] == 1
    cells = {(p["lat"], p["lon"], p["cn"]): p for p in m["points"]}
    assert cells[(52.4, 4.9, "NL")] == {"lat": 52.4, "lon": 4.9, "cn": "NL", "banned": 1, "blocked": 2, "flagged": 0}
    assert cells[(None, None, "US")]["flagged"] == 1


def test_store_live_feed_only_reports_newly_stored_alerts(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    store.upsert([alert(1, ago=600), alert(2, ago=30 * 86400)], NOW - 60)  # first sync: a backlog
    first = store.live(None, now=NOW)
    assert first["cursor"] == NOW - 60 and [e["at"] for e in first["events"]] == [NOW - 600, NOW - 30 * 86400]
    assert store.live(first["cursor"], now=NOW)["events"] == []

    store.upsert([alert(1, ago=600), alert(3, ago=20, kind="crowdsec", decision=BAN)], NOW)  # overlap + one new
    nxt = store.live(first["cursor"], now=NOW)
    assert nxt["cursor"] == NOW and [(e["source"], e["category"]) for e in nxt["events"]] == [("203.0.113.7", "banned")]
    assert store.live(None, now=NOW)["events"][0]["lat"] == pytest.approx(52.382)


def test_store_adds_new_columns_to_an_old_database(tmp_path):
    import sqlite3
    path = str(tmp_path / "old.db")
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE alerts (uuid TEXT PRIMARY KEY, id INTEGER, created_at REAL NOT NULL, scenario TEXT, kind TEXT, "
               "message TEXT, machine TEXT, scope TEXT, value TEXT, ip TEXT, cn TEXT, as_name TEXT, as_number TEXT, "
               "ip_range TEXT, target TEXT, uri TEXT, events INTEGER, simulated INTEGER, decision TEXT, decision_until REAL)")
    db.execute("INSERT INTO alerts (uuid, created_at, cn, kind) VALUES ('old', ?, 'DE', 'waf')", (NOW - 100,))
    db.commit()
    db.close()
    store = Store(path)
    assert store.live(None, now=NOW)["cursor"] == NOW - 100  # old rows count as seen when they were created
    assert store.map(24, NOW)["points"] == [{"lat": None, "lon": None, "cn": "DE", "banned": 0, "blocked": 1, "flagged": 0}]
    assert store.alert("old")["detail"] is None
    store.upsert([alert(1)], NOW)
    assert store.count() == 2


def test_store_summary_upsert_and_prune(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    alerts = [alert(1, ago=600), alert(2, ago=1800, ip="198.51.100.4", cn="US"),
              alert(3, ago=4000, kind="crowdsec", decision=BAN, scenario="crowdsecurity/appsec-vpatch"),
              alert(4, ago=3 * 86400)]
    alerts[3]["events"][0]["meta"][0]["value"] = "app.example.com:443"
    store.upsert(alerts, NOW)
    store.upsert(alerts[:2], NOW)  # re-reading the overlap doesn't duplicate
    assert store.count() == 4

    s = store.summary(24, NOW)
    assert s["total"] == 3 and s["uniqueSources"] == 2 and s["waf"] == 2 and s["withDecision"] == 1
    tl = s["timeline"]
    assert tl["bucketSeconds"] == 3600 and len(tl["starts"]) == 24 and tl["starts"][-1] <= NOW < tl["starts"][-1] + 3600
    assert sum(tl["series"]["waf"]) == 2 and sum(tl["series"]["scenario"]) == 1
    assert s["topCountries"][0] == {"name": "NL", "count": 2}
    assert s["topTargets"] == [{"name": "app.example.com", "count": 3}]
    assert s["topAS"][0]["name"] == "EXAMPLE-NET (AS64500)"

    assert store.summary(168, NOW)["total"] == 4
    assert store.summary(168, NOW)["topTargets"] == [{"name": "app.example.com", "count": 4}]
    assert len(store.summary(168, NOW)["timeline"]["starts"]) == 28
    assert [a["id"] for a in store.alerts(24, "198.51", now=NOW)] == [2]
    assert [a["id"] for a in store.alerts(24, "vpatch-env", now=NOW)] == [1, 2]
    page = store.page(168, limit=2, offset=1, now=NOW)
    assert page["total"] == 4 and [a["id"] for a in page["alerts"]] == [2, 3]
    assert store.page(24, "198.51", now=NOW)["total"] == 1
    assert [a["id"] for a in store.alerts(24, "united st", now=NOW)] == [2]  # country names, not just codes
    assert [a["id"] for a in store.alerts(24, "Netherl", now=NOW)] == [1, 3]

    assert store.prune(2, NOW) == 1 and store.count() == 3


def test_country_names_match_by_word_start():
    from homenet.store import countries_named
    assert {"RU"} <= countries_named("russ") and "GB" in countries_named("kingdom")
    assert "US" in countries_named("us") and not {"AU", "BY", "RU"} & countries_named("us")
    assert countries_named("a") == set() and "HK" in countries_named("hong kong")
    assert countries_named("uk") == {"GB"} and countries_named("China") == {"CN"}  # an exact name wins
    assert {"US", "GB", "AE"} <= countries_named("united")


def test_decision_rows_skip_expired():
    expired = dict(BAN, id=10, duration="-5m")
    a = alert(1, decision=BAN)
    a["decisions"].append(expired)
    rows = decision_rows([a], NOW)
    assert [d["id"] for d in rows] == [9]
    assert rows[0]["cn"] == "NL" and rows[0]["until"] > NOW


class FakeLapi:
    def __init__(self, alerts=(), active=(), fail=None):
        self.alerts_data, self.active, self.fail, self.calls = list(alerts), list(active), fail, []

    def alerts(self, since_seconds=None, active=False, until_seconds=None, timeout=None):
        self.calls.append((since_seconds, active))
        self.slices = getattr(self, "slices", []) + [(since_seconds, until_seconds, timeout)]
        if self.fail:
            raise self.fail
        return self.active if active else self.alerts_data


def collector(tmp_path, lapi, metrics_text=METRICS, **kw):
    c = cfg(tmp_path, **kw)
    state = State(c.state_path)
    store = Store(c.db_path)
    snap = Snapshot()

    def fetch(url):
        if isinstance(metrics_text, Exception):
            raise metrics_text
        return prom.parse(metrics_text)

    return Collector(c, lapi, store, state, snap, fetch_metrics=fetch), state, store, snap


def test_collector_backfills_then_reads_increments(tmp_path, monkeypatch):
    monkeypatch.setattr("homenet.collector.MAX_SLICES", 99)
    lapi = FakeLapi(alerts=[alert(1)], active=[alert(1, decision=BAN)])
    col, state, store, snap = collector(tmp_path, lapi, history_days=30)
    assert col.run(NOW) == ([], [])
    assert len(lapi.calls) == 31 and lapi.calls[-1] == (None, True)  # a day per request, then the active ones
    assert lapi.slices[0][0] > 30 * 86400 and lapi.slices[0][1] == 29 * 86400 and lapi.slices[0][2] > 30
    assert lapi.slices[-2][1] is None and "backfill_at" not in state["progress"]
    assert store.count() == 1
    view = snap.view()
    assert view["lapi"]["ok"] and len(view["decisions"]) == 1
    assert view["metrics"]["data"]["decisions"]["total"] == 19004

    col.run(NOW + 60)
    assert lapi.calls[31] == (60 + 3600, False)


def test_collector_backfill_is_capped_per_cycle_and_resumes(tmp_path, monkeypatch):
    monkeypatch.setattr("homenet.collector.MAX_SLICES", 2)
    lapi = FakeLapi(alerts=[alert(1)])
    col, state, store, snap = collector(tmp_path, lapi, history_days=5)
    col.run(NOW)
    assert len(lapi.calls) == 2 and state["progress"]["backfill_at"] == NOW - 3 * 86400
    assert "synced_at" not in state["progress"]  # not done: no active-decision read yet
    col.run(NOW + 1)
    col.run(NOW + 2)
    assert "backfill_at" not in state["progress"] and "synced_at" in state["progress"]
    assert len([c for c in lapi.calls if not c[1]]) == 6 and lapi.calls[-1] == (None, True)


def test_collector_backfill_resumes_after_a_failed_slice(tmp_path, monkeypatch):
    monkeypatch.setattr("homenet.collector.MAX_SLICES", 99)
    class Flaky(FakeLapi):
        def alerts(self, since_seconds=None, active=False, until_seconds=None, timeout=None):
            if not active and len(self.calls) == 3 and not getattr(self, "failed", 0):
                self.failed = 1
                self.calls.append("failed")
                raise LapiError("timeout")
            return super().alerts(since_seconds, active, until_seconds, timeout)
    lapi = Flaky(alerts=[alert(1)])
    col, state, store, snap = collector(tmp_path, lapi, history_days=10)
    col.run(NOW)
    assert not snap.view()["lapi"]["ok"] and state["progress"]["backfill_at"] == NOW - 7 * 86400
    assert "synced_at" not in state["progress"]
    lapi.calls.clear()
    col.run(NOW + 60)
    assert snap.view()["lapi"]["ok"] and "backfill_at" not in state["progress"]
    assert len([c for c in lapi.calls if not c[1]]) == 8  # the days left, not all ten again


def test_collector_reports_outage_after_grace_and_recovery_once(tmp_path):
    lapi = FakeLapi(fail=LapiError("login refused"))
    col, state, store, snap = collector(tmp_path, lapi, down_minutes=10)
    assert col.run(NOW) == ([], [])  # not yet: inside the grace period
    assert snap.view()["lapi"]["ok"] is False
    findings, cleared = col.run(NOW + 11 * 60)
    assert [f.key for f in findings] == ["crowdsec:lapi"] and "login refused" in findings[0].summary
    state.mark("notified", "crowdsec:lapi", NOW + 11 * 60)  # what the notifier does

    lapi.fail = None
    findings, cleared = col.run(NOW + 12 * 60)
    assert findings == [] and cleared == ["CrowdSec's Local API (http://lapi.invalid:8080) is reachable again"]
    assert col.run(NOW + 13 * 60) == ([], [])


def test_collector_metrics_outage(tmp_path):
    import requests
    col, state, store, snap = collector(tmp_path, FakeLapi(), metrics_text=requests.ConnectionError("refused"),
                                        down_minutes=0)
    findings, _ = col.run(NOW)
    assert [f.key for f in findings] == ["crowdsec:metrics"]
    assert snap.view()["metrics"]["ok"] is False


class FakeResponse:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data

    @property
    def ok(self):
        return self.status_code < 400

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FakeSession:
    def __init__(self, gets):
        self.headers, self.gets, self.logins, self.params = {}, list(gets), 0, []

    def post(self, url, json=None, timeout=None):
        assert url.endswith("/v1/watchers/login") and json["machine_id"] == "dash"
        self.logins += 1
        return FakeResponse(200, {"token": f"t{self.logins}"})

    def get(self, url, params=None, timeout=None, headers=None):
        self.params.append((params, headers))
        return self.gets.pop(0)


def test_lapi_logs_in_again_when_the_token_expires():
    session = FakeSession([FakeResponse(200, []), FakeResponse(401), FakeResponse(200, [{"id": 1}])])
    lapi = Lapi("http://lapi.invalid:8080/", "dash", "pw", session=session)
    assert lapi.alerts(since_seconds=3600) == []
    assert session.params[0][0] == {"include_capi": "false", "simulated": "true", "limit": "0", "since": "3600s"}

    assert session.params[0][1]["Authorization"] == "Bearer t1"
    assert lapi.alerts(active=True) == [{"id": 1}]
    assert session.logins == 2 and session.params[2][1]["Authorization"] == "Bearer t2"
    assert session.params[2][0]["has_active_decision"] == "true"
    assert len(session.headers["User-Agent"].split("/")) == 2  # LAPI's login rejects anything else


@pytest.fixture
def web(tmp_path):
    store = Store(str(tmp_path / "a.db"))
    store.upsert([alert(1, ago=60)], time.time())
    snap = Snapshot()
    snap.update(decisions=decision_rows([alert(1, decision=BAN)], time.time()))
    servers = []

    def start(password=""):
        server = serve(0, store, snap, password, 90 * 24, {"revision": "test"}, host="127.0.0.1")
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()


def get(url, auth=None):
    req = urllib.request.Request(url)
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.headers, resp.read()


def test_dashboard_serves_page_and_api(web):
    base = web()
    status, headers, body = get(base + "/")
    assert status == 200 and b"<title>Home Network Dashboard</title>" in body
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert get(base + "/app.js")[0] == 200 and get(base + "/app.css")[0] == 200
    data = json.loads(get(base + "/api/overview?hours=24")[2])
    assert data["summary"]["total"] == 1 and data["decisionsTotal"] == 1 and data["agent"]["revision"] == "test"
    listed = json.loads(get(base + "/api/alerts?hours=99999&q=203.0&limit=10&offset=0")[2])
    assert listed["alerts"][0]["id"] == 1 and listed["total"] == 1
    assert json.loads(get(base + "/api/alerts?offset=5")[2]) == {"alerts": [], "total": 1, "offset": 5}
    detail = json.loads(get(base + "/api/alert?uuid=u-1")[2])
    assert detail["detail"]["events"][0]["meta"][1] == ["uri", "/.env"]
    with pytest.raises(urllib.error.HTTPError) as err:
        get(base + "/api/alert?uuid=nope")
    assert err.value.code == 404
    world = json.loads(get(base + "/world.json")[2])
    assert len(world["land"]) > 100 and world["centroids"]["NL"] and world["centroids"]["SG"]
    assert json.loads(get(base + "/api/map?hours=24")[2])["points"][0]["blocked"] == 1
    live = json.loads(get(base + "/api/live")[2])
    assert live["cursor"] > 0 and live["events"][0]["category"] == "blocked"
    assert json.loads(get(base + f"/api/live?after={live['cursor']}")[2])["events"] == []
    assert json.loads(get(base + "/api/live?after=junk")[2])["cursor"] == live["cursor"]
    with pytest.raises(urllib.error.HTTPError) as err:
        get(base + "/nope")
    assert err.value.code == 404


def test_dashboard_basic_auth(web):
    base = web(password="s3cret")
    assert get(base + "/health")[0] == 200  # the container health check never needs the password
    with pytest.raises(urllib.error.HTTPError) as err:
        get(base + "/api/overview")
    assert err.value.code == 401 and "Basic" in err.value.headers["WWW-Authenticate"]
    with pytest.raises(urllib.error.HTTPError):
        get(base + "/", auth="admin:wrong")
    assert get(base + "/", auth="anyone:s3cret")[0] == 200


def test_config_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("CROWDSEC_LAPI_URL", "http://lapi.invalid:8080/")
    monkeypatch.setenv("CROWDSEC_PASSWORD", "pw")
    monkeypatch.setenv("STATE_PATH", str(tmp_path / "s" / "state.json"))
    c = Config.from_env()
    assert c.lapi_url == "http://lapi.invalid:8080" and c.machine_id == "crowdsec-dashboard"
    assert c.db_path == str(tmp_path / "s" / "alerts.db") and c.dashboard_port == 8080
    monkeypatch.delenv("CROWDSEC_PASSWORD")
    with pytest.raises(SystemExit):
        Config.from_env()


def test_discord_posts_are_sent_under_the_agents_own_name(monkeypatch):
    from homenet import notice

    posted = []
    monkeypatch.setattr(notice, "_post_webhook", lambda url, payload: posted.append(payload) or True)
    url = "https://discord.com/api/webhooks/" + "1/fake-TOKEN"  # split so secret scanners don't flag it
    assert notice.Outbox([url]).send(notice.Message("hi"))
    notice.Outbox([url], username="Someone else").send(notice.Message("hi"))
    assert [p["username"] for p in posted] == ["homenet", "Someone else"]
    assert posted[0]["avatar_url"].endswith("/png/crowdsec.png")


def test_undelivered_digest_is_retried(tmp_path):
    from homenet.findings import Finding
    from homenet.notify import Notifier
    st = State(str(tmp_path / "s.json"))
    n = Notifier([], 12, st)
    sent, ok = [], [False]
    n.outbox = type("O", (), {"send": lambda s, msg: sent.append(msg.markdown()) or ok[0]})()
    down = Finding("crowdsec:metrics", "metrics unreachable", "error")
    n.send([down], ["CrowdSec's Local API is reachable again."])  # the post fails
    assert st["notified"] == {}
    ok[0] = True
    n.send([down])  # the recovery isn't reported again by the collector, but it's still owed
    assert len(sent) == 2 and "reachable again" in sent[1] and "metrics unreachable" in sent[1]
    n.send([down])
    assert len(sent) == 2  # delivered: nothing is repeated


def test_lapi_alerts_can_stop_at_an_upper_bound_with_its_own_timeout():
    session = FakeSession([FakeResponse(200, [])])
    Lapi("http://lapi.invalid:8080/", "dash", "pw", session=session).alerts(since_seconds=7200, until_seconds=3600, timeout=99)
    assert session.params[0][0]["until"] == "3600s" and session.params[0][0]["since"] == "7200s"


def test_store_page_filters_and_pages_in_sql_without_reading_detail(tmp_path):
    store = Store(str(tmp_path / "p.db"))
    store.upsert([alert(n, ago=60 * n, ip=f"198.51.100.{n}", cn="NL" if n % 2 else "US") for n in range(1, 8)], NOW)
    page = store.page(24, "nl", limit=2, offset=1, now=NOW)
    assert page["total"] == 4 and [a["id"] for a in page["alerts"]] == [3, 5]
    assert store.page(24, "198.51.100.4", now=NOW)["total"] == 1
    assert store.page(24, "100%", now=NOW)["total"] == 0  # a literal, not a wildcard
    assert "detail" not in page["alerts"][0] and store.page(24, now=NOW, detail=True)["alerts"][0]["detail"]
    seen = []
    store.db.set_trace_callback(seen.append)
    store.summary(24, NOW)
    store.page(24, "nl", now=NOW)
    assert seen and not any("SELECT *" in s or "detail" in s.split("FROM")[0] for s in seen if s.startswith("SELECT"))
    assert store.db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_deploy_renders_every_setting_it_is_given():
    """Every variable/secret passed to the 'Render agent.env' step is written to agent.env, in every
    deploy workflow here: a setting added to the env block but not the loop is silently dropped."""
    import pathlib
    import re
    root = pathlib.Path(__file__).resolve().parent.parent
    for path in sorted(p for p in root.rglob("deploy.yml")
                       if p.parent.name == "workflows" and not {".venv", ".git"} & set(p.parts)):
        step = path.read_text(encoding="utf-8").split("- name: Render agent.env", 1)[1].split("- name:", 1)[0]
        env_block, run_block = step.split("run: |", 1)
        given = set(re.findall(r"^\s+([A-Z_]+): \$\{\{ (?:vars|secrets)\.", env_block, re.M))
        loop = re.search(r"for v in (.*?); do", run_block, re.S).group(1)
        written = set(re.findall(r"[A-Z_]+", loop))
        assert given - written == set(), f"{path.name}: never written to agent.env: {sorted(given - written)}"
