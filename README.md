# home-network-dashboard

A small service that runs a local web dashboard for a home network: a live map of
incoming connections and blocked threats for a wall screen (`/wall`, see below), and an analytics
dashboard for a [CrowdSec](https://crowdsec.net) instance:
alerts over time, where attacks come from (countries, networks, IPs), which scenarios and AppSec
rules fire, what your sites are hit with, active bans, blocklist sizes, and whether every log source
is actually being parsed. It keeps its own alert history, so the dashboard can show 90 days even
though CrowdSec flushes its database sooner. It runs as a Docker container, deployed by GitHub
Actions from a self-hosted runner, like the other homelab agents.

Inspired by [crowdsec-web-ui](https://github.com/TheDuffman85/crowdsec-web-ui) (no code taken from
it). Unlike that project, this one is **read-only**. It never deletes alerts or adds decisions, and
it needs no admin account, database or build step: Python's standard library serves the page, and
the page is plain HTML, CSS and JavaScript with no CDN.

## What it shows

| Section | Source |
|---|---|
| Totals: alerts, source IPs, countries, active local bans, blocklisted IPs, AppSec blocks | alert history + metrics |
| Attack map: a heat map of where alerts came from, live pings as new ones arrive, and a feed of the latest | alert history |
| Alerts over time, AppSec (WAF) blocks vs scenario alerts | alert history |
| Top countries, scenarios, targeted hosts, autonomous systems, source IPs | alert history |
| Active decisions with country, network, scenario, origin and time left | Local API |
| Every active decision by origin (your CrowdSec, community blocklist, list subscriptions) | metrics |
| AppSec rule hits, requests inspected and blocked | metrics |
| Log sources: lines read, parsed and unparsed, flagged when **none** of a source's lines parse | metrics |
| API clients: requests per bouncer and machine | metrics |
| Searchable alert list (IP, country name or code, network, scenario, host or path), in pages of 25, 50 or 100 with Previous/Next at the top and bottom. Click an alert for its details: source and lookups (CrowdSec CTI, AbuseIPDB), timing and bucket, every decision with its origin and expiry, the request context, and its events (method, path, status, user agent, AppSec rule; the first 20) | alert history |

Pick 24 hours, 7, 30 or 90 days at the top; everything on the page follows. The page refreshes
every minute, and its light/dark theme follows the system unless you switch it.

### Attack map

The heat shows where the range's alerts came from, using the GeoIP city coordinates CrowdSec attaches
to each alert. An alert without coordinates is placed on its country's centroid, and its tooltip
says "country only". Each alert falls into one category, and the buttons above the map toggle them:

| Category | Meaning |
|---|---|
| **Banned** | the alert got a decision (usually a ban) |
| **Blocked** | AppSec (the WAF) blocked the request, without a ban |
| **Flagged** | a scenario detected it, but nothing was enforced (no decision, or simulation mode) |

The page asks the agent for new alerts every 10 seconds. Each one ripples on the map in its category's
colour and goes to the top of the feed, and the heat catches up. Alerts reach the agent once per
`POLL_SECONDS` sync (default 60; lower it, down to 15, for a livelier map). Live updates pause while
the tab is hidden. The outlines are [Natural Earth](https://www.naturalearthdata.com) 1:110m
countries (public domain), served from `web/world.json` like the rest of the page, so there is no
tile server or CDN.

A log source that reads lines but parses none means CrowdSec has no parser for that log type, or the
acquisition `labels.type` doesn't match the installed collection. Scenarios on that log then never
fire, and only AppSec protects you. The dashboard shows a banner when that happens.

## Wall map

`/wall` is a live map for a screen on the wall, with the latest connections listed beside it (a
browser in kiosk mode at 1920x1080 is the target). It needs no clicks; the dashboard's header links to it. Every connection from the
internet flies from where it came from to home and bursts on arrival, coloured by what happened:

| Colour | Means | Source |
|---|---|---|
| red | banned by CrowdSec | CrowdSec alerts with a decision |
| orange | blocked by the web firewall | CrowdSec AppSec blocks without a ban |
| purple | dropped by the UniFi firewall | the UDM's firewall syslog (`Block All Traffic` drops) |
| teal | allowed in | the UDM's firewall syslog (port forwards with logging on) |

The panel on the right lists the latest connections, newest first, one row per source, appearing as
its arc launches. Each row has three lines:

```
10:18:04 PM  203.0.113.76  ×14                                  Berngau, DE
[FW DROPPED]  tcp/23 telnet  External → Gateway    rule: Block All Traffic
AS24940 Hetzner Online           14× in 24 h · 6 ports tried · first 9:12 AM
```

- **Line 1:** the time (12-hour, the screen's own time zone), the source address, how many times it
  was seen in the last 24 hours, and its city, country code and flag.
- **Line 2:** the decision (banned, WAF blocked, FW dropped, allowed in), what was hit, the route and why:
  - a UniFi drop: the protocol and port, named when it's a well-known one, the zones
    (`External → Gateway`, or the internal zone and address for a drop to the LAN) and the firewall rule;
  - a port forward: the port, the zones and the internal address it was sent to
    (`External → Internal 10.20.0.5:443`) and the forward's name;
  - CrowdSec: the scenario in words, with the ban's length and event count, or the blocked path. No
    route: CrowdSec doesn't say which internal host it protected.

The UDM's log line doesn't carry a port forward's internal address, so the agent reads the port
forwards, networks and firewall zones from a UniFi MCP server (one offering `list_port_forwards`, `list_vlans`, `list_integration_networks` and `list_firewall_zones`)
every 10 minutes (`UNIFI_MCP_URL`; read-only tools only) and keeps the last good copy. Without it, drops
still show `External → Gateway` and forwards `External → port forward`.
- **Line 3:** the network (AS number and owner), and the source's last 24 hours: times seen, distinct
  ports tried and when it was first seen, or "first visit".

A source that's already listed doesn't get a second row: its row updates and moves to the top. The
history is kept in the agent's memory and starts over when it restarts. A page that has just opened
lists the latest 30 sources. The bar under the map counts each colour over the last 24 hours. One
source draws one arc per ten minutes, unless it's caught doing something worse (a purple arc can be
followed by a red one once CrowdSec's sync sees the same address). A
burst is paced: arcs launch at most six a second, the UniFi drops give way first when more than a
dozen are waiting, and at most 60 fly at once; every hit is still counted. The page shows
"reconnecting…" while the agent is unreachable, picks up where it left off, and reloads itself at
4 AM every night.

UniFi sources are placed with a local copy of [DB-IP](https://db-ip.com)'s free "IP to City Lite"
database, and their network comes from its "IP to ASN Lite" one (both CC BY 4.0; the wall credits
DB-IP under the map). The agent downloads them to the data volume on first start and refreshes them
every `GEOIP_REFRESH_DAYS` (30); no lookup leaves the agent. CrowdSec alerts keep CrowdSec's own
network and fall back to DB-IP's. An address
it can't place is counted but not drawn. Home is `HOME_LAT` / `HOME_LON`; town-level precision is
plenty. Until they're set, home sits centre-right with a note saying so.

The flags are [Twemoji](https://github.com/twitter/twemoji)'s (CC BY 4.0), in the "Twemoji Country
Flags" font from [country-flag-emoji-polyfill](https://github.com/talkjs/country-flag-emoji-polyfill)
(MIT; `homenet/web/flags-LICENSE.md`). Windows has no flag emoji, so the dashboard serves the font
itself (`/flags.woff2`, 78 KB); nothing is fetched from elsewhere.

## How it reads CrowdSec

- **Local API** (`CROWDSEC_LAPI_URL`): the agent logs in as a **machine** (watcher), the way
  `cscli` does, and only reads `GET /v1/alerts`. Every `POLL_SECONDS` it reads the alerts started
  since the last sync, plus an hour of overlap, and the alerts with active decisions. The first sync
  reads `HISTORY_DAYS`. Community blocklist (CAPI) and list alerts are left out: they hold tens of
  thousands of decisions, so they're counted from the metrics instead.
- **Prometheus metrics** (`CROWDSEC_METRICS_URL`, optional): blocklist sizes, AppSec counters,
  parser and acquisition counts, and API client requests. These counters start from zero when
  CrowdSec restarts.
- **History**: alerts are kept in SQLite (`alerts.db` next to the state file) for
  `RETENTION_DAYS`.

### CrowdSec setup (once)

1. **Register the agent as a machine** on the CrowdSec host:
   ```bash
   docker exec crowdsec cscli machines add crowdsec-dashboard --password '<long random string>' -f /dev/null
   ```
   Keep `-f /dev/null`: without it, `cscli` overwrites CrowdSec's own `local_api_credentials.yaml`.
   The password goes into the `CROWDSEC_PASSWORD` secret.
2. **Publish the Local API** so the agent can reach it: the container's **port 8080** (the
   `api.server.listen_uri` port) must be mapped to a host port. With Docker's bridge network,
   `-p 8080:8080`.
3. **Optional, metrics:** in CrowdSec's `config.yaml`, set `prometheus.enabled: true` and
   `level: full`, and publish port 6060.

The agent never needs `api.server.trusted_ips`: that only matters for deleting alerts.

### UniFi setup (once)

The UniFi side of the wall comes from the UDM's syslog; without `SYSLOG_ALLOW` the listener is off
and the wall shows CrowdSec only. Checked with UniFi Network 11.1:

1. **Activity-log forwarding to a SIEM server** (UniFi Network settings): forward to the
   Docker host's address and `SYSLOG_HOST_PORT` (UDP). Under devices, select the **gateway** (APs
   and switches are harmless: the agent only accepts `SYSLOG_ALLOW`), and make sure **Firewall
   Default Policy** is in the list of what's sent. Without the gateway selected, that option doesn't
   appear and no firewall lines arrive.
2. **Zone-based firewall:** turn on the **Syslog** switch on the
   predefined `Block All Traffic` policies for External → Gateway and External → Internal. Flow
   logging alone sends nothing. Then turn on logging on each port forward that should show as
   "allowed in" (the reverse proxy's, say; torrent or VPN forwards would flood the map).

`SYSLOG_ALLOW` is the address the UDM's syslog arrives from: its address on the Docker host's network.

## Notifications

When the Local API or the metrics endpoint has failed for `DOWN_MINUTES`, the agent sends one message
to `NOTIFY_URLS`, repeated every `RENOTIFY_HOURS` while it lasts, and a "reachable again" message
when it recovers. Discord webhooks get embeds, and the sender is shown as `homenet`. The
dashboard keeps showing the stored history while CrowdSec is down.

## Deployment

Every push to `main` runs the tests. The deploy job then sends the build context (the generated
`Dockerfile` and `.dockerignore`, `requirements.txt` and the package) and a rendered `agent.env` to
a Docker host. There, the root-owned `agent-deploy` builds the image and replaces the container,
and rolls back if the new one doesn't stay up. Each build pulls the newest base image and runs
`apt-get full-upgrade`, so every deployed image is fully patched. State and alert history live in
the `homenet-dashboard-data` volume.

| Variable | Expected value |
|---|---|
| `AGENT_HOST` | Address of the Docker host. |
| `PRIORITY` | `high` (default) or `low`. Picks the deploying runner (`[self-hosted, proxmox]` or `[self-hosted, low-priority]`) and sets the container label `homelab.priority`. |
| `DASHBOARD_HOST_PORT` | Host port for the dashboard, e.g. `8780`. The container listens on `DASHBOARD_PORT` (8080). |
| `BUS_HOST_PORT` | Optional. Host port for the agent bus when several agents share a host. The container still listens on `AGENT_BUS_PORT`. |
| `SYSLOG_HOST_PORT` | Optional. Host UDP port for the UDM's syslog, e.g. `5514`, published as `/udp`. The container listens on `SYSLOG_PORT` (5514). |

To prepare a Docker host, run `deploy/docker-host.sh` from the dockerfile-agent repository. It
installs `agent-deploy`, creates the `deploy` user, allows only the given runners in, and turns
on unattended security upgrades. The LXC deployment (`deploy/provision.sh`, systemd unit in
`deploy/lxc/homenet-dashboard-install`) still works as an alternative and is what dockerfile-agent
generates the Dockerfile from.

### Self-hosted runners and public repositories

GitHub advises against attaching self-hosted runners to public repositories, because a pull
request from a fork could run code on your hardware. This workflow runs tests on GitHub-hosted
runners and never runs the deploy job for pull requests, but to be safe:

- Deploy from a **private** copy of this repository, or
- If you keep it public, set Settings → Actions → General → "Fork pull request workflows" to
  require approval for all outside collaborators, and never add the `self-hosted` label to a job
  that runs on `pull_request`.

## Secrets and variables (required before the first deploy)

This repository contains **no secrets**. Add them yourself under **GitHub → Settings → Secrets and
variables → Actions** before the first deploy. The deploy job stops with a clear error if a
required value is missing. Every setting is also documented in `.env.example`.

### Secrets

| Secret | Required | Expected value |
|---|---|---|
| `CROWDSEC_PASSWORD` | **yes** | The password of the machine registered with `cscli machines add` (see CrowdSec setup), e.g. a 40-character random string. |
| `DASHBOARD_PASSWORD` | optional | Turns on basic auth for the dashboard (any user name, this password). Unset: anyone who can reach the port can view it. |
| `NOTIFY_URLS` | recommended | One or more [Apprise](https://github.com/caronc/apprise/wiki) URLs, comma separated, e.g. `discord://<webhook_id>/<webhook_token>`, `ntfy://ntfy.sh/<topic>`. Without it, outages only go to the agent's log. |
| `AGENT_BUS_TOKEN` | optional | Enables the agent bus (below). A long random string. |

### Variables

| Variable | Required | Expected value |
|---|---|---|
| `AGENT_HOST` | **yes** | IP or hostname of the Docker host. The deploy job is skipped until it exists. |
| `CROWDSEC_LAPI_URL` | **yes** | CrowdSec's Local API as reachable **from the agent**, e.g. `http://192.168.1.10:8080`. |
| `CROWDSEC_METRICS_URL` | recommended | CrowdSec's Prometheus endpoint, e.g. `http://192.168.1.10:6060/metrics`. |
| `CROWDSEC_MACHINE_ID` | optional | The machine name, default `crowdsec-dashboard`. |
| `DASHBOARD_HOST_PORT` | recommended | Host port for the dashboard (see Deployment). Without it, the dashboard isn't published. |
| `SYSLOG_ALLOW` | for the wall | The UDM's address as the agent sees it. Empty: the UniFi listener is off. Comma-separated for more than one. |
| `SYSLOG_HOST_PORT` | for the wall | Host UDP port the UDM sends to (see Deployment). |
| `HOME_LAT`, `HOME_LON` | for the wall | Where home is on the wall map, e.g. `40.7` / `-74.0`. Town-level is plenty. |
| `UNIFI_MCP_URL`, `UNIFI_MCP_TOKEN` (secret), `UNIFI_SITE` | optional | A UniFi MCP server for the wall's zones and port-forward targets, its bearer token, and the site (`default`). Empty URL: routes come from the log line alone. |
| `SYSLOG_PORT`, `GEOIP_REFRESH_DAYS` | optional | The listener's port in the container (5514) and how often the GeoIP database is refreshed (30 days). |
| `POLL_SECONDS`, `HISTORY_DAYS`, `RETENTION_DAYS`, `DOWN_MINUTES`, `RENOTIFY_HOURS`, `DASHBOARD_PORT` | optional | Overrides; see `.env.example` for defaults (60 s, 30 days, 90 days, 10 min, 12 h, 8080). |

Changing a variable or secret takes effect on the next deploy: re-run the workflow
(Actions → test-and-deploy → Run workflow).

### Operating

```bash
docker logs -f homenet-dashboard                                     # live log, on the Docker host
docker exec homenet-dashboard cat /opt/homenet-dashboard/app/REVISION   # deployed commit
```

Uptime Kuma: nothing to set up here. The Proxmox janitor's monitor sync gives every agent container
a "Docker Container" monitor within one sync of its first deploy, with the same settings as the
other agents.

The container has a Docker health check (`python -m homenet.health`): it turns `unhealthy`
when a sync is more than 5 minutes overdue, or when the dashboard or the agent bus stops answering
`/health`. CrowdSec being down doesn't make the container unhealthy, because the dashboard still
serves the stored history; that's what the notification is for.
`docker inspect --format '{{json .State.Health}}' homenet-dashboard` shows why.

## Agent bus (MCP for an assistant such as Hermes Agent)

Optional. When `AGENT_BUS_TOKEN` is set, the agent serves read-only tools at
`http://<agent>:8765/mcp` (Streamable HTTP MCP, bearer token), so an assistant you chat with can
answer questions like "what attacked us today?" with live data:

| Tool | Returns |
|---|---|
| `crowdsec_summary` | Totals, timeline and top lists for the last `hours`, plus decisions by origin and AppSec counters |
| `crowdsec_alerts` | Recent alerts, optionally filtered by IP, scenario, country, network, host or path, each with its details (timing, bucket, decisions, request context and the first `events` events, default 3). `total` counts the matches and `offset` pages through them. `uuid` returns one alert with all 20 stored events; `details: false` gives the plain list |
| `crowdsec_decisions` | Active local bans |
| `crowdsec_sources` | Log sources with parse counts, bouncer and machine requests |
| `agent_status`, `agent_run_check` | The agent's own state; `agent_run_check` syncs now |

There are no destructive tools, so no approval channel is needed. Example Hermes
`~/.hermes/config.yaml` entry (token kept in `~/.hermes/.env`):

```yaml
mcp_servers:
  crowdsec:
    url: "http://192.168.1.21:8765/mcp"
    headers:
      Authorization: "Bearer ${AGENT_BUS_TOKEN}"
    timeout: 180
```

## Develop

```bash
pip install -r requirements.txt pytest
pytest -q
# with CROWDSEC_LAPI_URL / CROWDSEC_PASSWORD / STATE_PATH exported (and DASHBOARD_PORT if 8080 is taken):
python -m homenet        # then open http://localhost:8080
```
