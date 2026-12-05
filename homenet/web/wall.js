"use strict";
// The wall: a live map for a screen on the wall, with the latest connections listed beside it. Each
// connection from the internet flies from where it came from to home and bursts on arrival, coloured
// by what happened to it; its row (time, source, place, decision, what and why, network, its last 24 h)
// appears as its arc launches. One row per source: a repeat updates its row and moves it to the top
// without flying again (the agent marks those fly: false). Polls /api/wall/live every 2 s and /api/wall/totals every minute; paced so a burst stays readable.
(async () => {
  const CATS = {
    ban: { label: "banned", decision: "BANNED", color: "#c46172" },
    waf: { label: "web firewall", decision: "WAF BLOCKED", color: "#c4904f" },
    fw: { label: "UniFi firewall", decision: "FW DROPPED", color: "#9d77b8" },
    ok: { label: "allowed in", decision: "ALLOWED IN", color: "#5ea7ab" },
  };
  const LIVE_MS = 2000, TOTALS_MS = 60000;
  const SPREAD_MS = 2000, PER_SECOND = 6, QUEUE_MAX = 12, ALIVE_MAX = 60, FEED_ROWS = 20;
  const STRENGTH = { ban: 0, waf: 1, fw: 2, ok: 3 }; // strongest first, as the agent ranks them
  const FLY_MS = 1500, BURST = 0.6; // an arc flies for FLY_MS, then bursts for BURST * FLY_MS
  const NO_HOME = [65, 12]; // centre-right of the map, until HOME_LAT / HOME_LON are set

  const canvas = document.getElementById("wall"), ctx = canvas.getContext("2d");
  const badge = document.getElementById("badge"), rows = document.getElementById("rows");
  const DPR = Math.min(2, window.devicePixelRatio || 1);

  let LAND = [];
  for (;;) { // the map outline; keep trying until the agent answers
    try {
      const w = await (await fetch("/world.json")).json();
      LAND = w.land.map((flat) => {
        const ring = []; let x = 0, y = 0;
        for (let i = 0; i < flat.length; i += 2) { x += flat[i]; y += flat[i + 1]; ring.push([x / 10, y / 10]); }
        return ring;
      });
      break;
    } catch (_) { badge.hidden = false; await new Promise((r) => setTimeout(r, LIVE_MS)); }
  }

  let W = 0, H = 0, u = 1, s = 1, ox = 0, oy = 0, barH = 44;
  const P = (lo, la) => [ox + (lo + 180) * s, oy + (80 - la) * s];
  const font = (px, weight = "") => `${weight} ${Math.round(px * u)}px ui-monospace,Consolas,monospace`;
  function fit() {
    W = canvas.clientWidth; H = canvas.clientHeight; // the map's side; the panel has the rest
    canvas.width = W * DPR; canvas.height = H * DPR; ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    u = Math.max(1, Math.min(W / 960, H / 720)); // text and boxes grow with the screen
    barH = 36 * u;
    document.documentElement.style.setProperty("--bar", `${barH}px`); // the panel's footer matches it
    const top = 30 * u, mh = H - barH - top;
    s = Math.min(W / 360, mh / 138); ox = (W - 360 * s) / 2; oy = top + (mh - 138 * s) / 2;
  }
  window.addEventListener("resize", fit); fit();

  // ---- state ----
  let cursor = null, home = null, attribution = "IP geolocation by DB-IP";
  let counts = { ban: 0, waf: 0, fw: 0, ok: 0 };
  const queue = [], arcs = [], released = [];
  let liveOk = true, totalsOk = true;
  const showBadge = () => { badge.hidden = liveOk && totalsOk; };

  const clock = (at) => new Date(at * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit", hour12: true });
  const hm = (at) => new Date(at * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", hour12: true });
  // "PL" -> the Polish flag: two regional indicator letters. Anything but a two-letter code gets none.
  const flag = (cc) => /^[A-Za-z]{2}$/.test(cc || "")
    ? String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1F1E6 + c.charCodeAt(0) - 65)) : "";
  const history = (e) => !(e.seen > 1) ? "first visit"
    : `${e.seen}× in 24 h` + (e.ports > 1 ? ` · ${e.ports} ports tried` : "") + ` · first ${hm(e.first)}`;
  const bySrc = new Map(); // source -> its row
  const span = (cls, text, title) => {
    const el = document.createElement("span");
    el.className = cls; el.textContent = text || ""; if (title) el.title = title;
    return el;
  };
  const line = (...parts) => { const d = document.createElement("div"); d.className = "line"; d.append(...parts); return d; };
  function toFeed(e, fresh = true) { // the source's row, moved to the top
    const cat = CATS[e.category] ? e.category : "fw";
    let li = bySrc.get(e.src);
    if (li && li.seq > e.seq) return; // a newer event already updated it
    const where = [e.city, e.cn && `${e.cn} ${flag(e.cn)}`.trim()].filter(Boolean).join(", ") || "unknown";
    const top = line(span("time", clock(e.at)), span("ip", e.src, e.src),
                     e.seen > 1 ? span("times", `×${e.seen}`) : span("times none", ""), span("where", where, where));
    const bottom = line(span("asn", e.asn || "network unknown", e.asn), span("hist", history(e)));
    if (!li) { li = document.createElement("li"); li.src = e.src; bySrc.set(e.src, li); }
    if (!li.cat || STRENGTH[cat] <= STRENGTH[li.cat]) { // a weaker repeat keeps the stronger decision shown
      li.cat = cat; li.className = `cat-${cat}`;
      const path = e.zones ? e.zones + (e.dest ? ` ${e.dest}` : "") : ""; // External → Internal 10.20.0.5:443
      li.decision = line(span("pill", CATS[cat].decision), span("detail", e.what, e.what),
                         span(path ? "route" : "route none", path, path), span("why", e.why, e.why));
    }
    li.seq = e.seq;
    li.replaceChildren(top, li.decision, bottom);
    if (fresh) { li.classList.remove("new"); void li.offsetWidth; li.classList.add("new"); } // restart the glow
    rows.prepend(li);
    while (rows.children.length > FEED_ROWS) { bySrc.delete(rows.lastElementChild.src); rows.lastElementChild.remove(); }
  }

  function trim(now) {
    if (document.hidden) { // nothing is drawn: keep only what's still due in the next moment
      while (queue.length && queue[0].due < now - SPREAD_MS) toFeed(queue.shift().e);
    }
    while (queue.length > QUEUE_MAX) { // a burst: the UniFi drops give way first
      const i = queue.findIndex((q) => q.e.category === "fw");
      if (i < 0) break;
      toFeed(queue.splice(i, 1)[0].e);
    }
  }

  function enqueue(events, now) {
    const step = SPREAD_MS / Math.max(1, events.length);
    events.forEach((e, i) => queue.push({ e, due: now + i * step }));
    trim(now);
  }

  function release(now) {
    while (released.length && now - released[0] > 1000) released.shift();
    while (queue.length && queue[0].due <= now && released.length < PER_SECOND && arcs.length < ALIVE_MAX) {
      const { e } = queue.shift();
      released.push(now);
      arcs.push({ e, t0: now });
      toFeed(e);
    }
  }

  // ---- polling ----
  async function getJSON(url) {
    const r = await fetch(url, { cache: "no-store" });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }

  async function pollLive() {
    try {
      const first = cursor === null;
      const data = await getJSON("/api/wall/live" + (first ? "" : `?after=${cursor}`));
      const restarted = !first && data.cursor < cursor; // the agent restarted: start again from its cursor
      cursor = data.cursor;
      if (first || restarted) data.events.forEach((e) => toFeed(e, false)); // a fresh start: list them, don't fly them
      else if (data.events.length) {
        data.events.filter((e) => e.fly === false).forEach((e) => toFeed(e)); // repeats: the row, no arc
        const flying = data.events.filter((e) => e.fly !== false);
        if (flying.length) enqueue(flying, performance.now());
      }
      liveOk = true;
    } catch (_) { liveOk = false; }
    showBadge();
    setTimeout(pollLive, LIVE_MS);
  }

  async function pollTotals() {
    try {
      const data = await getJSON("/api/wall/totals");
      counts = data.totals || counts;
      home = data.home && data.home.lat != null && data.home.lon != null ? [data.home.lon, data.home.lat] : null;
      attribution = data.attribution || attribution;
      totalsOk = true;
    } catch (_) { totalsOk = false; }
    showBadge();
    setTimeout(pollTotals, totalsOk ? TOTALS_MS : LIVE_MS); // failed: try again on the next tick
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    const now = performance.now(); // back on screen: skip the backlog, keep the last couple of seconds
    while (queue.length && queue[0].due < now - SPREAD_MS) toFeed(queue.shift().e);
  });

  (function reloadAtFour() { // a fresh page every night, so a long-running screen never drifts
    const now = new Date(), next = new Date(now);
    next.setHours(4, 0, 0, 0);
    if (next <= now) next.setDate(next.getDate() + 1);
    setTimeout(() => location.reload(), next - now);
  })();

  // ---- drawing ----
  const ARC_ALPHA = 0.7; // arcs, rings and bursts: muted, like the panel
  const glowDot = (x, y, r, c, blur = 5) => {
    ctx.fillStyle = c; ctx.shadowColor = c; ctx.shadowBlur = blur * u;
    ctx.beginPath(); ctx.arc(x, y, r * u, 0, 7); ctx.fill(); ctx.shadowBlur = 0;
  };
  const ring = (x, y, r, c, a, lw = 1.6) => {
    ctx.globalAlpha = Math.max(0, a); ctx.strokeStyle = c; ctx.lineWidth = lw * u;
    ctx.beginPath(); ctx.arc(x, y, r * u, 0, 7); ctx.stroke(); ctx.globalAlpha = 1;
  };

  function drawMap(now) {
    ctx.fillStyle = "#0c1424"; ctx.strokeStyle = "#1e3a5e"; ctx.lineWidth = 0.8;
    for (const pts of LAND) {
      ctx.beginPath();
      pts.forEach(([lo, la], i) => { const [x, y] = P(lo, la); i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
      ctx.fill(); ctx.stroke();
    }
    const [hx, hy] = P(...(home || NO_HOME));
    for (let i = arcs.length - 1; i >= 0; i--) {
      const { e, t0 } = arcs[i], t = (now - t0) / FLY_MS, c = CATS[e.category].color;
      if (t > 1 + BURST) { arcs.splice(i, 1); continue; }
      const [x0, y0] = P(e.lon, e.lat), dx = hx - x0, dy = hy - y0, d = Math.hypot(dx, dy) || 1;
      let nx = -dy / d, ny = dx / d; if (ny > 0) { nx = -nx; ny = -ny; } // always bow upwards
      const cx = (x0 + hx) / 2 + nx * d * 0.32, cy = (y0 + hy) / 2 + ny * d * 0.32;
      const B = (v) => [(1 - v) ** 2 * x0 + 2 * (1 - v) * v * cx + v * v * hx,
                        (1 - v) ** 2 * y0 + 2 * (1 - v) * v * cy + v * v * hy];
      const p = Math.min(1, t), fade = t > 1 ? Math.max(0, 1 + BURST - t) / BURST : 1;
      ctx.strokeStyle = c; ctx.lineWidth = 1.3 * u;
      for (let k = 0; k < 18; k++) { // the tail: fading segments behind the head
        const u0 = p - 0.35 * (1 - k / 18), u1 = p - 0.35 * (1 - (k + 1) / 18);
        if (u1 <= 0) continue;
        const [a1, b1] = B(Math.max(0, u0)), [a2, b2] = B(u1);
        ctx.globalAlpha = (k / 18) * fade * ARC_ALPHA;
        ctx.beginPath(); ctx.moveTo(a1, b1); ctx.lineTo(a2, b2); ctx.stroke();
      }
      ctx.globalAlpha = 1;
      if (t < 0.25) ring(x0, y0, 3 + t * 40, c, (1 - t * 4) * ARC_ALPHA, 1.2);
      if (t < 1) { const [px, py] = B(p); glowDot(px, py, 2, c); }
      else { const q = (t - 1) / BURST; ring(hx, hy, 6 + q * 26, c, (1 - q) * ARC_ALPHA, 1.4); }
    }
    ring(hx, hy, 9 + Math.sin(now / 300) * 1.5, "#5ea7ab", 0.5, 1.2); glowDot(hx, hy, 3, "#a9cfd1", 4);
    if (!home) {
      ctx.font = font(11); ctx.fillStyle = "#5d7092"; ctx.textAlign = "center"; ctx.textBaseline = "top";
      ctx.fillText("set HOME_LAT / HOME_LON", hx, hy + 16 * u); ctx.textAlign = "left";
    }
  }

  function header(now) {
    const y = 10 * u;
    ctx.font = font(11, "600"); ctx.textBaseline = "top"; ctx.textAlign = "left";
    ctx.fillStyle = "#8496b5"; ctx.fillText("HOME NETWORK", 14 * u, y);
    const x = 14 * u + ctx.measureText("HOME NETWORK ").width;
    ctx.fillStyle = now % 1200 < 700 ? "#c46172" : "#3a1820";
    ctx.beginPath(); ctx.arc(x + 3 * u, y + 6 * u, 3 * u, 0, 7); ctx.fill();
    ctx.fillStyle = "#b87582"; ctx.fillText("LIVE", x + 12 * u, y);
    ctx.fillStyle = "#53637f"; ctx.textAlign = "right";
    ctx.fillText(new Date().toLocaleTimeString([], { hour12: true }), W - 14 * u, y); ctx.textAlign = "left";
  }

  function totals() {
    const y = H - barH;
    ctx.fillStyle = "rgba(8,14,28,.85)"; ctx.fillRect(0, y, W, barH);
    ctx.fillStyle = "#14223a"; ctx.fillRect(0, y, W, 1); // the border the panel's list ends on
    ctx.font = font(11, "600"); ctx.textBaseline = "middle";
    const keys = Object.keys(CATS), cw = W / keys.length, my = y + barH / 2;
    keys.forEach((k, i) => {
      const x = i * cw + 16 * u, c = CATS[k].color, n = (counts[k] || 0).toLocaleString();
      ctx.globalAlpha = 0.7; ctx.fillStyle = c; // a quiet key dot, no glow
      ctx.beginPath(); ctx.arc(x, my, 4 * u, 0, 7); ctx.fill(); ctx.globalAlpha = 1;
      ctx.fillStyle = "#b9c6dc"; ctx.fillText(n, x + 11 * u, my);
      ctx.fillStyle = "#5f7193"; ctx.fillText(CATS[k].label, x + 11 * u + ctx.measureText(n + " ").width, my);
    });
    ctx.font = font(11); ctx.textAlign = "right"; ctx.textBaseline = "bottom";
    ctx.fillStyle = "#3d4d6a"; ctx.fillText("last 24 h", W - 10 * u, y - 4 * u);
    ctx.font = font(10); ctx.fillStyle = "#2c3a52"; ctx.fillText(attribution, W - 10 * u, y - 20 * u);
    ctx.textAlign = "left";
  }

  function frame(now) {
    if (!document.hidden) {
      release(now);
      ctx.fillStyle = "#04060c"; ctx.fillRect(0, 0, W, H);
      drawMap(now); header(now); totals();
    }
    requestAnimationFrame(frame);
  }

  pollLive(); pollTotals();
  requestAnimationFrame(frame);
})();
