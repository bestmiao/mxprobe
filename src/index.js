import { AGENT_PY, INSTALL_SH } from "./agent-src.js";

const enc = new TextEncoder();
async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(msg));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function timingSafe(a, b) {
  if (a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function authed(req, env) {
  const m = (req.headers.get("cookie") || "").match(/mxprobe_auth=([a-f0-9]+)/);
  if (!m) return false;
  return timingSafe(m[1], await hmac(env.SITE_PASSWORD, "mxprobe-login"));
}
function agentAuthed(req, env) {
  return timingSafe(req.headers.get("authorization") || "", "Bearer " + env.AGENT_TOKEN);
}
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json" } });
const num = v => Math.max(0, Number(v) || 0);
const clamp = (v, lo, hi, d) => { const n = Number(v); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };
function sanitizeLimit(b) {
  b = b && typeof b === "object" ? b : {};
  return {
    enabled: !!b.enabled,
    gb: clamp(b.gb, 0.1, 100000, 180),
    mode: ["both", "max", "tx"].includes(b.mode) ? b.mode : "both",
    resetDay: Math.round(clamp(b.resetDay, 1, 28, 1)),
    warn: ["80", "90", "80,90"].includes(b.warn) ? b.warn : "80,90",
    action: ["remind", "throttle", "shutdown"].includes(b.action) ? b.action : "remind",
    throttleMbps: Math.round(clamp(b.throttleMbps, 1, 10000, 10)),
  };
}
const DEFAULT_INTERVAL = 60; // quota: 6 hosts x 5s alone busts 100k/day
function sanitizeProbeCfg(b) {
  // Per-server panel toggles; null = auto (ping/route on, all hosts).
  // Full report is always 60s (quota): realtime speed streams over
  // the watch WebSocket while the panel is open, so a 5s/20s report
  // interval is neither needed nor offered. Any stored 5/20 from
  // before is dropped back to 60 here.
  b = b && typeof b === "object" ? b : {};
  const t = v => v === true ? true : v === false ? false : null;
  return {
    ping: t(b.ping), route: t(b.route), traffic: t(b.traffic),
    interval: null,
  };
}
function sanitizePing(b) {
  const out = {};
  if (!b || typeof b !== "object") return out;
  for (const k of ["ct", "cu", "cm"]) {
    const e = b[k]; if (!e || typeof e !== "object") continue;
    out[k] = {};
    for (const v of ["v4", "v6"]) {
      const x = e[v]; if (!x || typeof x !== "object") continue;
      out[k][v] = {
        ms: x.ms == null ? null : Math.round(clamp(x.ms, 0, 10000, 0)),
        loss: Math.round(clamp(x.loss, 0, 100, 100)),
        // 禁ping fallback method: tcp/dns measured the same target.
        via: ["icmp", "tcp", "dns", "udp"].includes(x.via) ? x.via : undefined,
      };
    }
  }
  out.at = num(b.at);
  return out;
}
const ROUTE_KINDS = ["gia", "cu9929", "cmin2", "cmi", "cngt", "cn2mix", "intl", "normal", "unknown"];
function sanitizeRouteOne(b) {
  if (!b || typeof b !== "object") return null;
  const out = {
    label: String(b.label || "线路未知").slice(0, 24),
    kind: ROUTE_KINDS.includes(b.kind) ? b.kind : "unknown",
    asn: Math.round(clamp(b.asn, 0, 4294967295, 0)),
  };
  return out;
}
// Forced classification, no unknown (user rule): 电信 163/GIA,
// 联通 4837/9929, 移动 CMI/CMIN2. Old agents' unknown/GT/混合/国际/普通
// labels map onto the binary badge; premium evidence wins.
function forceRoute(key, e) {
  if (!e) return null;
  const L = e.label || "", A = e.asn || 0;
  if (key === "ct") return /GIA/.test(L)
    ? { label: "电信 CN2 GIA", kind: "gia", asn: 4809 }
    : { label: "电信 163", kind: "normal", asn: 4134 };
  if (key === "cu") return /9929|混合/.test(L) || A === 9929
    ? { label: "联通 9929", kind: "cu9929", asn: 9929 }
    : { label: "联通 4837", kind: "normal", asn: 4837 };
  return /CMIN2/.test(L) || A === 58807
    ? { label: "移动 CMIN2", kind: "cmin2", asn: 58807 }
    : { label: "移动 CMI", kind: "cmi", asn: 58453 };
}
function sanitizeRoute(b) {
  if (!b || typeof b !== "object") return {};
  // Per-carrier only; top-level label/kind kept for old agents' single badge.
  const raw = b.label ? sanitizeRouteOne(b) : null;
  const one = raw ? forceRoute(
    raw.label.startsWith("联通") ? "cu" : raw.label.startsWith("移动") ? "cm" : "ct", raw) : null;
  const ct = forceRoute("ct", sanitizeRouteOne(b.ct));
  const cu = forceRoute("cu", sanitizeRouteOne(b.cu));
  const cm = forceRoute("cm", sanitizeRouteOne(b.cm));
  if (!one && !ct && !cu && !cm) return {};
  return { ...(one || {}), ct, cu, cm, at: num(b.at) };
}
const hasRoute = b => { const r = sanitizeRoute(b); return !!(r.ct || r.cu || r.cm || r.label); };
const sanitizeStack = v => ["dual", "v4", "v6only"].includes(v) ? v : "";
function inferStack(ping) {
  // Old agents: only-v6 ping means no native IPv4 was probed.
  let v4 = false, v6 = false;
  for (const k of ["ct", "cu", "cm"]) {
    if (ping && ping[k] && ping[k].v4) v4 = true;
    if (ping && ping[k] && ping[k].v6) v6 = true;
  }
  return v4 && v6 ? "dual" : v6 ? "v6only" : v4 ? "v4" : "";
}
const validExpiry = v => /^\d{4}-\d{2}-\d{2}$/.test(String(v || "")) ? String(v) : "";
// Visitor info from Cloudflare's own request data (cf object + headers),
// piggybacked on /api/state so it costs no extra requests/quota.
function visitorInfo(req) {
  const cf = req.cf || {};
  const ip = String(req.headers.get("cf-connecting-ip") || "").slice(0, 64);
  const org = String(cf.asOrganization || "").slice(0, 128);
  const isp = /unicom/i.test(org) ? "联通" : /telecom|chinanet/i.test(org) ? "电信"
    : /mobile|cmcc/i.test(org) ? "移动" : org;
  return {
    ip,
    version: ip.includes(":") ? "IPv6" : ip ? "IPv4" : "",
    country: String(cf.country || req.headers.get("cf-ipcountry") || "").slice(0, 8),
    region: String(cf.region || "").slice(0, 64),
    city: String(cf.city || "").slice(0, 64),
    isp,
  };
}
function limitDirective(s) {
  const limit = sanitizeLimit(s.limit);
  const rx = s.periodRx ?? s.monthRx ?? 0, tx = s.periodTx ?? s.monthTx ?? 0;
  const used = limit.mode === "max" ? Math.max(rx, tx) : limit.mode === "tx" ? tx : rx + tx;
  const limitBytes = limit.gb * 1024 ** 3;
  return { ...limit, used, limitBytes, over: limit.enabled && used >= limitBytes };
}
// Traffic-threshold email reminder (20261228-3): the warn thresholds
// (80/90) plus 100 (over) each email ONCE per billing period; the
// sent set lives on the server record and re-arms when the period
// rolls over or usage drops back below the lowest threshold. Mail
// goes through the Cloudflare send_email binding to the admin-set
// address (must be a verified destination in the CF account, and
// the sender domain must have Email Routing/Sending onboarded);
// no address / no binding = silently skipped, nothing marked sent,
// so configuring it later still alerts for the current period.
const validEmail = v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v || "").trim())
  ? String(v).trim().slice(0, 254) : "";
function sanitizeAlertState(b) {
  b = b && typeof b === "object" ? b : {};
  return {
    periodStart: String(b.periodStart || "").slice(0, 10),
    sent: Array.isArray(b.sent) ? b.sent.filter(x => [80, 90, 100].includes(x)) : [],
    lastTry: num(b.lastTry),
    error: String(b.error || "").slice(0, 200),
  };
}
const fmtGB = bytes => (bytes / 1024 ** 3).toFixed(2) + " GB";
async function sendAlertMail(env, to, subject, text) {
  if (!env || !env.EMAIL || !validEmail(to)) return false;
  await env.EMAIL.send({
    to,
    from: { email: validEmail(env.ALERT_FROM) || "probe@isme.dpdns.org", name: "MX 探针" },
    subject: String(subject).replace(/[\r\n]+/g, " ").slice(0, 200),
    text,
  });
  return true;
}
// Returns the (possibly updated) alertState for this report.
async function checkTrafficAlert(env, srv, alertEmail) {
  const st = sanitizeAlertState(srv.alertState);
  const d = limitDirective(srv);
  if (!d.enabled) return st;
  if (st.periodStart !== srv.periodStart) { st.periodStart = srv.periodStart; st.sent = []; }
  const pct = d.limitBytes > 0 ? d.used / d.limitBytes * 100 : 0;
  if (pct < 80) { st.sent = []; return st; }
  const thresholds = [...d.warn.split(",").map(Number), 100];
  const crossed = thresholds.filter(t => pct >= t && !st.sent.includes(t));
  if (!crossed.length || !validEmail(alertEmail) || !env || !env.EMAIL) return st;
  // A failing send (unverified destination etc.) retries at most hourly.
  if (Date.now() - st.lastTry < 3600e3) return st;
  const top = Math.max(...crossed);
  const modeText = d.mode === "max" ? "单向取大" : d.mode === "tx" ? "只算上传" : "双向合计";
  const subject = top >= 100
    ? `MX 探针：${srv.name} 流量已超限`
    : `MX 探针：${srv.name} 流量已用 ${top}%`;
  const text = [
    `服务器：${srv.name}`,
    `本期流量（${modeText}）：${fmtGB(d.used)} / ${d.gb} GB（${pct.toFixed(1)}%）`,
    `提醒阈值：${top}%${top >= 100 ? "，已超限" : ""}`,
    `重置日：每月 ${d.resetDay} 日`,
    `面板：https://pb.isme.dpdns.org/`,
  ].join("\n");
  try {
    await sendAlertMail(env, alertEmail, subject, text);
    st.sent = [...new Set([...st.sent, ...crossed])];
    st.error = ""; st.lastTry = 0;
  } catch (e) {
    st.lastTry = Date.now();
    st.error = String((e && e.message) || e).slice(0, 200);
  }
  return st;
}

// Daily aggregate (Asia/Shanghai): today traffic + peak aggregate rates,
// accumulated in the Durable Object from report deltas so no agent rerun
// is needed. The first day after deploy is partial (starts at deploy).
function shanghaiDate(ts = Date.now()) {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Shanghai",
    year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date(ts));
}
function sanitizeDaily(b) {
  const date = shanghaiDate();
  if (!b || b.date !== date) return { date, rx: 0, tx: 0, peakRx: 0, peakTx: 0 };
  return { date, rx: num(b.rx), tx: num(b.tx), peakRx: num(b.peakRx), peakTx: num(b.peakTx) };
}

export class Store {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    // Idle agent keepalive answered without waking the DO (quota).
    try {
      state.setWebSocketAutoResponse(
        new WebSocketRequestResponsePair("ping", "pong"));
    } catch (e) { /* older runtime: ping wakes us, still correct */ }
  }
  // Watch mode: agents stream rates every 2s ONLY while a panel page
  // is connected. Socket frames are not Workers requests and rate
  // frames are broadcast from memory -- never storage.put -- so
  // realtime speed burns neither request nor rows_written quota.
  sockets(tag) {
    try { return this.state.getWebSockets(tag); } catch (e) { return []; }
  }
  viewers() { return this.sockets("viewer").filter(w => w.readyState === 1); }
  agents() { return this.sockets("agent").filter(w => w.readyState === 1); }
  tellAgents(on) {
    const m = JSON.stringify({ type: "watch", on });
    for (const w of this.agents()) { try { w.send(m); } catch (e) {} }
  }
  broadcast(make) {
    for (const w of this.viewers()) {
      let att = {};
      try { att = w.deserializeAttachment() || {}; } catch (e) {}
      try { w.send(JSON.stringify(make(!!att.admin))); } catch (e) {}
    }
  }
  async acceptLive(req, role) {
    if (req.headers.get("Upgrade") !== "websocket")
      return new Response("expected websocket", { status: 426 });
    const pair = new WebSocketPair();
    const [client, server] = [pair[0], pair[1]];
    const id = String(req.headers.get("x-agent-id") || "").slice(0, 64);
    if (role === "agent") {
      if (!id) return new Response("bad agent", { status: 400 });
      // One socket per agent: a reconnect replaces the stale one.
      for (const w of this.agents()) {
        let att = {};
        try { att = w.deserializeAttachment() || {}; } catch (e) {}
        if (att.id === id) { try { w.close(1000, "replaced"); } catch (e) {} }
      }
    }
    this.state.acceptWebSocket(server, [role]);
    server.serializeAttachment(role === "agent"
      ? { role, id }
      : { role, admin: this.env ? await authed(req, this.env) : false });
    if (role === "viewer") this.tellAgents(true);
    else if (this.viewers().length)
      try { server.send(JSON.stringify({ type: "watch", on: true })); } catch (e) {}
    return new Response(null, { status: 101, webSocket: client });
  }
  webSocketMessage(ws, msg) {
    let att = {};
    try { att = ws.deserializeAttachment() || {}; } catch (e) {}
    if (att.role !== "agent" || typeof msg !== "string") return;
    let d;
    try { d = JSON.parse(msg); } catch (e) { return; }
    if (!d || d.type !== "rate" || String(d.id || "") !== att.id) return;
    const rate = {
      type: "rate", id: att.id,
      rxRate: num(d.rxRate), txRate: num(d.txRate),
      cpu: Math.min(100, num(d.cpu)), memUsed: num(d.memUsed),
      at: Date.now(),
    };
    this.broadcast(() => rate);
  }
  webSocketClose(ws) {
    let att = {};
    try { att = ws.deserializeAttachment() || {}; } catch (e) {}
    if (att.role === "viewer" &&
        !this.viewers().some(w => w !== ws))
      this.tellAgents(false);
  }
  webSocketError(ws) { this.webSocketClose(ws); }
  async fetch(req) {
    const url = new URL(req.url);
    const get = async (k, d) => (await this.state.storage.get(k)) ?? d;
    if (url.pathname === "/api/live") return this.acceptLive(req, "viewer");
    if (url.pathname === "/api/agent-live") return this.acceptLive(req, "agent");
    if (url.pathname === "/servers" && req.method === "GET") {
      const servers = await get("servers", {});
      return json({ servers: Object.values(servers).sort((a, b) => String(a.name).localeCompare(String(b.name), "zh")),
        dailyStats: sanitizeDaily(await get("dailyStats", null)),
        alertEmail: validEmail(await get("alertEmail", "")) });
    }
    if (url.pathname === "/report" && req.method === "POST") {
      const b = await req.json();
      const id = String(b.agentId || "").slice(0, 64);
      if (!id) return json({ error: "bad report" }, 400);
      const servers = await get("servers", {});
      const old = servers[id] || {};
      // Panel toggles win over agent-reported state; null = auto
      // (on + 60s default, sent in the response so existing agents
      // switch on their next report -- no per-server setting, no
      // rerun). Off clears stale latency/route immediately.
      const probeCfg = sanitizeProbeCfg(old.probeCfg);
      const pingEnabled = probeCfg.ping ?? (b.pingEnabled ?? b.threeNet) !== false;
      const routeEnabled = probeCfg.route ?? (b.routeEnabled ?? b.threeNet) !== false;
      const trafficStats = probeCfg.traffic ?? b.trafficStats !== false;
      const threeNet = pingEnabled || routeEnabled;
      let ping = !pingEnabled ? {} : b.ping && Object.keys(sanitizePing(b.ping)).length > 1 ? sanitizePing(b.ping) : (old.ping || {});
      const ipStack = sanitizeStack(b.ipStack) || old.ipStack || inferStack(ping);
      // Latency/loss is the same three-carrier target set on every
      // host, reported in the v4 slot (v6-only hosts probe it via
      // their IPv4 egress / NAT64). Old agents reported carrier v6
      // anycast latency in the v6 slot -- nearest-node, not the same
      // target -- so drop it instead of displaying it.
      ping = JSON.parse(JSON.stringify(ping));
      for (const k of ["ct", "cu", "cm"]) if (ping[k]) delete ping[k].v6;
      servers[id] = {
        id,
        name: old.customName || String(b.name || b.host || id).slice(0, 64),
        customName: old.customName || "",
        host: String(b.host || "").slice(0, 128),
        os: String(b.os || "").slice(0, 128),
        ip: String(b.ip || old.ip || "").slice(0, 64),
        region: String(b.region || old.region || "").slice(0, 64),
        city: String(b.city || old.city || "").slice(0, 64),
        lat: b.lat == null || !Number.isFinite(Number(b.lat)) ? (old.lat ?? null) : clamp(b.lat, -90, 90, 0),
        lon: b.lon == null || !Number.isFinite(Number(b.lon)) ? (old.lon ?? null) : clamp(b.lon, -180, 180, 0),
        cpu: Math.min(100, num(b.cpu)),
        cpuCores: num(b.cpuCores),
        load: Array.isArray(b.load) ? b.load.slice(0, 3).map(num) : [],
        memTotal: num(b.memTotal), memUsed: num(b.memUsed),
        diskTotal: num(b.diskTotal), diskUsed: num(b.diskUsed),
        rxRate: num(b.rxRate), txRate: num(b.txRate),
        monthRx: num(b.monthRx), monthTx: num(b.monthTx),
        periodRx: b.periodRx == null ? num(b.monthRx) : num(b.periodRx),
        periodTx: b.periodTx == null ? num(b.monthTx) : num(b.periodTx),
        periodStart: String(b.periodStart || "").slice(0, 10),
        limit: old.limit ? sanitizeLimit(old.limit) : sanitizeLimit(null),
        limitState: {
          throttled: !!(b.limitState && b.limitState.throttled),
          error: String((b.limitState && b.limitState.error) || "").slice(0, 200),
        },
        alertState: sanitizeAlertState(old.alertState),
        uptime: num(b.uptime),
        agentVer: String(b.agentVer || old.agentVer || "").slice(0, 32),
        reportInterval: probeCfg.interval ?? Math.max(DEFAULT_INTERVAL, Math.round(clamp(b.reportInterval ?? old.reportInterval, 5, 3600, DEFAULT_INTERVAL))),
        ipStack,
        ping,
        threeNet,
        probeCfg, pingEnabled, routeEnabled, trafficStats,
        // v6only: keep only route the agent just measured over IPv6;
        // never resurrect a stale shared-NAT v4 route.
        route: !routeEnabled ? {} : ipStack === "v6only"
          ? (b.route && hasRoute(b.route) ? sanitizeRoute(b.route) : {})
          : (b.route && hasRoute(b.route) ? sanitizeRoute(b.route) : (old.route || {})),
        expiry: validExpiry(old.expiry),
        at: Date.now(),
      };
      const daily = sanitizeDaily(await get("dailyStats", null));
      // Count only same-day deltas from a traffic-enabled previous report:
      // overnight/month-reset jumps and traffic-off periods are not today.
      if (trafficStats && old.trafficStats !== false && old.at &&
          shanghaiDate(old.at) === daily.date) {
        daily.rx += Math.max(0, num(b.monthRx) - num(old.monthRx));
        daily.tx += Math.max(0, num(b.monthTx) - num(old.monthTx));
      }
      const keep = Object.entries(servers).sort((a, b2) => b2[1].at - a[1].at).slice(0, 50);
      const kept = Object.fromEntries(keep);
      const nowMs = Date.now();
      const fresh = Object.values(kept).filter(x => x.trafficStats !== false &&
        nowMs - x.at < Math.max(20000, ((x.reportInterval || 5) * 2 + 10) * 1000));
      daily.peakRx = Math.max(daily.peakRx, fresh.reduce((a, x) => a + num(x.rxRate), 0));
      daily.peakTx = Math.max(daily.peakTx, fresh.reduce((a, x) => a + num(x.txRate), 0));
      // Threshold email: once per threshold per period (see above).
      if (kept[id]) kept[id].alertState = await checkTrafficAlert(
        this.env, kept[id], validEmail(await get("alertEmail", "")));
      await this.state.storage.put({ servers: kept, dailyStats: daily });
      if (this.viewers().length) {
        const freshSrv = servers[id];
        this.broadcast(admin => {
          const srv = { ...freshSrv };
          if (!admin) { delete srv.ip; delete srv.alertState; }
          return { type: "server", server: srv, dailyStats: daily };
        });
      }
      return json({ ok: true, limit: limitDirective(servers[id]),
        probe: { ...probeCfg, interval: probeCfg.interval ?? DEFAULT_INTERVAL } });
    }
    if (url.pathname === "/servers" && req.method === "POST") {
      const b = await req.json();
      // Global alert-email setting (admin only; the worker checks
      // the login cookie before forwarding /api/servers here).
      if (b.op === "alertEmail" || b.op === "alertTest") {
        const email = validEmail(b.email) || validEmail(await get("alertEmail", ""));
        if (b.email && !validEmail(b.email)) return json({ error: "邮箱格式不对" }, 400);
        if (b.op === "alertEmail") {
          await this.state.storage.put("alertEmail", validEmail(b.email));
          return json({ ok: true, alertEmail: validEmail(b.email) });
        }
        if (!email) return json({ error: "先填提醒邮箱" }, 400);
        if (!this.env || !this.env.EMAIL)
          return json({ error: "邮件绑定还没部署好" }, 500);
        try {
          await sendAlertMail(this.env, email, "MX 探针：邮件提醒测试",
            "这是一封测试邮件。流量到提醒阈值（80%/90%）和超限时，会发到这个邮箱。\n面板：https://pb.isme.dpdns.org/");
          return json({ ok: true });
        } catch (e) {
          return json({ error: String((e && e.message) || e).slice(0, 200) }, 500);
        }
      }
      const servers = await get("servers", {});
      const s = servers[String(b.id || "")];
      if (!s) return json({ error: "not found" }, 404);
      // Changing the cap/thresholds re-arms the email reminder.
      const applyLimit = lim => {
        const next = sanitizeLimit(lim), prev = sanitizeLimit(s.limit);
        s.limit = next;
        if (next.enabled !== prev.enabled || next.gb !== prev.gb ||
            next.mode !== prev.mode || next.resetDay !== prev.resetDay ||
            next.warn !== prev.warn)
          s.alertState = sanitizeAlertState(null);
      };
      if (b.op === "delete") delete servers[s.id];
      else if (b.op === "limit") applyLimit(b.limit);
      else if (b.op === "expiry") s.expiry = validExpiry(b.expiry);
      else if (b.op === "settings") {
        s.customName = String(b.name || "").trim().slice(0, 64);
        if (s.customName) s.name = s.customName;
        s.expiry = validExpiry(b.expiry);
        if (b.limit) applyLimit(b.limit);
        if (b.probeCfg) {
          s.probeCfg = sanitizeProbeCfg(b.probeCfg);
          // Reflect toggles at once; agent applies on next report.
          s.pingEnabled = s.probeCfg.ping ?? s.pingEnabled !== false;
          s.routeEnabled = s.probeCfg.route ?? s.routeEnabled !== false;
          s.trafficStats = s.probeCfg.traffic ?? s.trafficStats !== false;
          s.threeNet = s.pingEnabled || s.routeEnabled;
          if (!s.pingEnabled) s.ping = {};
          if (!s.routeEnabled) s.route = {};
          s.reportInterval = s.probeCfg.interval ?? DEFAULT_INTERVAL;
        }
      }
      else if (b.op === "rename") {
        s.customName = String(b.name || "").trim().slice(0, 64);
        if (s.customName) s.name = s.customName;
      } else return json({ error: "bad op" }, 400);
      await this.state.storage.put("servers", servers);
      this.broadcast(() => ({ type: "reload" }));
      return json({ ok: true });
    }
    return json({ error: "not found" }, 404);
  }
}

function store(env) {
  return env.STORE.get(env.STORE.idFromName("main"));
}

const PAGE = `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>MX 探针</title><!-- mxprobe 20261229-3 -->
<style>
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}body{margin:0;font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:radial-gradient(900px 500px at 85% -10%,#14507e 0,transparent 60%),radial-gradient(700px 500px at -10% 110%,#0d3a5c 0,transparent 55%),linear-gradient(160deg,#081426,#0a1c30);color:#e8f2f8;min-height:100vh;overflow-x:hidden}
.wrap{width:100%;max-width:1760px;margin:0 auto;padding:14px 16px 32px}
.head{position:relative;display:flex;align-items:flex-end;gap:12px;flex-wrap:wrap;margin-bottom:12px;padding:6px 2px 12px}.head:after{content:"";position:absolute;left:0;right:0;bottom:0;height:1px;background:linear-gradient(90deg,transparent,rgba(95,212,242,.45),rgba(59,130,246,.25),transparent)}.head .logo{position:relative;width:54px;height:54px;border-radius:15px;background:linear-gradient(145deg,rgba(34,110,160,.95),rgba(10,44,74,.95));border:1px solid rgba(95,212,242,.75);box-shadow:0 8px 24px rgba(14,116,180,.35),inset 0 1px 0 rgba(255,255,255,.35);font-size:22px;letter-spacing:.02em}.head .logo:after{content:"";position:absolute;top:6px;right:6px;width:7px;height:7px;border-radius:50%;background:#f6821f;box-shadow:0 0 8px rgba(246,130,31,.9)}
.logo{width:42px;height:42px;border-radius:12px;background:rgba(16,60,92,.8);border:1px solid #1f6f9e;color:#5fd4f2;font-size:18px;font-weight:700;display:flex;align-items:center;justify-content:center}
.sub{color:#8fb3c7;font-size:13px;padding-bottom:4px}.hosted{display:inline-flex;align-items:center;gap:6px;color:#a9c6d8;font-size:13px;line-height:1.3;white-space:nowrap;background:rgba(13,42,80,.72);border:1px solid rgba(59,130,246,.75);border-radius:999px;padding:6px 13px;box-shadow:0 4px 16px rgba(37,99,235,.22),inset 0 1px 0 rgba(255,255,255,.12)}.hosted .cloud{color:#3b82f6;font-size:16px;line-height:1}.hosted b{color:#60a5fa;font-weight:700}
.pill{margin-left:auto;background:rgba(10,46,38,.85);border:1px solid #14532d;color:#2ee6a8;border-radius:999px;padding:6px 13px;font-size:13px;white-space:nowrap}
.pill.warn{background:rgba(58,42,10,.85);border-color:#7a5a12;color:#f5c542}
.visitor{display:flex;align-items:center;gap:12px;flex-wrap:wrap;background:rgba(16,38,60,.85);border:1px solid #1f425f;border-radius:13px;padding:9px 14px;margin-bottom:10px}
.visitor .vlabel{color:#8fb3c7;font-size:13px;white-space:nowrap}
.visitor .vrow{display:flex;align-items:center;gap:8px;flex-wrap:nowrap;min-width:0}
.visitor .vip{font-size:clamp(13px,4.6vw,20px);font-weight:700;white-space:nowrap;letter-spacing:-.02em;min-width:0}
.visitor .flag{width:30px;height:21px;margin-right:0}
.visitor .vbadge{background:rgba(10,46,38,.9);color:#2ee6a8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:700;white-space:nowrap}
.visitor .vmeta{color:#a9c6d8;font-size:13px;overflow-wrap:anywhere}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:10px}
.stat{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;background:rgba(16,38,60,.85);border:1px solid #1f425f;border-radius:13px;padding:10px 8px 8px;min-width:0;text-align:center;overflow:hidden}
.stat:before{content:"";position:absolute;top:0;left:22%;right:22%;height:4px;border-radius:0 0 6px 6px;background:var(--c,#2ee6a8)}
.stat>span{color:#a9c6d8;font-size:13px;display:block;width:100%;text-align:center}
.stat b{font-size:22px;display:block;width:max-content;max-width:100%;margin:5px auto 0;color:var(--c,#2ee6a8);white-space:nowrap;text-align:center}
.stat b.rate{font-size:clamp(14px,1.6vw,19px);line-height:27px}
.stat b.rate span{display:inline}
.stat b.rate .down{color:#2ee6a8}.stat b.rate .up{color:#5fd4f2}
.stat i.dot2{display:block;width:6px;height:6px;border-radius:50%;background:var(--c,#2ee6a8);margin:6px auto 0}
.c-green{--c:#2ee6a8}.c-cyan{--c:#5fd4f2}.c-purple{--c:#c99aff}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.card{background:linear-gradient(160deg,rgba(18,42,66,.96),rgba(13,32,52,.96));border:1px solid #1f425f;border-radius:14px;padding:14px;margin-bottom:12px;min-width:0}
.grid .card{margin-bottom:0}
.srv-head{display:flex;align-items:flex-start;gap:10px;min-width:0}.srv-head>div:nth-child(2){min-width:0}
.dot{width:10px;height:10px;border-radius:50%;background:#2ee6a8;margin-top:7px;flex:0 0 auto}
.dot.off{background:#5b7183}
.srv-name{font-size:19px;line-height:1.2;font-weight:700;overflow-wrap:anywhere}
.flag{width:28px;height:20px;object-fit:cover;border-radius:4px;vertical-align:-3px;margin-right:7px;border:1px solid rgba(255,255,255,.18)}
.srv-meta{color:#8fb3c7;font-size:12px;margin-top:2px;overflow-wrap:anywhere}
.badge{margin-left:auto;background:rgba(10,46,38,.9);border:1px solid #147a5c;color:#2ee6a8;border-radius:999px;padding:3px 10px;font-size:13px;font-weight:600;white-space:nowrap}
.badge.off{background:rgba(40,52,64,.9);color:#8fb3c7}
.badge.route-gia{background:rgba(58,42,10,.92);border-color:#d9a521;color:#f5c542}
.badge.route-cu9929{background:rgba(66,22,34,.92);border-color:#e04a63;color:#ff8fa0}
.badge.route-cmi{background:rgba(13,42,80,.92);border-color:#3b82f6;color:#7db4ff}
.badge.route-cngt{background:rgba(58,42,10,.75);border-color:#8a6d1f;color:#e3c878}
.badge.route-normal{background:rgba(40,52,64,.92);border-color:#5b7183;color:#c7dbe8}
.badge.route-unknown{background:rgba(40,52,64,.75);border-color:#44586a;color:#8fb3c7}
.badge.route-cmin2{background:rgba(38,24,80,.92);border-color:#8b5cf6;color:#c4b5fd}
.badge.route-cn2mix{background:rgba(58,42,10,.75);border-color:#8a6d1f;color:#e3c878}
.badge.route-intl{background:rgba(40,52,64,.92);border-color:#5b7183;color:#c7dbe8}
.route-row{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;margin-top:9px}
.route-row .badge{margin:0;text-align:center;font-size:12px;padding:3px 4px;overflow:hidden;text-overflow:ellipsis}
.metric{margin-top:12px}
.metric-head{display:flex;align-items:baseline;justify-content:space-between;gap:8px;font-size:14px;line-height:1.25;color:#e8f2f8;min-width:0}
.metric-head .detail{margin-left:auto;color:#8fb3c7;font-size:13px;white-space:nowrap}
.metric-head b{color:#5fd4f2;font-size:15px;white-space:nowrap}
.metric-head b.hot{color:#f5c542}
.bar{height:6px;border-radius:999px;background:#22384d;overflow:hidden;margin-top:5px}
.bar i{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,#22d3ee,#7ee787)}
.bar i.hot{background:linear-gradient(90deg,#f5c542,#a3e635)}
.rate-panel{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:12px;background:rgba(7,20,35,.72);border:1px solid #1f425f;border-radius:12px;padding:10px 12px 8px}
.rate-box{min-width:0}
.rate-label{font-size:13px;color:#a9c6d8}
.rate-value{font-size:clamp(16px,1.25vw,18px);line-height:22px;height:22px;font-weight:800;white-space:nowrap;margin-top:2px}
.spark{display:block;width:100%;height:32px;margin-top:4px}
.srv-foot{display:grid;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr);align-items:center;gap:6px;margin-top:10px;padding-top:9px;border-top:1px solid #1f425f;font-size:14px;color:#e8f2f8}
.srv-foot .lat{white-space:nowrap}.srv-foot .run{text-align:center;white-space:nowrap}.srv-foot .month{text-align:right;white-space:nowrap}
.srv-ops{display:flex;gap:8px;margin-top:9px}
button{background:linear-gradient(90deg,#0e7490,#1d6fb8);border:0;color:#fff;border-radius:10px;padding:10px 18px;min-height:44px;cursor:pointer;font-weight:600;font-size:15px}
button.ghost{background:#16324a;min-height:36px;padding:6px 14px;font-size:13px}
button.danger{background:#5a2430;min-height:36px;padding:6px 14px;font-size:13px}
input{background:#0a1a2b;border:1px solid #27506e;color:#e8f2f8;border-radius:10px;padding:10px 12px;width:100%;min-height:44px;font-size:16px}
code{background:#0a1a2b;padding:8px 10px;border-radius:8px;display:block;word-break:break-all;overflow-wrap:anywhere;font-size:13px;line-height:1.55;margin:10px 0}
.add .cmd-row{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
.add .cmd-row code{flex:1;min-width:220px}
.add .cmd-row button{flex:0 0 168px}
.add .mail-row{margin-top:12px}.add .mail-lab{font-weight:600;white-space:nowrap}.add .mail-row input{flex:1;min-width:220px;width:auto}.add .mail-msg{margin-top:8px;font-size:13px;opacity:.85}
.empty{color:#8fb3c7;text-align:center;padding:28px 0}
#lockwrap{position:fixed;inset:0;background:rgba(2,10,20,.72);-webkit-backdrop-filter:blur(4px);backdrop-filter:blur(4px);display:grid;place-items:center;padding:18px;z-index:50}
.loginCard{position:relative;width:100%;max-width:420px;background:rgba(16,38,60,.96);border:1px solid #1f425f;border-radius:16px;padding:20px;box-shadow:0 24px 60px rgba(0,0,0,.45);margin:0}
.loginHead{display:flex;align-items:center;gap:14px;margin-bottom:18px}
.loginHead h2{margin:0;font-size:24px}
.loginCard h3{margin:0 0 12px}
.loginBtn{width:100%;margin-top:14px;padding:13px 18px;min-height:48px;font-weight:700;font-size:16px}
.loginMsg{color:#ff9aa5;min-height:20px;margin:10px 2px 0;font-size:14px}
.loginClose{position:absolute;top:10px;right:10px;width:38px;height:38px;min-height:38px;padding:0;background:transparent;color:#9fc3e2;font-size:18px}
.pingwrap{margin-top:10px;background:rgba(10,26,43,.7);border:1px solid #1f425f;border-radius:10px;padding:8px 12px}
.ping-head{display:flex;align-items:center;gap:8px;margin-bottom:4px}
.ping-head .expiry{margin:0;padding:0;background:none;border:0;flex:1;min-width:0;font-size:13px;gap:8px;flex-wrap:nowrap;white-space:nowrap}
.ping-head .pingtabs{flex:0 0 148px;margin:0}
.pingtabs{display:flex;gap:6px;margin-bottom:4px}
.pingtabs button{flex:1;min-height:26px;padding:3px 0;font-size:12px;background:#16324a;color:#8fb3c7;border-radius:8px}
.pingtabs button.on{background:linear-gradient(90deg,#0e7490,#1d6fb8);color:#fff}
.prow{padding:4px 0}
.prow+.prow{border-top:1px solid #1f425f}
.prow-head{display:flex;align-items:baseline}
.prow-head .pn{color:#e8f2f8;font-size:14px;font-weight:600;width:48px;flex:0 0 auto}
.prow-head .pms{flex:1;text-align:center;font-size:16px;font-weight:800;white-space:nowrap}
.prow-head .pms small{font-size:12px;font-weight:600}
.prow-head .ploss{width:62px;flex:0 0 auto;text-align:right;font-size:14px;font-weight:700;white-space:nowrap}
.dots{display:flex;gap:3px;margin-top:6px}
.dots i{flex:1;height:7px;border-radius:50%;background:#22384d;max-width:9px}
.dots i.y{background:#f5c542}.dots i.g{background:#2ee6a8}.dots i.r{background:#ff7a8a}
.g{color:#2ee6a8}.y{color:#f5c542}.r{color:#ff7a8a}.gray{color:#8fb3c7}
.expiry{display:flex;align-items:center;gap:10px;margin-top:10px;font-size:14px;color:#e8f2f8;background:rgba(10,26,43,.7);border:1px solid #1f425f;border-radius:10px;padding:8px 12px;flex-wrap:wrap}
.expiry .left{margin-left:auto;color:#2ee6a8;font-weight:800;background:transparent;padding:0}
.expiry .left.y{background:rgba(58,42,10,.9)}.expiry .left.r{background:rgba(90,36,48,.9)}
.srv-ops button{flex:1}
.traffic{margin-top:10px}
.traffic-head{display:flex;justify-content:space-between;gap:8px;font-size:13px;color:#c7dbe8;flex-wrap:wrap}
.traffic-head b{color:#c99aff;font-size:14px}
.traffic-head b.warn{color:#f5c542}.traffic-head b.over{color:#ff7a8a}
.tbar{height:8px;border-radius:999px;background:#1b3049;overflow:hidden;margin-top:5px}
.tbar i{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,#a78bfa,#c99aff)}
.tbar i.warn{background:linear-gradient(90deg,#f5c542,#fbbf24)}
.tbar i.over{background:linear-gradient(90deg,#f43f5e,#ff7a8a)}
.traffic-foot{display:flex;justify-content:space-between;gap:8px;margin-top:5px;font-size:12px;color:#8fb3c7;flex-wrap:wrap}
.traffic-foot .used{color:#c99aff;font-weight:600}
.traffic-foot .used.warn{color:#f5c542}.traffic-foot .used.over{color:#ff7a8a}
/* 四卡每一行等高对齐：各区块定高，超长单行省略，不再顶偏下面行 */
.grid{align-items:stretch}
.grid .card{display:flex;flex-direction:column}
.stat{min-height:76px}
.srv-head{height:46px;flex:0 0 46px;overflow:hidden}
.srv-head>div:nth-child(2){flex:1}
.srv-name{height:23px;line-height:23px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.srv-meta{height:15px;line-height:15px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.route-row{height:24px;flex:0 0 24px;align-items:stretch}
.route-row .badge{display:flex;align-items:center;justify-content:center}
.metric{height:29px;flex:0 0 29px}
.metric-head{height:18px;line-height:18px;align-items:center}
.metric-head>span:first-child{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rate-panel{height:96px;flex:0 0 96px}
.rate-label{height:18px;line-height:18px}
.pingwrap{height:130px;flex:0 0 130px;overflow:hidden}
.ping-head{height:26px}
.prow{height:28px}
.prow-head{height:20px;line-height:20px;align-items:center}
.traffic{height:53px;flex:0 0 53px;overflow:hidden}
.traffic-head{height:18px;line-height:18px;flex-wrap:nowrap;align-items:center}
.traffic-head span{white-space:nowrap}
.traffic-head b{white-space:nowrap}
.traffic-foot{height:17px;line-height:17px;flex-wrap:nowrap;align-items:center}
.traffic-foot span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.traffic-foot span:last-child{text-align:right}
.srv-foot{height:29px;flex:0 0 29px;line-height:20px}
.srv-ops{height:36px;flex:0 0 36px}
.srv-ops button{height:36px}
.modalwrap{position:fixed;inset:0;background:rgba(4,12,22,.72);display:flex;align-items:center;justify-content:center;padding:14px;z-index:10;overflow-y:auto}
.modal{width:100%;max-width:560px;margin:auto}
.modal h2{margin:0;font-size:22px}
.modal .close{float:right;background:none;border:0;color:#8fb3c7;font-size:24px;min-height:36px;padding:0 6px}
.f-label{color:#8fb3c7;font-size:13px;margin:16px 0 8px}
.f-row{display:flex;gap:10px}.f-row>*{flex:1;min-width:0}
select{background:#0a1a2b;border:1px solid #27506e;color:#e8f2f8;border-radius:10px;padding:10px 12px;width:100%;min-height:44px;font-size:16px}
.seg{display:flex;gap:10px}.seg button{flex:1;background:#16324a;color:#c7dbe8;min-height:48px}
.seg button.on{background:linear-gradient(90deg,#0e7490,#1d6fb8);color:#fff}
.seg button.on.red{background:#5a2430;color:#ff9aa8;box-shadow:inset 0 0 0 1px #ff7a8a}
.switch-row{display:flex;align-items:center;justify-content:space-between;background:rgba(10,26,43,.7);border:1px solid #27506e;border-radius:12px;padding:14px 16px;margin-top:14px;font-size:17px;font-weight:600}
.switch{width:58px;height:32px;border-radius:999px;background:#33475c;position:relative;flex:0 0 auto;cursor:pointer;border:0;min-height:32px;padding:0}
.switch i{position:absolute;top:4px;left:4px;width:24px;height:24px;border-radius:50%;background:#dbeafe;transition:left .15s}
.switch.on{background:#10b981}.switch.on i{left:30px}
.modal .note{color:#ff9aa8;font-size:13px;margin-top:12px}
.modal .save{width:100%;margin-top:16px}
@media(max-width:1279px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:760px){
 .wrap{padding:10px max(10px,env(safe-area-inset-left)) calc(22px + env(safe-area-inset-bottom)) max(10px,env(safe-area-inset-right))}
 .head{gap:8px;margin-bottom:8px;padding-bottom:10px}.head .logo{width:44px;height:44px;font-size:18px;border-radius:12px}.hosted{font-size:12px;padding:5px 10px}.pill{font-size:12px;padding:5px 10px}
 .visitor{gap:6px 10px;padding:8px 10px;margin-bottom:8px;border-radius:11px}.visitor .vmeta{font-size:12px}
 .stats{grid-template-columns:repeat(4,minmax(0,1fr));gap:7px;margin-bottom:8px}
 .stat{padding:7px 3px 6px;border-radius:11px}.stat>span{font-size:11px;white-space:nowrap}.stat i.dot2{display:none}
 .stat b{font-size:15px;margin-top:3px}
 .stat b.rate{font-size:11px;line-height:1.35}.stat b.rate span{display:block}
 .seg{flex-wrap:wrap}.seg button{flex:1 1 30%;padding:10px 6px;font-size:14px}
 .grid{grid-template-columns:minmax(0,1fr);gap:10px}
 .pill{margin-left:0}
 .add .cmd-row button{flex:1 1 100%}
 .card{padding:12px 12px 10px;border-radius:13px}
 .srv-name{font-size:18px}.flag{width:26px;height:18px;margin-right:6px}.srv-meta{font-size:11px}.badge{font-size:12px;padding:2px 8px}.dot{width:9px;height:9px;margin-top:6px}
 .metric{margin-top:8px}.metric-head{font-size:13px}.metric-head .detail{font-size:12px}.metric-head b{font-size:14px}.bar{height:5px;margin-top:4px}
 .rate-panel{gap:10px;margin-top:9px;padding:8px 10px 6px}.rate-label{font-size:12px}.rate-value{font-size:16px;line-height:20px;height:20px}.spark{height:22px;margin-top:3px}
 .srv-foot{font-size:13px;gap:5px;margin-top:8px;padding-top:7px}.pingwrap{margin-top:8px;padding:6px 10px}.ping-head .pingtabs{flex-basis:112px}.ping-head .expiry{font-size:12px}.pingtabs button{min-height:24px}.prow{padding:3px 0}.prow-head .pn{width:42px;font-size:13px}.prow-head .pms{font-size:15px}.prow-head .ploss{width:56px;font-size:13px}
 .srv-ops button{min-height:32px}
 .stat{min-height:58px}
 .srv-head{height:44px;flex-basis:44px}.srv-name{height:22px;line-height:22px}.srv-meta{height:14px;line-height:14px}
 .metric{height:27px;flex-basis:27px}.metric-head{height:17px;line-height:17px}
 .rate-panel{height:77px;flex-basis:77px}.rate-label{height:16px;line-height:16px}
 .pingwrap{height:115px;flex-basis:115px}.ping-head{height:24px}.prow{height:25px}.prow-head{height:19px;line-height:19px}
 .traffic{height:50px;flex-basis:50px}.srv-foot{height:27px;flex-basis:27px;line-height:20px}
 .srv-ops{height:32px;flex-basis:32px}.srv-ops button{height:32px}
}

/* Gomami style (mockup probe-gomami-20261227s) */
body{background:radial-gradient(900px 500px at 85% -10%,#0d3350 0,transparent 60%),linear-gradient(165deg,#04101d,#06182a)}
.head{align-items:center;padding:4px 2px 14px;margin-bottom:4px}.head:after{display:none}
.head .logo{width:52px;height:52px;border-radius:13px;background:linear-gradient(145deg,#2b8fe8,#1d6fd1);border:0;color:#fff;box-shadow:none;font-size:21px}
.head .logo:after{display:none}
.hosted{background:linear-gradient(145deg,#2b8fe8,#1d6fd1);border:0;color:#fff;border-radius:10px;padding:10px 15px;font-size:14px;box-shadow:none}
.hosted .cloud{color:#fff}.hosted b{color:#fff}
.head-right{margin-left:auto;display:flex;flex-direction:column;align-items:flex-end;gap:7px}
.head-sum{color:#a9c6d8;font-size:14px;white-space:nowrap}
.manage-btn{background:#14344d;border:1px solid #1f425f;color:#e8f2f8;min-height:36px;padding:6px 22px;border-radius:10px;font-size:14px}
.grid{gap:14px}
.card{background:linear-gradient(165deg,#0d2a3f,#0a2236);border:1px solid #1d4258;border-radius:18px;padding:0;overflow:visible}
.card.add{padding:16px}.card.modal{padding:20px}.card.empty{padding:28px 16px}
.srv-head{height:60px;flex:0 0 60px;padding:14px 18px;border-bottom:1px solid #1d4258;align-items:center;overflow:visible}
.srv-name{height:24px;line-height:24px;font-size:18px}
.flag{width:32px;height:22px;border-radius:4px}
.dot{width:13px;height:13px;background:#22d3ee;margin:0;flex:0 0 auto}
.dot.off{background:#5b7183}
.ip-pill{margin-left:auto;background:transparent;border:1.5px solid #22d3ee;color:#22d3ee;border-radius:999px;min-height:30px;padding:3px 14px;font-size:14px;font-weight:700;cursor:pointer}
.ip-pill.off{border-color:#5b7183;color:#8fb3c7}
.card-body{padding:13px 18px 15px;display:flex;flex-direction:column}
.route-row{margin:0 0 15px}
.dual{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.dual>*{min-width:0;overflow:hidden}
.srv-name{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.route-row .badge{min-width:0}
.metric2{height:66px;flex:0 0 66px;min-width:0}
.m2-head{display:flex;align-items:center;justify-content:space-between;gap:4px;height:22px;line-height:22px;font-size:13px;white-space:nowrap;overflow:hidden}
.m2-head .lab{display:flex;align-items:center;flex:0 0 auto;min-width:0}
.m2-head b{font-size:13px;font-weight:700;white-space:nowrap;min-width:0;overflow:hidden;text-overflow:ellipsis;text-align:right}
.m2-head b.warn{color:#f5c542}.m2-head b.over{color:#ff7a8a}
.ic{width:16px;height:16px;flex:0 0 auto;margin-right:4px;color:#d7e7f2}
.metric2 .bar{height:5px;background:#35505f;margin-top:8px}
.metric2 .bar i{background:#22d3ee}
.metric2 .bar i.warn{background:#f5c542}.metric2 .bar i.over{background:#f43f5e}
.m2-detail{height:16px;line-height:16px;margin-top:4px;text-align:right;color:#8fb3c7;font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rates{margin-top:4px}
.rate-line{display:flex;align-items:center;justify-content:space-between;gap:4px;height:30px;line-height:30px;overflow:hidden}
.rate-line .arr{font-size:16px;color:#d7e7f2;flex:0 0 auto}
.rate-line b{color:#22d3ee;font-size:16px;font-weight:800;white-space:nowrap;min-width:0;overflow:hidden;text-overflow:ellipsis;text-align:right}
.cum-line{display:flex;align-items:center;justify-content:space-between;gap:4px;height:25px;line-height:25px;color:#a9c6d8;font-size:13px;overflow:hidden}
.cum-line b{color:#e8f2f8;font-size:14px;white-space:nowrap;min-width:0;overflow:hidden;text-overflow:ellipsis;text-align:right}
.latwrap{position:relative;border-top:1px solid #1d4258;margin-top:13px;padding-top:13px}
.lat-head{display:flex;align-items:center;justify-content:space-between;gap:4px;height:30px;font-size:13px;white-space:nowrap;overflow:hidden}
.lat-head .lab{display:flex;align-items:center;flex:0 0 auto;min-width:0}
.lat-pill{border:1.5px solid #2ee6a8;color:#2ee6a8;border-radius:8px;padding:2px 7px;min-width:54px;text-align:center;font-weight:700;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.lat-pill.y{border-color:#f5c542;color:#f5c542}.lat-pill.r{border-color:#ff7a8a;color:#ff7a8a}.lat-pill.gray{border-color:#5b7183;color:#8fb3c7}
.squares{display:flex;gap:3px;margin-top:11px;height:9px}
.squares i{flex:1;border-radius:2px;background:#2b4657;min-width:0}
.squares i.g{background:#22d3ee}.squares i.y{background:#f5c542}.squares i.r{background:#ff7a8a}
.pop{display:none;position:absolute;left:0;bottom:calc(100% + 6px);width:min(310px,92%);background:rgba(8,28,44,.97);border:1px solid #27506e;border-radius:14px;padding:14px 16px;z-index:6;box-shadow:0 18px 44px rgba(0,0,0,.5)}
.lat-col:hover .pop,.lat-col:focus-within .pop{display:block}
.pop h4{margin:0 0 8px;font-size:15px}
.pop .prow2{display:flex;align-items:center;height:34px;border-bottom:1px solid #1d4258;font-size:15px}
.pop .prow2 .pn{flex:1}.pop .prow2 .pms2{width:112px;text-align:right}.pop .prow2 .pl2{width:52px;text-align:right}
.pop .pop-route{margin-top:10px;color:#8fb3c7;font-size:13px}
.foot2{border-top:1px solid #1d4258;margin-top:14px;padding-top:13px}
.foot-line{display:flex;align-items:center;justify-content:space-between;gap:4px;height:26px;font-size:13px;white-space:nowrap;overflow:hidden}
.foot-line .lab{display:flex;align-items:center;flex:0 0 auto;min-width:0}
.foot-line b{font-size:14px;white-space:nowrap;min-width:0;overflow:hidden;text-overflow:ellipsis;text-align:right}
.foot-line b.on{color:#22d3ee}.foot-line b.off{color:#8fb3c7}
.srv-ops{margin-top:12px}
@media(max-width:760px){
 .head{padding-bottom:34px}
 .head .logo{width:48px;height:48px;font-size:19px}
 .hosted{font-size:13px;padding:9px 12px}
 .head-right{gap:0}
 .head-sum{position:absolute;left:2px;top:62px;font-size:13px}
 .manage-btn{padding:6px 18px}
 .srv-head{height:58px;flex-basis:58px;padding:12px 15px}
 .srv-name{font-size:19px}
 .card-body{padding:12px 15px 14px}
 .dual{gap:12px}
 .m2-head{font-size:13px}.m2-head b{font-size:13px}.ic{width:16px;height:16px;margin-right:4px}
 .rate-line b{font-size:16px}
}

/* Compact overall (20261227-5): shrink card + header, keep rows aligned */
.wrap{padding:10px 12px 20px}
.head{padding:2px 2px 8px;margin-bottom:2px;gap:10px}
.head .logo{width:42px;height:42px;border-radius:11px;font-size:17px}
.hosted{padding:7px 12px;font-size:13px;border-radius:9px}
.head-right{gap:4px}.head-sum{font-size:12px}
.manage-btn{min-height:30px;padding:4px 16px;font-size:13px;border-radius:8px}
.grid{gap:10px}
.card{border-radius:14px}
.srv-head{height:44px;flex:0 0 44px;padding:8px 14px}
.srv-name{height:20px;line-height:20px;font-size:16px}
.flag{width:26px;height:18px;margin-right:6px}
.dot{width:10px;height:10px}
.ip-pill{min-height:24px;padding:2px 10px;font-size:12px}
.card-body{padding:9px 14px 11px}
.route-row{height:22px;flex:0 0 22px;margin:0 0 9px;gap:5px}
.route-row .badge{font-size:11px;padding:2px 3px}
.dual{gap:10px}
.metric2{height:48px;flex:0 0 48px}
.m2-head{height:18px;line-height:18px;font-size:12px}
.m2-head b{font-size:12px}
.ic{width:14px;height:14px;margin-right:3px}
.metric2 .bar{height:4px;margin-top:5px}
.m2-detail{height:14px;line-height:14px;margin-top:2px;font-size:11px}
.rates{margin-top:2px}
.rate-line{height:22px;line-height:22px}
.rate-line .arr{font-size:14px}
.rate-line b{font-size:14px}
.cum-line{height:19px;line-height:19px;font-size:12px}
.cum-line b{font-size:13px}
.latwrap{margin-top:8px;padding-top:8px}
.lat-head{height:24px;font-size:12px}
.lat-pill{min-width:48px;padding:1px 6px;font-size:12px;border-radius:7px}
.squares{margin-top:6px;height:7px;gap:2px}
.foot2{margin-top:8px;padding-top:8px}
.foot-line{height:20px;font-size:12px}
.foot-line b{font-size:13px}
.srv-ops{margin-top:8px;height:30px;flex:0 0 30px;gap:6px}
.srv-ops button{height:30px;min-height:30px;padding:4px 8px;font-size:12px;border-radius:8px}
.pop{padding:10px 12px;border-radius:11px}
.pop h4{font-size:13px;margin-bottom:5px}
.pop .prow2{height:27px;font-size:13px}
.pop .pop-route{margin-top:7px;font-size:12px}
@media(max-width:760px){
 .wrap{padding:8px max(8px,env(safe-area-inset-left)) calc(16px + env(safe-area-inset-bottom)) max(8px,env(safe-area-inset-right))}
 .head{padding-bottom:26px;gap:8px}
 .head .logo{width:38px;height:38px;font-size:15px;border-radius:10px}
 .hosted{font-size:12px;padding:6px 10px}
 .head-sum{top:48px;font-size:12px}
 .manage-btn{padding:4px 14px}
 .grid{gap:8px}
 .srv-head{height:42px;flex-basis:42px;padding:7px 12px}
 .srv-name{font-size:16px}
 .card-body{padding:8px 12px 10px}
 .dual{gap:10px}
 .m2-head{font-size:12px}.m2-head b{font-size:12px}.ic{width:14px;height:14px;margin-right:3px}
 .rate-line b{font-size:14px}
}

/* Smaller + aligned, desktop 3 per row (20261227-7): fonts down a notch, tabular numbers,
   fixed-width pills/arrows, everything vertically centred on its row */
.card{font-variant-numeric:tabular-nums}
.head .logo{width:38px;height:38px;font-size:15px;border-radius:10px}
.hosted{padding:6px 11px;font-size:12px}
.head-sum{font-size:11px;text-align:right}
.manage-btn{min-height:28px;padding:3px 14px;font-size:12px}
.srv-head{height:38px;flex:0 0 38px;padding:7px 13px;gap:8px}
.srv-name{display:flex;align-items:center;gap:6px;height:18px;line-height:18px;font-size:14px;flex:1}
.flag{width:23px;height:16px;margin:0;flex:0 0 auto}
.ip-pill{min-height:22px;padding:1px 9px;font-size:11px;text-align:center}
.dot{width:8px;height:8px}
.card-body{padding:8px 13px 10px}
.route-row{height:20px;flex:0 0 20px;margin:0 0 8px}
.route-row .badge{font-size:10px;line-height:1;padding:0 3px}
.dual{gap:12px}
.metric2{height:42px;flex:0 0 42px}
.m2-head{height:16px;line-height:16px;font-size:11px}
.m2-head b{font-size:11px}
.ic{width:12px;height:12px;margin-right:3px}
.metric2 .bar{height:4px;margin-top:4px}
.m2-detail{height:13px;line-height:13px;margin-top:2px;font-size:10px}
.rates{margin-top:1px}
.rate-line{height:20px;line-height:20px}
.rate-line .arr{width:14px;text-align:center;font-size:12px}
.rate-line b{font-size:13px}
.cum-line{height:17px;line-height:17px;font-size:11px}
.cum-line>span{width:26px;text-align:center;flex:0 0 auto}
.cum-line b{font-size:12px}
.latwrap{margin-top:7px;padding-top:7px}
.lat-head{height:22px;font-size:11px}
.lat-pill{width:54px;min-width:54px;padding:1px 0;font-size:11px;text-align:center}
.squares{margin-top:5px;height:6px}
.foot2{margin-top:7px;padding-top:7px}
.foot-line{height:18px;font-size:11px}
.foot-line b{font-size:12px}
.srv-ops{margin-top:7px;height:28px;flex:0 0 28px}
.srv-ops button{height:28px;min-height:28px;font-size:11px;text-align:center}
.pop h4{font-size:12px}
.pop .prow2{height:24px;font-size:12px}
.pop .pop-route{font-size:11px}
@media(max-width:760px){
 .head .logo{width:34px;height:34px;font-size:14px}
 .hosted{font-size:11px;padding:5px 9px}
 .head-sum{top:42px;font-size:11px}
 .srv-head{height:38px;flex-basis:38px;padding:7px 12px}
 .srv-name{font-size:14px}
 .card-body{padding:8px 12px 10px}
 .dual{gap:12px}
 .m2-head{font-size:11px}.m2-head b{font-size:11px}.ic{width:12px;height:12px}
 .rate-line b{font-size:13px}
}

/* Desktop: 3 nodes per row; narrower screens step down 2 -> 1 */
.grid{grid-template-columns:repeat(3,minmax(0,1fr))}
@media(max-width:1023px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:760px){.grid{grid-template-columns:minmax(0,1fr)}}

/* Simple arrow + cloud-download/upload icons (20261227-8), per screenshot */
.rate-line .arr{display:flex;align-items:center;justify-content:center;width:16px;color:#d7e7f2}
.rate-line .arr .ic{width:14px;height:14px;margin:0}
.cum-line>span{display:flex;align-items:center;justify-content:center;width:20px;color:#c7d9e6}
.cum-line>span .ic{width:17px;height:17px;margin:0}

/* More vertical breathing room between metrics (20261227-9) */
.card-body{padding:11px 13px 13px}
.route-row{margin:0 0 11px}
.metric2{height:50px;flex:0 0 50px}
.m2-head{height:18px;line-height:18px}
.metric2 .bar{margin-top:7px}
.m2-detail{height:15px;line-height:15px;margin-top:5px}
.card-body>.dual+.dual{margin-top:8px}
.rates{margin-top:9px}
.rate-line{height:24px;line-height:24px}
.cum-line{height:21px;line-height:21px;margin-top:3px}
.latwrap{margin-top:11px;padding-top:11px}
.lat-head{height:24px}
.squares{margin-top:8px}
.foot2{margin-top:11px;padding-top:11px}
.foot-line{height:21px}
.srv-ops{margin-top:10px}
@media(max-width:760px){.card-body{padding:11px 12px 13px}}

/* Card size close to reference + no visible page scrollbar (20261227-12):
   ~497x438 public card at full width (ratio ~1.13, reference ~1.15);
   wheel/touch scrolling still works, only the scrollbar chrome is hidden. */
html{scrollbar-width:none;-ms-overflow-style:none}
html::-webkit-scrollbar,body::-webkit-scrollbar{width:0;height:0;display:none}
body{overflow-y:auto}
.wrap{max-width:1560px;padding:14px 18px 28px}
.grid{gap:16px}
.card{border-radius:16px}
.srv-head{height:54px;flex:0 0 54px;padding:12px 18px}
.srv-name{height:22px;line-height:22px;font-size:16px}
.flag{width:28px;height:19px}
.ip-pill{min-height:26px;padding:2px 12px;font-size:13px}
.dot{width:10px;height:10px}
.card-body{padding:16px 18px 18px}
.route-row{height:24px;flex:0 0 24px;margin:0 0 14px}
.route-row .badge{font-size:11px}
.dual{gap:18px}
.metric2{height:62px;flex:0 0 62px}
.m2-head{height:20px;line-height:20px;font-size:13px}
.m2-head b{font-size:13px}
.ic{width:15px;height:15px}
.metric2 .bar{height:5px;margin-top:9px}
.m2-detail{height:16px;line-height:16px;margin-top:6px;font-size:11px}
.card-body>.dual+.dual{margin-top:12px}
.rates{margin-top:14px}
.rate-line{height:28px;line-height:28px}
.rate-line b{font-size:15px}
.cum-line{height:24px;line-height:24px;margin-top:4px;font-size:12px}
.cum-line b{font-size:13px}
.latwrap{margin-top:14px;padding-top:14px}
.lat-head{height:26px;font-size:12px}
.lat-pill{width:60px;min-width:60px;padding:2px 0;font-size:12px}
.squares{margin-top:10px;height:8px}
.foot2{margin-top:14px;padding-top:14px}
.foot-line{height:24px;font-size:12px}
.foot-line b{font-size:13px}
.srv-ops{margin-top:12px;height:32px;flex:0 0 32px}
.srv-ops button{height:32px;min-height:32px;font-size:12px}
@media(max-width:760px){
 .wrap{padding:10px 10px 20px}
 .grid{gap:10px}
 .srv-head{height:48px;flex-basis:48px;padding:10px 14px}
 .card-body{padding:13px 14px 15px}
 .dual{gap:14px}
 .metric2{height:56px;flex-basis:56px}
}

/* Theme menu (20261227-14): mode day/night/system + accent only */
.head-actions{display:flex;gap:8px;align-items:center}
.theme-wrap{position:relative}
.theme-btn{background:#14344d;border:1px solid #1f425f;color:#e8f2f8;min-height:28px;padding:3px 14px;border-radius:8px;font-size:12px;cursor:pointer}
.theme-menu{display:none;position:absolute;right:0;top:calc(100% + 8px);width:238px;background:rgba(8,28,44,.98);border:1px solid #27506e;border-radius:14px;padding:13px 14px;z-index:30;box-shadow:0 18px 44px rgba(0,0,0,.5);text-align:left}
.theme-menu.open{display:block}
.theme-menu h5{margin:10px 0 7px;font-size:12px;color:#8fb3c7;font-weight:600}
.theme-menu h5:first-child{margin-top:0}
.theme-seg{display:grid;grid-template-columns:repeat(3,1fr);gap:6px}
.theme-seg button{background:#10293f;border:1px solid #1f425f;color:#c7d9e6;border-radius:8px;min-height:30px;font-size:12px;cursor:pointer;padding:4px 2px}
.theme-seg button.on{background:#1d6fd1;border-color:#1d6fd1;color:#fff;font-weight:700}
.theme-swatches{display:flex;gap:9px}
.theme-swatches button{width:30px;height:30px;border-radius:50%;border:2px solid transparent;cursor:pointer;padding:0}
.theme-swatches button.on{border-color:#fff;box-shadow:0 0 0 2px rgba(255,255,255,.35)}
/* accents */
body[data-accent="teal"] .rate-line b,body[data-accent="teal"] .foot-line b.on,body[data-accent="teal"] .ip-pill{color:#2dd4bf}
body[data-accent="teal"] .metric2 .bar i,body[data-accent="teal"] .squares i.g,body[data-accent="teal"] .dot{background:#2dd4bf}
body[data-accent="teal"] .ip-pill{border-color:#2dd4bf}
body[data-accent="teal"] .head .logo,body[data-accent="teal"] .hosted{background:linear-gradient(145deg,#0d9488,#0f766e)}
body[data-accent="purple"] .rate-line b,body[data-accent="purple"] .foot-line b.on,body[data-accent="purple"] .ip-pill{color:#c084fc}
body[data-accent="purple"] .metric2 .bar i,body[data-accent="purple"] .squares i.g,body[data-accent="purple"] .dot{background:#a855f7}
body[data-accent="purple"] .ip-pill{border-color:#c084fc}
body[data-accent="purple"] .head .logo,body[data-accent="purple"] .hosted{background:linear-gradient(145deg,#9333ea,#6d28d9)}
body[data-accent="green"] .rate-line b,body[data-accent="green"] .foot-line b.on,body[data-accent="green"] .ip-pill{color:#4ade80}
body[data-accent="green"] .metric2 .bar i,body[data-accent="green"] .squares i.g,body[data-accent="green"] .dot{background:#22c55e}
body[data-accent="green"] .ip-pill{border-color:#4ade80}
body[data-accent="green"] .head .logo,body[data-accent="green"] .hosted{background:linear-gradient(145deg,#16a34a,#15803d)}
body[data-accent="orange"] .rate-line b,body[data-accent="orange"] .foot-line b.on,body[data-accent="orange"] .ip-pill{color:#fb923c}
body[data-accent="orange"] .metric2 .bar i,body[data-accent="orange"] .squares i.g,body[data-accent="orange"] .dot{background:#f97316}
body[data-accent="orange"] .ip-pill{border-color:#fb923c}
body[data-accent="orange"] .head .logo,body[data-accent="orange"] .hosted{background:linear-gradient(145deg,#ea580c,#c2410c)}
/* MX logo + hosted badge: identical background in every accent */
.head .logo,.hosted{background:linear-gradient(145deg,#2b8fe8,#1d6fd1)}
/* day mode */
body[data-mode="day"]{background:linear-gradient(165deg,#e8f1f8,#dbe9f4);color:#17344a}
body[data-mode="day"] .card{background:linear-gradient(165deg,#ffffff,#f2f8fc);border-color:#c3d9e8;color:#17344a}
body[data-mode="day"] .srv-head,body[data-mode="day"] .latwrap,body[data-mode="day"] .foot2{border-color:#d4e4ef}
body[data-mode="day"] .head-sum,body[data-mode="day"] .m2-detail,body[data-mode="day"] .cum-line,body[data-mode="day"] .theme-menu h5{color:#5d7d94}
body[data-mode="day"] .ic,body[data-mode="day"] .rate-line .arr,body[data-mode="day"] .cum-line>span{color:#3d6079}
body[data-mode="day"] .cum-line b{color:#17344a}
body[data-mode="day"] .metric2 .bar{background:#d7e6f0}
body[data-mode="day"] .squares i{background:#d7e6f0}
body[data-mode="day"] .manage-btn,body[data-mode="day"] .theme-btn{background:#ffffff;border-color:#b9d2e4;color:#17344a}
body[data-mode="day"] .theme-menu{background:rgba(255,255,255,.98);border-color:#c3d9e8;color:#17344a}
body[data-mode="day"] .theme-seg button{background:#eef5fa;border-color:#c3d9e8;color:#3d6079}
body[data-mode="day"] .theme-seg button.on{background:#1d6fd1;color:#fff}
body[data-mode="day"] .route-row .badge{background:#e8f1f8;color:#3d6079}
body[data-mode="day"] code{background:#eef5fa;color:#17344a}
body[data-mode="day"] .modal{color:#17344a}
body[data-mode="day"] .modal .sub,body[data-mode="day"] .f-label{color:#466a84}
body[data-mode="day"] .modal .close{color:#466a84}
body[data-mode="day"] input,body[data-mode="day"] select{background:#ffffff;border-color:#b9d2e4;color:#17344a;color-scheme:light}
body[data-mode="day"] .seg button{background:#eef5fa;color:#2c4f6b;border:1px solid #c3d9e8}
body[data-mode="day"] .seg button.on{background:#1d6fd1;color:#fff;border-color:#1d6fd1}
body[data-mode="day"] .seg button.on.red{background:#fde8ec;color:#b4233a;border-color:#f3b3c0}
body[data-mode="day"] .switch-row{background:#eef5fa;border-color:#c3d9e8;color:#17344a}
body[data-mode="day"] .modal .note{color:#b4233a}
body[data-mode="day"] .pop{background:rgba(255,255,255,.98);border-color:#c3d9e8;color:#17344a;box-shadow:0 18px 44px rgba(23,52,74,.25)}
body[data-mode="day"] .pop .prow2{border-color:#d4e4ef}
body[data-mode="day"] .pop .pop-route{color:#5d7d94}
body[data-mode="day"] .loginCard{background:#ffffff;border-color:#c3d9e8;color:#17344a}
body[data-mode="day"] .head-sum{color:#466a84}
/* Font colors paired per theme (20261227-16): white on blue badge, dark accents on white */
.head .logo{color:#fff}.hosted{color:#eaf6ff}.hosted .cloud,.hosted b{color:#fff}
body[data-mode="day"] .head-sum,body[data-mode="day"] .m2-detail,body[data-mode="day"] .cum-line,body[data-mode="day"] .theme-menu h5,body[data-mode="day"] .sub{color:#466a84}
body[data-mode="day"] .ic,body[data-mode="day"] .rate-line .arr,body[data-mode="day"] .cum-line>span{color:#33566e}
body[data-mode="day"] .rate-line b,body[data-mode="day"] .foot-line b.on{color:#0369a1}
body[data-mode="day"] .foot-line b.off{color:#64748b}
body[data-mode="day"] .m2-head b.warn{color:#b45309}body[data-mode="day"] .m2-head b.over{color:#be123c}
body[data-mode="day"] .lat-pill{border-color:#059669;color:#047857;background:#ecfdf5}
body[data-mode="day"] .lat-pill.y{border-color:#d97706;color:#b45309;background:#fffbeb}
body[data-mode="day"] .lat-pill.r{border-color:#e11d48;color:#be123c;background:#fff1f2}
body[data-mode="day"] .lat-pill.gray{border-color:#94a3b8;color:#64748b;background:#f8fafc}
body[data-mode="day"] .ip-pill{color:#0369a1;border-color:#0284c7;background:#e0f2fe}
body[data-mode="day"][data-accent="teal"] .rate-line b,body[data-mode="day"][data-accent="teal"] .foot-line b.on,body[data-mode="day"][data-accent="teal"] .ip-pill{color:#0f766e}
body[data-mode="day"][data-accent="purple"] .rate-line b,body[data-mode="day"][data-accent="purple"] .foot-line b.on,body[data-mode="day"][data-accent="purple"] .ip-pill{color:#7e22ce}
body[data-mode="day"][data-accent="green"] .rate-line b,body[data-mode="day"][data-accent="green"] .foot-line b.on,body[data-mode="day"][data-accent="green"] .ip-pill{color:#15803d}
body[data-mode="day"][data-accent="orange"] .rate-line b,body[data-mode="day"][data-accent="orange"] .foot-line b.on,body[data-mode="day"][data-accent="orange"] .ip-pill{color:#c2410c}
body[data-mode="day"] .badge.route-gia,body[data-mode="day"] .badge.route-cngt,body[data-mode="day"] .badge.route-cn2mix{background:#fef3c7;border-color:#d97706;color:#92400e}
body[data-mode="day"] .badge.route-cu9929{background:#ffe4e6;border-color:#e11d48;color:#9f1239}
body[data-mode="day"] .badge.route-cmi{background:#dbeafe;border-color:#2563eb;color:#1e40af}
body[data-mode="day"] .badge.route-cmin2{background:#ede9fe;border-color:#7c3aed;color:#5b21b6}
body[data-mode="day"] .badge.route-normal,body[data-mode="day"] .badge.route-intl,body[data-mode="day"] .badge.route-unknown{background:#e8f1f8;border-color:#b9d2e4;color:#3d6079}
body[data-mode="day"] .srv-ops button.ghost{background:#eef5fa;color:#2c4f6b;border:1px solid #c3d9e8}
body[data-mode="day"] .srv-ops button.danger{background:#fde8ec;color:#b4233a;border:1px solid #f3b3c0}
/* Wallpaper + glass as switches, glass cards (20261227-17) */
.theme-switch{display:flex;align-items:center;justify-content:space-between;font-size:13px;margin-top:12px}
.theme-switch button{width:46px;height:26px;border-radius:999px;border:1px solid #27506e;background:#10293f;position:relative;cursor:pointer;padding:0;min-height:26px}
.theme-switch button i{position:absolute;left:3px;top:2px;width:20px;height:20px;border-radius:50%;background:#8fb3c7;transition:left .15s,background .15s}
.theme-switch button.on{background:#1d6fd1}.theme-switch button.on i{left:21px;background:#fff}
body[data-mode="day"] .theme-switch{color:#17344a}
body.wall{background:radial-gradient(900px 520px at 15% -10%,rgba(45,212,191,.35),transparent 60%),radial-gradient(900px 520px at 90% 0,rgba(59,130,246,.4),transparent 60%),linear-gradient(165deg,#04101d,#071a2c)}
body[data-mode="day"].wall{background:radial-gradient(900px 520px at 15% -10%,rgba(45,212,191,.35),transparent 60%),radial-gradient(900px 520px at 90% 0,rgba(59,130,246,.3),transparent 60%),linear-gradient(165deg,#eef6fb,#dcecf6)}
body.glass .card{background:rgba(16,44,66,.55);backdrop-filter:blur(14px) saturate(1.3);-webkit-backdrop-filter:blur(14px) saturate(1.3);border-color:rgba(120,190,230,.35);box-shadow:inset 0 1px 0 rgba(255,255,255,.12)}
body.glass .theme-menu,body.glass .pop{background:rgba(10,32,50,.82);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px)}
body[data-mode="day"].glass .card{background:rgba(255,255,255,.55);border-color:rgba(90,150,195,.4)}
body[data-mode="day"].glass .theme-menu,body[data-mode="day"].glass .pop{background:rgba(255,255,255,.75)}
/* Card height like reference screenshot (20261227-17): taller rows, more breathing room */
.srv-head{height:58px;flex-basis:58px}
.card-body{padding:18px 18px 20px}
.route-row{height:26px;flex-basis:26px;margin-bottom:16px}
.metric2{height:68px;flex-basis:68px}
.card-body>.dual+.dual{margin-top:14px}
.rates{margin-top:16px}.rate-line{height:30px;line-height:30px}.cum-line{height:26px;line-height:26px}
.latwrap{margin-top:16px;padding-top:16px}.lat-head{height:28px}.squares{margin-top:12px}
.foot2{margin-top:16px;padding-top:16px}.foot-line{height:26px}
@media(max-width:760px){.theme-menu{width:min(238px,86vw)}}
.grid .card{transition:border-color .18s ease,box-shadow .18s ease}
.grid .card:hover{border-color:#38bdf8;box-shadow:0 0 0 1px rgba(56,189,248,.85),0 0 22px rgba(56,189,248,.45)}
.ip-pill.stack-dual{border-color:#a855f7;color:#d8b4fe;background:rgba(88,28,135,.35)}
.ip-pill.stack-v6only{border-color:#2dd4bf;color:#5eead4;background:rgba(13,84,74,.35)}
body[data-mode="day"] .ip-pill.stack-dual{color:#7e22ce;background:#f3e8ff}
body[data-mode="day"] .ip-pill.stack-v6only{color:#0f766e;background:#ccfbf1}
/* Match reference card size (20261227-19): ~600 wide, ~485 tall in admin view
   (public view ~443, no ops row). Fixed row heights sum to 485 incl. borders:
   head 50 + body pad 32 + route 36 + metrics 64+10+64 + rates 14+26+24
   + latency 14+14+26+8+7 + foot 14+14+24 + ops 10+32 + borders 2 = 485. */
.wrap{max-width:1880px;padding:12px 16px 24px}
.grid{gap:16px}
.srv-head{height:50px;flex:0 0 50px;padding:10px 18px}
.srv-name{height:21px;line-height:21px;font-size:16px}
.card-body{padding:16px 18px}
.route-row{height:24px;flex:0 0 24px;margin:0 0 12px}
.metric2{height:64px;flex:0 0 64px}
.card-body>.dual+.dual{margin-top:10px}
.rates{margin-top:14px}
.rate-line{height:26px;line-height:26px}
.cum-line{height:22px;line-height:22px;margin-top:2px}
.latwrap{margin-top:14px;padding-top:14px}
.lat-head{height:26px}
.squares{margin-top:8px;height:7px}
.foot2{margin-top:14px;padding-top:14px}
.foot-line{height:24px}
.srv-ops{margin-top:10px;height:32px;flex:0 0 32px}
.srv-ops button{height:32px;min-height:32px}
@media(max-width:760px){
 .wrap{padding:10px 10px 20px}
 .grid{gap:10px}
 .srv-head{height:46px;flex-basis:46px;padding:9px 14px}
 .card-body{padding:12px 14px}
 .route-row{margin-bottom:10px}
 .metric2{height:58px;flex-basis:58px}
 .card-body>.dual+.dual{margin-top:8px}
 .rates{margin-top:10px}
 .latwrap{margin-top:10px;padding-top:10px}
 .foot2{margin-top:10px;padding-top:10px}
}
/* Card height compressed further (20261227-21): admin ~434, public ~396.
   head 48 + pad 28 + route 32 + metrics 56+8+56 + rates 12+24+20
   + latency 12+12+24+7+7 + foot 12+12+22 + ops 10+30 + borders 2 = 434. */
.srv-head{height:48px;flex:0 0 48px;padding:9px 16px}
.card-body{padding:14px 16px}
.route-row{height:22px;flex:0 0 22px;margin:0 0 10px}
.metric2{height:56px;flex:0 0 56px}
.card-body>.dual+.dual{margin-top:8px}
.rates{margin-top:12px}
.rate-line{height:24px;line-height:24px}
.cum-line{height:20px;line-height:20px;margin-top:0}
.latwrap{margin-top:12px;padding-top:12px}
.lat-head{height:24px}
.squares{margin-top:7px;height:7px}
.foot2{margin-top:12px;padding-top:12px}
.foot-line{height:22px}
.srv-ops{margin-top:10px;height:30px;flex:0 0 30px}
.srv-ops button{height:30px;min-height:30px}
.switch-row .sw-desc{display:block;font-size:12px;color:#8fb3c7;font-weight:400;margin-top:2px}
body[data-mode="day"] .switch-row .sw-desc{color:#5b7a90}
@media(max-width:760px){
 .srv-head{height:44px;flex-basis:44px;padding:8px 13px}
 .card-body{padding:11px 13px}
 .metric2{height:52px;flex-basis:52px}
 .rates{margin-top:9px}.latwrap{margin-top:9px;padding-top:9px}
 .foot2{margin-top:9px;padding-top:9px}
}
/* MX + hosted plain text (20261227-23): no boxes, same font size, aligned,
   color follows accent + day/night. */
.head{align-items:center;gap:10px}
.head .logo,.hosted{width:auto;height:auto;background:none;border:0;border-radius:0;box-shadow:none;padding:0;font-size:18px;line-height:1.2;font-weight:800;color:#38bdf8;display:inline-flex;align-items:center}
.head .logo:after{display:none}
.hosted{gap:6px;white-space:nowrap}
.hosted .cloud,.hosted b{color:inherit;font-size:inherit}
body[data-accent="teal"] .head .logo,body[data-accent="teal"] .hosted{background:none;color:#2dd4bf}
body[data-accent="purple"] .head .logo,body[data-accent="purple"] .hosted{background:none;color:#c084fc}
body[data-accent="green"] .head .logo,body[data-accent="green"] .hosted{background:none;color:#4ade80}
body[data-accent="orange"] .head .logo,body[data-accent="orange"] .hosted{background:none;color:#fb923c}
body[data-mode="day"] .head .logo,body[data-mode="day"] .hosted{background:none;color:#0369a1}
body[data-mode="day"][data-accent="teal"] .head .logo,body[data-mode="day"][data-accent="teal"] .hosted{color:#0f766e}
body[data-mode="day"][data-accent="purple"] .head .logo,body[data-mode="day"][data-accent="purple"] .hosted{color:#7e22ce}
body[data-mode="day"][data-accent="green"] .head .logo,body[data-mode="day"][data-accent="green"] .hosted{color:#15803d}
body[data-mode="day"][data-accent="orange"] .head .logo,body[data-mode="day"][data-accent="orange"] .hosted{color:#c2410c}
@media(max-width:760px){.head .logo,.hosted{font-size:15px}}
/* Day progress track + route badges (20261227-24): pale track/badges vanished on
   white glass cards (bar looked broken, badge looked like plain text), and a
   partly-measured route rendered one chip in the first column (misaligned).
   Darker track/empty squares/badge borders in day mode; route row always
   three equal slots (missing carrier = unknown placeholder in its slot). */
body[data-mode="day"] .metric2 .bar{background:#a9c6da;box-shadow:inset 0 0 0 1px rgba(51,86,110,.3)}
body[data-mode="day"].glass .metric2 .bar{background:rgba(70,106,132,.45)}
body[data-mode="day"] .squares i{background:#a9c6da}
body[data-mode="day"].glass .squares i{background:rgba(70,106,132,.4)}
body[data-mode="day"] .route-row .badge{background:#dbe9f4;border:1px solid #7fa8c4;color:#2c4f6b}
body[data-mode="day"] .badge.route-normal,body[data-mode="day"] .badge.route-intl,body[data-mode="day"] .badge.route-unknown{background:#dbe9f4;border-color:#7fa8c4;color:#2c4f6b}
.route-row{grid-template-columns:repeat(3,minmax(0,1fr))}
.route-row .badge{width:100%;box-sizing:border-box}
.route-row .badge.route-single{grid-column:1/-1}
/* Card height compressed again (20261227-24): admin ~434 -> ~377, public ~339.
   head 44 + pad 22 + route 28 + metrics 50+6+50 + rates 9+22+18
   + latency 9+9+22+5+7 + foot 9+9+20 + ops 8+28 + borders 2 = 377. */
.srv-head{height:44px;flex:0 0 44px;padding:8px 16px}
.card-body{padding:11px 16px}
.route-row{height:20px;flex:0 0 20px;margin:0 0 8px}
.metric2{height:50px;flex:0 0 50px}
.m2-head{height:18px;line-height:18px}
.metric2 .bar{margin-top:6px}
.m2-detail{height:14px;line-height:14px;margin-top:3px}
.card-body>.dual+.dual{margin-top:6px}
.rates{margin-top:9px}
.rate-line{height:22px;line-height:22px}
.cum-line{height:18px;line-height:18px}
.latwrap{margin-top:9px;padding-top:9px}
.lat-head{height:22px}
.squares{margin-top:5px}
.foot2{margin-top:9px;padding-top:9px}
.foot-line{height:20px}
.srv-ops{margin-top:8px;height:28px;flex:0 0 28px}
.srv-ops button{height:28px;min-height:28px}
@media(max-width:760px){
 .srv-head{height:42px;flex-basis:42px;padding:7px 13px}
 .card-body{padding:10px 13px}
 .metric2{height:48px;flex-basis:48px}
 .rates{margin-top:8px}.latwrap{margin-top:8px;padding-top:8px}
 .foot2{margin-top:8px;padding-top:8px}
}

/* Globe top panel (20261227-39, mockup probe-globe-big-20261227z): big 368px globe, 3x2 stats
   left, dot-matrix globe right, contained in the panel (no overflow onto
   cards). Marker labels are HTML chips over the canvas. */
.top-panel{display:grid;grid-template-columns:minmax(0,1fr) 392px;gap:14px;align-items:center;background:linear-gradient(165deg,rgba(13,42,63,.92),rgba(10,34,54,.92));border:1px solid #1d4258;border-radius:16px;padding:14px 18px;margin:6px 0 12px}
.top-stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.top-stat{background:rgba(16,52,78,.72);border:1px solid #24506e;border-radius:12px;padding:11px 14px;min-width:0}
.top-stat span{display:block;color:#8fb3c7;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.top-stat b{display:block;margin-top:5px;font-size:21px;line-height:1.15;font-weight:800;color:#f2f9fd;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums}
.globe-box{display:flex;flex-direction:column;align-items:center;gap:5px;min-width:0}
.globe-wrap{position:relative;width:min(368px,100%);aspect-ratio:1}
.globe-wrap canvas{display:block;width:100%;height:100%;cursor:grab;touch-action:pan-y;user-select:none;-webkit-user-select:none}
.globe-wrap canvas.dragging{cursor:grabbing}
.globe-tag{position:absolute;transform:translate(-50%,-130%);background:linear-gradient(160deg,rgba(40,80,110,.55),rgba(8,28,46,.68));backdrop-filter:blur(10px) saturate(1.5);-webkit-backdrop-filter:blur(10px) saturate(1.5);border:1px solid rgba(245,197,66,.7);box-shadow:inset 0 1px 0 rgba(255,255,255,.25),0 6px 18px rgba(2,12,24,.4);color:#f5d67a;border-radius:8px;padding:2px 9px;font-size:12px;font-weight:700;white-space:nowrap;pointer-events:none;z-index:2}
.globe-on{color:#2ee6a8;font-size:13px;font-weight:700;white-space:nowrap}
body.glass .top-panel{background:rgba(16,44,66,.55);backdrop-filter:blur(14px) saturate(1.3);-webkit-backdrop-filter:blur(14px) saturate(1.3);border-color:rgba(120,190,230,.35)}
body[data-mode="day"] .top-panel{background:linear-gradient(165deg,#ffffff,#f2f8fc);border-color:#c3d9e8}
body[data-mode="day"].glass .top-panel{background:rgba(255,255,255,.55);border-color:rgba(90,150,195,.4)}
body[data-mode="day"] .top-stat{background:#eef5fa;border-color:#c3d9e8}
body[data-mode="day"] .top-stat span{color:#466a84}
body[data-mode="day"] .top-stat b{color:#17344a}
body[data-mode="day"] .globe-tag{background:rgba(255,255,255,.94);border-color:#d97706;color:#92400e}
body[data-mode="day"] .globe-on{color:#047857}
@media(max-width:1023px){.top-panel{grid-template-columns:minmax(0,1fr) 264px;padding:12px}.top-stat b{font-size:18px}.globe-wrap{width:min(240px,100%)}}
@media(max-width:760px){
 .top-panel{grid-template-columns:minmax(0,1fr);gap:12px;padding:14px;border-radius:15px}
 .top-stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
 .top-stat{padding:11px 13px;border-radius:11px}.top-stat span{font-size:12px}.top-stat b{font-size:19px;margin-top:5px}
 .globe-wrap{width:min(280px,78vw)}
}

/* Visitor dual-IP bar (20261227-32, mockup probe-visitor-dualip-20261227x):
   domestic exit (browser -> CN echo) + foreign exit (CF visitor) +
   browser/OS, three boxes in one panel above the globe panel. */
.visitor-panel{background:linear-gradient(165deg,rgba(13,42,63,.92),rgba(10,34,54,.92));border:1px solid #1d4258;border-radius:12px;padding:8px 10px;margin:4px 0 8px}
.visitor-grid{display:grid;grid-template-columns:minmax(0,1.12fr) minmax(0,1.12fr) minmax(0,.58fr) minmax(0,.92fr);gap:8px}
.vis-box{display:flex;align-items:center;gap:10px;background:rgba(16,52,78,.72);border:1px solid #24506e;border-radius:10px;padding:7px 12px;min-width:0}
.vis-box .vis-lab{color:#2dd4bf;font-weight:700;font-size:13px;white-space:nowrap}
.vis-box .vis-ip{font-size:15px;font-weight:800;color:#f2f9fd;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums;min-width:0}
.vis-cap{margin-left:auto;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:700;white-space:nowrap;color:#fff}
.vis-cap.cn{background:linear-gradient(145deg,#16a34a,#15803d)}
.vis-cap.fg{background:linear-gradient(145deg,#2563eb,#1d4ed8)}
.vis-ua{display:grid;grid-template-columns:1fr 1fr;gap:0;padding:6px 12px}
.vis-isp{grid-template-columns:1fr}
.vis-ua>div{min-width:0}
.vis-ua>div+div{border-left:1px solid rgba(120,170,205,.35);padding-left:12px}
.vis-ua span{display:block;color:#8fb3c7;font-size:11px;white-space:nowrap}
.vis-ua b{display:block;margin-top:1px;font-size:13px;font-weight:800;color:#f2f9fd;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
body[data-accent="blue"] .vis-box .vis-lab{color:#38bdf8}
body[data-accent="purple"] .vis-box .vis-lab{color:#c084fc}
body[data-accent="green"] .vis-box .vis-lab{color:#4ade80}
body[data-accent="orange"] .vis-box .vis-lab{color:#fb923c}
body[data-mode="day"] .visitor-panel{background:linear-gradient(165deg,#ffffff,#f2f8fc);border-color:#c3d9e8}
body[data-mode="day"] .vis-box{background:#eef5fa;border-color:#c3d9e8}
body[data-mode="day"] .vis-box .vis-ip,body[data-mode="day"] .vis-ua b{color:#17344a}
body[data-mode="day"] .vis-ua span{color:#466a84}
body[data-mode="day"] .vis-box .vis-lab{color:#0f766e}
body[data-mode="day"][data-accent="blue"] .vis-box .vis-lab{color:#0369a1}
body[data-mode="day"][data-accent="purple"] .vis-box .vis-lab{color:#7e22ce}
body[data-mode="day"][data-accent="green"] .vis-box .vis-lab{color:#15803d}
body[data-mode="day"][data-accent="orange"] .vis-box .vis-lab{color:#c2410c}
@media(max-width:1023px){.visitor-grid{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}}
@media(max-width:760px){
 .visitor-panel{padding:8px 10px 9px;border-radius:12px}
 .visitor-grid{grid-template-columns:minmax(0,1fr);gap:7px}
 .vis-box{padding:7px 11px;gap:8px}.vis-box .vis-ip{font-size:14px}.vis-box .vis-lab{font-size:13px}
 .vis-cap{padding:2px 9px;font-size:12px}
}
/* Frosted glass everywhere (20261227-32): cards, panels and every submenu
   (theme menu, hover pop, settings/limit modal, login card) translucent
   with backdrop blur + top highlight; day mode white glass. */
body.glass .card,body.glass .top-panel,body.glass .visitor-panel{background:linear-gradient(160deg,rgba(38,84,120,.42),rgba(12,38,60,.5));backdrop-filter:blur(18px) saturate(1.55);-webkit-backdrop-filter:blur(18px) saturate(1.55);border-color:rgba(140,205,240,.38);box-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 10px 30px rgba(2,12,24,.28)}
body.glass .theme-menu,body.glass .pop,body.glass .modal,body.glass .loginCard{background:linear-gradient(160deg,rgba(34,76,110,.55),rgba(10,32,52,.62));backdrop-filter:blur(22px) saturate(1.6);-webkit-backdrop-filter:blur(22px) saturate(1.6);border-color:rgba(140,205,240,.42);box-shadow:inset 0 1px 0 rgba(255,255,255,.18),0 24px 60px rgba(2,12,24,.45)}
body.glass .modalwrap,body.glass #lockwrap{background:rgba(4,14,26,.45);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}
body.glass .top-stat,body.glass .vis-box{background:rgba(70,130,175,.28);border-color:rgba(140,205,240,.3);box-shadow:inset 0 1px 0 rgba(255,255,255,.12)}
body.glass .theme-btn,body.glass .manage-btn,body.glass .srv-ops button{background:rgba(50,105,150,.38);border-color:rgba(140,205,240,.4);backdrop-filter:blur(12px) saturate(1.4);-webkit-backdrop-filter:blur(12px) saturate(1.4)}
body.glass .theme-seg button,body.glass .seg button,body.glass .switch-row{background:rgba(50,105,150,.3);border-color:rgba(140,205,240,.32)}
body.glass .modal input,body.glass .modal select,body.glass .loginCard input{background:rgba(8,28,46,.55);border-color:rgba(140,205,240,.4)}
body[data-mode="day"].glass .card,body[data-mode="day"].glass .top-panel,body[data-mode="day"].glass .visitor-panel{background:linear-gradient(160deg,rgba(255,255,255,.62),rgba(226,240,250,.5));border-color:rgba(90,150,195,.42);box-shadow:inset 0 1px 0 rgba(255,255,255,.75),0 10px 30px rgba(23,52,74,.12)}
body[data-mode="day"].glass .theme-menu,body[data-mode="day"].glass .pop,body[data-mode="day"].glass .modal,body[data-mode="day"].glass .loginCard{background:linear-gradient(160deg,rgba(255,255,255,.72),rgba(230,243,252,.62));border-color:rgba(90,150,195,.45);box-shadow:inset 0 1px 0 rgba(255,255,255,.85),0 24px 60px rgba(23,52,74,.22)}
body[data-mode="day"].glass .modalwrap,body[data-mode="day"].glass #lockwrap{background:rgba(190,215,235,.4)}
body[data-mode="day"].glass .top-stat,body[data-mode="day"].glass .vis-box{background:rgba(255,255,255,.5);border-color:rgba(90,150,195,.38)}
body[data-mode="day"].glass .theme-btn,body[data-mode="day"].glass .manage-btn,body[data-mode="day"].glass .srv-ops button{background:rgba(255,255,255,.55);border-color:rgba(90,150,195,.45)}
body[data-mode="day"].glass .theme-seg button,body[data-mode="day"].glass .seg button,body[data-mode="day"].glass .switch-row{background:rgba(255,255,255,.5);border-color:rgba(90,150,195,.4)}
body[data-mode="day"].glass .modal input,body[data-mode="day"].glass .modal select,body[data-mode="day"].glass .loginCard input{background:rgba(255,255,255,.72);border-color:rgba(90,150,195,.45)}

/* Stats fill (20261227-37, mockup probe-stats-fill-20261227y): summary
   strip + icon/progress/sparkline/split detail on the 3x2 top stats. */
.top-left{min-width:0}
.top-summary{display:flex;align-items:center;gap:0;flex-wrap:wrap;border-radius:11px;padding:7px 12px;margin-bottom:10px;font-size:13px;white-space:nowrap}
.top-summary .ts-item{padding:0 13px;border-left:1px solid rgba(120,130,145,.35);font-variant-numeric:tabular-nums}
.top-summary .ts-item:first-child{padding-left:0;border-left:0;font-weight:700}
.top-summary .ts-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:1px}
.top-stat{position:relative;min-height:104px}
.top-stat .ts-ic{position:absolute;top:10px;right:11px;width:30px;height:30px;border-radius:50%;display:flex;align-items:center;justify-content:center;border:1px solid rgba(120,130,145,.45)}
.top-stat .ts-ic .ic{width:16px;height:16px;margin:0}
.top-stat .ts-bar{height:6px;border-radius:99px;margin-top:12px;overflow:hidden;display:flex}
.top-stat .ts-bar i{display:block;height:100%;border-radius:99px}
.top-stat .ts-detail{margin-top:7px;font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums}
.top-stat .ts-spark{display:flex;align-items:flex-end;gap:8px;margin-top:8px}
.top-stat .ts-spark svg{flex:1;min-width:0;height:26px;display:block}
.top-stat .ts-peak{font-size:12px;white-space:nowrap;font-variant-numeric:tabular-nums}
@media(max-width:1023px){.top-stat{min-height:96px}.top-summary{font-size:12px}.top-summary .ts-item{padding:0 9px}}
@media(max-width:760px){
 .top-summary{padding:7px 10px;row-gap:4px}
 .top-summary .ts-item{padding:0 8px}
 .top-stat{min-height:94px;padding:10px 12px}
 .top-stat .ts-ic{width:26px;height:26px;top:8px;right:8px}
 .top-stat .ts-detail,.top-stat .ts-peak{font-size:11px}
}
/* Gray-white frosted glass overall (20261227-37): every surface, submenu
   and state in gray/white glass regardless of stored theme/accent; only
   tiny semantic dots (online/warn/over) keep a muted colour. The globe
   itself stays blue (20261227-38): blue ocean, cyan land, gold markers. */
body,body.wall,body[data-mode="day"],body[data-mode="day"].wall{
 background:radial-gradient(900px 520px at 12% -10%,rgba(255,255,255,.95),transparent 60%),
 radial-gradient(900px 520px at 92% 0,rgba(205,213,222,.75),transparent 62%),
 linear-gradient(165deg,#f4f6f8,#e7ebef);color:#303842}
.head:after{background:linear-gradient(90deg,transparent,rgba(130,142,156,.55),rgba(170,180,192,.35),transparent)}
.head .logo,.hosted,body[data-accent] .head .logo,body[data-accent] .hosted,
body[data-mode="day"] .head .logo,body[data-mode="day"] .hosted{background:none;color:#3c4653}
.sub,.head-sum,.m2-detail,.cum-line,.theme-menu h5,.f-label,.switch-row .sw-desc,
.top-stat span,.top-stat .ts-detail,.top-stat .ts-peak,.vis-ua span,.pop .pop-route{color:#6d7886}
body.glass .card,body.glass .top-panel,body.glass .visitor-panel,
body[data-mode="day"].glass .card,body[data-mode="day"].glass .top-panel,body[data-mode="day"].glass .visitor-panel,
.card,.top-panel,.visitor-panel{
 background:linear-gradient(160deg,rgba(255,255,255,.68),rgba(238,242,245,.52));
 backdrop-filter:blur(18px) saturate(1.05);-webkit-backdrop-filter:blur(18px) saturate(1.05);
 border:1px solid rgba(165,176,188,.55);
 box-shadow:inset 0 1px 0 rgba(255,255,255,.9),0 10px 30px rgba(70,82,96,.13);color:#303842}
body.glass .top-stat,body.glass .vis-box,body[data-mode="day"].glass .top-stat,body[data-mode="day"].glass .vis-box,
.top-stat,.vis-box,.top-summary{
 background:linear-gradient(160deg,rgba(255,255,255,.62),rgba(240,244,247,.45));
 backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
 border:1px solid rgba(165,176,188,.5);box-shadow:inset 0 1px 0 rgba(255,255,255,.85);color:#303842}
.top-stat b,.vis-box .vis-ip,.vis-ua b,.cum-line b{color:#252d37}
.top-summary{color:#4a545f}.top-summary .ts-item:first-child{color:#252d37}
.top-summary .ts-dot{background:#58a37c;box-shadow:0 0 0 3px rgba(88,163,124,.18)}
.top-stat .ts-ic{color:#5d6876;background:rgba(255,255,255,.55)}
.top-stat .ts-bar{background:rgba(150,160,172,.32);box-shadow:inset 0 0 0 1px rgba(110,122,136,.18)}
.top-stat .ts-bar i{background:linear-gradient(90deg,#6f7b89,#9aa6b3)}
.top-stat .ts-bar i.rx{background:linear-gradient(90deg,#5f6b79,#8793a1)}
.top-stat .ts-bar i.tx{background:linear-gradient(90deg,#b7c0ca,#ccd3db)}
.srv-head,.latwrap,.foot2{border-color:rgba(165,176,188,.45)}
.grid .card:hover{border-color:#8d99a8;box-shadow:0 0 0 1px rgba(120,132,147,.55),0 12px 34px rgba(70,82,96,.18)}
.ic,.rate-line .arr,.cum-line>span{color:#5d6876}
.rate-line b,.foot-line b.on,body[data-accent] .rate-line b,body[data-accent] .foot-line b.on{color:#39434f}
.foot-line b.off{color:#8a95a2}
.metric2 .bar,body[data-mode="day"] .metric2 .bar,body[data-mode="day"].glass .metric2 .bar{
 background:rgba(150,160,172,.38);box-shadow:inset 0 0 0 1px rgba(110,122,136,.22)}
.metric2 .bar i,body[data-accent] .metric2 .bar i{background:linear-gradient(90deg,#6f7b89,#9aa6b3)}
.metric2 .bar i.warn{background:#c2a15a}.metric2 .bar i.over{background:#c46a72}
.m2-head b.warn{color:#9a7a34}.m2-head b.over{color:#b04a54}
.squares i,body[data-mode="day"] .squares i,body[data-mode="day"].glass .squares i{background:rgba(150,160,172,.45)}
.squares i.g,body[data-accent] .squares i.g{background:#7d8a97}
.squares i.y{background:#c2a15a}.squares i.r{background:#c46a72}
.dot,body[data-accent] .dot{background:#58a37c;box-shadow:0 0 0 3px rgba(88,163,124,.16)}
.dot.off{background:#b6bfc9;box-shadow:none}
.ip-pill,body[data-accent] .ip-pill,.ip-pill.stack-dual,.ip-pill.stack-v6only,
body[data-mode="day"] .ip-pill,body[data-mode="day"] .ip-pill.stack-dual,body[data-mode="day"] .ip-pill.stack-v6only{
 color:#46515e;border:1px solid rgba(130,142,156,.65);background:rgba(255,255,255,.58)}
.route-row .badge,body[data-mode="day"] .route-row .badge,
.badge.route-gia,.badge.route-cu9929,.badge.route-cmi,.badge.route-cmin2,
.badge.route-cngt,.badge.route-cn2mix,.badge.route-normal,.badge.route-intl,.badge.route-unknown,
body[data-mode="day"] .badge.route-gia,body[data-mode="day"] .badge.route-cu9929,
body[data-mode="day"] .badge.route-cmi,body[data-mode="day"] .badge.route-cmin2,
body[data-mode="day"] .badge.route-normal,body[data-mode="day"] .badge.route-intl,body[data-mode="day"] .badge.route-unknown{
 background:rgba(255,255,255,.55);border:1px solid rgba(140,152,166,.55);color:#46515e}
.badge.route-gia,.badge.route-cu9929,.badge.route-cmin2{font-weight:800;color:#252d37;border-color:rgba(105,117,131,.75)}
.lat-pill,body[data-mode="day"] .lat-pill{border:1px solid rgba(130,142,156,.6);color:#46515e;background:rgba(255,255,255,.58)}
.lat-pill.y,body[data-mode="day"] .lat-pill.y{border-color:#c2a15a;color:#8a6d2c;background:rgba(250,244,226,.75)}
.lat-pill.r,body[data-mode="day"] .lat-pill.r{border-color:#c46a72;color:#a03d47;background:rgba(250,233,234,.78)}
.lat-pill.gray,body[data-mode="day"] .lat-pill.gray{border-color:#aeb8c3;color:#7c8795;background:rgba(255,255,255,.5)}
.vis-box .vis-lab,body[data-accent] .vis-box .vis-lab,body[data-mode="day"] .vis-box .vis-lab{color:#5d6876}
.vis-cap.cn,.vis-cap.fg{background:linear-gradient(145deg,#778391,#5f6b79);color:#fff}
.vis-ua>div+div{border-left-color:rgba(140,152,166,.45)}
.globe-on,body[data-mode="day"] .globe-on{color:#4c7d64}
.globe-tag,body[data-mode="day"] .globe-tag{
 background:linear-gradient(160deg,rgba(16,72,120,.72),rgba(6,38,72,.78));
 border:1px solid rgba(245,197,66,.75);color:#ffe9a8;
 box-shadow:inset 0 1px 0 rgba(255,255,255,.35),0 6px 18px rgba(8,47,90,.35)}
body.glass .theme-btn,body.glass .manage-btn,body.glass .srv-ops button,
.theme-btn,.manage-btn,.srv-ops button,.srv-ops button.ghost{
 background:rgba(255,255,255,.58);border:1px solid rgba(140,152,166,.55);color:#39434f;
 backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
.srv-ops button.danger,body[data-mode="day"] .srv-ops button.danger{
 background:rgba(250,238,239,.72);border:1px solid rgba(196,106,114,.5);color:#a03d47}
body.glass .theme-menu,body.glass .pop,body.glass .modal,body.glass .loginCard,
body[data-mode="day"].glass .theme-menu,body[data-mode="day"].glass .pop,
body[data-mode="day"].glass .modal,body[data-mode="day"].glass .loginCard,
.theme-menu,.pop,.modal,.loginCard{
 background:linear-gradient(160deg,rgba(255,255,255,.78),rgba(240,244,247,.66));
 backdrop-filter:blur(22px) saturate(1.05);-webkit-backdrop-filter:blur(22px) saturate(1.05);
 border:1px solid rgba(155,167,180,.6);color:#303842;
 box-shadow:inset 0 1px 0 rgba(255,255,255,.92),0 24px 60px rgba(70,82,96,.22)}
body.glass .modalwrap,body.glass #lockwrap,.modalwrap,#lockwrap{
 background:rgba(120,132,147,.28);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}
.pop .prow2{border-color:rgba(165,176,188,.45)}
body.glass .theme-seg button,body.glass .seg button,body.glass .switch-row,
.theme-seg button,.seg button,.switch-row{
 background:rgba(255,255,255,.55);border:1px solid rgba(155,167,180,.5);color:#46515e}
.theme-seg button.on,.seg button.on,body[data-mode="day"] .theme-seg button.on,body[data-mode="day"] .seg button.on{
 background:linear-gradient(145deg,#6b7684,#525d6a);border-color:#525d6a;color:#fff}
.seg button.on.red,body[data-mode="day"] .seg button.on.red{
 background:rgba(250,233,234,.85);color:#a03d47;border-color:rgba(196,106,114,.55)}
.theme-swatches button{filter:grayscale(1);opacity:.75}
.theme-swatches button.on{border-color:#525d6a;box-shadow:0 0 0 2px rgba(82,93,106,.3);opacity:1}
.theme-switch button{background:rgba(205,213,222,.8);border-color:rgba(140,152,166,.55)}
.theme-switch button i{background:#fff}
.theme-switch button.on{background:#6b7684}.theme-switch button.on i{background:#fff}
.switch{background:rgba(205,213,222,.85)}
.switch.on{background:#6b7684}
body.glass .modal input,body.glass .modal select,body.glass .loginCard input,
input,select,code,.add .cmd-row code{
 background:rgba(255,255,255,.72);border:1px solid rgba(155,167,180,.55);color:#303842;color-scheme:light}
.modal .save,.loginBtn{background:linear-gradient(145deg,#6b7684,#4c5765);color:#fff;border:0}
.modal .note{color:#a03d47}
.loginCard h3,.loginHead h2,.modal h2{color:#252d37}
.loginMsg{color:#a03d47}

/* Separate latency / loss hovers + day/night icon toggle (20261227-41):
   hovering the latency column shows only per-carrier latency, hovering
   the loss column shows only per-carrier loss. Day = gray-white frosted
   glass (above), night = deep gray-black frosted glass. Toggle is
   icon-only (sun / moon), no text. */
.lat-col{position:relative;min-width:0;overflow:visible}
.lat-col:hover,.lat-col:focus-within{z-index:7}
.lat-col .pop{width:min(280px,calc(100vw - 48px));bottom:calc(100% + 8px)}
.lat-col-loss .pop{left:auto;right:0}
.pop,body.glass .pop,body[data-mode="day"].glass .pop{
 background:linear-gradient(160deg,rgba(255,255,255,.96),rgba(240,244,247,.92))}
.mode-seg{display:flex;align-items:center;gap:2px;padding:2px;border-radius:9px;
 background:rgba(255,255,255,.58);border:1px solid rgba(140,152,166,.55);
 backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
.mode-seg button{width:36px;height:24px;min-height:24px;padding:0;border:0;border-radius:7px;
 background:transparent;color:#7c8795;display:flex;align-items:center;justify-content:center;cursor:pointer}
.mode-seg button svg{width:16px;height:16px;display:block}
.mode-seg button.on{background:linear-gradient(145deg,#6b7684,#525d6a);color:#fff;
 box-shadow:0 2px 8px rgba(70,82,96,.35)}
/* Night colours unified deep gray-black (20261227-51): background,
   cards, panels, pills, bars, toggle, buttons and submenus all neutral
   deep gray-black frosted glass (same black as settings accents);
   only online/warn/over/danger keep a muted semantic colour and the
   globe itself stays blue. */
body[data-mode="night"],body[data-mode="night"].wall{
 background:radial-gradient(900px 520px at 12% -10%,rgba(160,168,178,.14),transparent 60%),
 radial-gradient(900px 520px at 92% 0,rgba(160,168,178,.08),transparent 62%),
 linear-gradient(165deg,#141619,#1e2126);color:#e2e8f0}
body[data-mode="night"] .head:after{background:linear-gradient(90deg,transparent,rgba(160,168,178,.55),rgba(160,168,178,.18),transparent)}
body[data-mode="night"] .head .logo,body[data-mode="night"] .hosted{background:none;color:#e2e8f0}
body[data-mode="night"] .sub,body[data-mode="night"] .head-sum,body[data-mode="night"] .m2-detail,
body[data-mode="night"] .cum-line,body[data-mode="night"] .f-label,body[data-mode="night"] .switch-row .sw-desc,
body[data-mode="night"] .top-stat span,body[data-mode="night"] .top-stat .ts-detail,
body[data-mode="night"] .top-stat .ts-peak,body[data-mode="night"] .vis-ua span,
body[data-mode="night"] .pop .pop-route{color:#9aa3ad}
body[data-mode="night"].glass .card,body[data-mode="night"].glass .top-panel,
body[data-mode="night"].glass .visitor-panel,body[data-mode="night"] .card,
body[data-mode="night"] .top-panel,body[data-mode="night"] .visitor-panel{
 background:linear-gradient(160deg,rgba(43,47,53,.62),rgba(28,31,36,.55));
 backdrop-filter:blur(18px) saturate(1.05);-webkit-backdrop-filter:blur(18px) saturate(1.05);
 border:1px solid rgba(160,168,178,.32);
 box-shadow:inset 0 1px 0 rgba(255,255,255,.12),0 10px 30px rgba(0,0,0,.4);color:#e2e8f0}
body[data-mode="night"] .top-stat,body[data-mode="night"] .vis-box,body[data-mode="night"] .top-summary{
 background:linear-gradient(160deg,rgba(52,57,64,.5),rgba(34,38,44,.45));
 border:1px solid rgba(160,168,178,.28);
 box-shadow:inset 0 1px 0 rgba(255,255,255,.1);color:#e2e8f0}
body[data-mode="night"] .top-stat b,body[data-mode="night"] .vis-box .vis-ip,
body[data-mode="night"] .vis-ua b,body[data-mode="night"] .cum-line b{color:#f5f7f9}
body[data-mode="night"] .top-summary{color:#aeb6bf}
body[data-mode="night"] .top-summary .ts-item:first-child{color:#f5f7f9}
body[data-mode="night"] .top-stat .ts-ic{color:#e2e8f0;background:rgba(255,255,255,.08)}
body[data-mode="night"] .top-stat .ts-bar{background:rgba(160,168,178,.18);box-shadow:inset 0 0 0 1px rgba(160,168,178,.18)}
body[data-mode="night"] .top-stat .ts-bar i{background:linear-gradient(90deg,#6b7684,#cfd6dd)}
body[data-mode="night"] .top-stat .ts-bar i.rx{background:linear-gradient(90deg,#778391,#cfd6dd)}
body[data-mode="night"] .top-stat .ts-bar i.tx{background:linear-gradient(90deg,#4a525c,#8a95a2)}
body[data-mode="night"] .srv-head,body[data-mode="night"] .latwrap,body[data-mode="night"] .foot2{border-color:rgba(160,168,178,.22)}
body[data-mode="night"] .grid .card:hover{border-color:#cfd6dd;box-shadow:0 0 0 1px rgba(174,182,191,.7),0 0 22px rgba(174,182,191,.35)}
body[data-mode="night"] .ic,body[data-mode="night"] .rate-line .arr,body[data-mode="night"] .cum-line>span{color:#aeb6bf}
body[data-mode="night"] .rate-line b,body[data-mode="night"] .foot-line b.on{color:#cfd6dd}
body[data-mode="night"] .foot-line b.off{color:#7c8795}
body[data-mode="night"] .metric2 .bar{background:rgba(160,168,178,.18);box-shadow:inset 0 0 0 1px rgba(160,168,178,.16)}
body[data-mode="night"] .metric2 .bar i{background:linear-gradient(90deg,#6b7684,#cfd6dd)}
body[data-mode="night"] .metric2 .bar i.warn{background:#d9b45c}
body[data-mode="night"] .metric2 .bar i.over{background:#e08a93}
body[data-mode="night"] .m2-head b.warn{color:#d9b45c}body[data-mode="night"] .m2-head b.over{color:#e08a93}
body[data-mode="night"] .squares i{background:rgba(160,168,178,.22)}
body[data-mode="night"] .squares i.g{background:#cfd6dd}
body[data-mode="night"] .squares i.y{background:#d9b45c}
body[data-mode="night"] .squares i.r{background:#e08a93}
body[data-mode="night"] .dot{background:#58a37c;box-shadow:0 0 0 3px rgba(88,163,124,.18)}
body[data-mode="night"] .dot.off{background:#6b7684;box-shadow:none}
body[data-mode="night"] .ip-pill,body[data-mode="night"] .ip-pill.stack-dual,body[data-mode="night"] .ip-pill.stack-v6only{
 color:#cfd6dd;border:1px solid rgba(174,182,191,.55);background:rgba(255,255,255,.06)}
body[data-mode="night"] .route-row .badge,body[data-mode="night"] .badge.route-gia,
body[data-mode="night"] .badge.route-cu9929,body[data-mode="night"] .badge.route-cmi,
body[data-mode="night"] .badge.route-cmin2,body[data-mode="night"] .badge.route-cngt,
body[data-mode="night"] .badge.route-cn2mix,body[data-mode="night"] .badge.route-normal,
body[data-mode="night"] .badge.route-intl,body[data-mode="night"] .badge.route-unknown{
 background:rgba(255,255,255,.05);border:1px solid rgba(160,168,178,.35);color:#aeb6bf}
body[data-mode="night"] .badge.route-gia,body[data-mode="night"] .badge.route-cu9929,
body[data-mode="night"] .badge.route-cmin2{font-weight:800;color:#f5f7f9;border-color:rgba(207,214,221,.65)}
body[data-mode="night"] .lat-pill{border:1px solid rgba(160,168,178,.55);color:#cfd6dd;background:rgba(255,255,255,.05)}
body[data-mode="night"] .lat-pill.y{border-color:#d9b45c;color:#d9b45c;background:rgba(58,42,10,.5)}
body[data-mode="night"] .lat-pill.r{border-color:#e08a93;color:#e08a93;background:rgba(66,22,34,.5)}
body[data-mode="night"] .lat-pill.gray{border-color:#6b7684;color:#9aa3ad;background:rgba(255,255,255,.04)}
body[data-mode="night"] .vis-box .vis-lab{color:#cfd6dd}
body[data-mode="night"] .vis-cap.cn{background:linear-gradient(145deg,#2b333d,#141a21);color:#fff}
body[data-mode="night"] .vis-cap.fg{background:linear-gradient(145deg,#2b333d,#141a21);color:#fff}
body[data-mode="night"] .vis-ua>div+div{border-left-color:rgba(160,168,178,.3)}
body[data-mode="night"] .globe-on{color:#58a37c}
body[data-mode="night"] .mode-seg{background:rgba(28,31,36,.6);border-color:rgba(160,168,178,.4)}
body[data-mode="night"] .mode-seg button{color:#9aa3ad}
body[data-mode="night"] .mode-seg button.on{background:linear-gradient(145deg,#2b333d,#141a21);color:#fff;
 box-shadow:inset 0 0 0 1px rgba(255,255,255,.28),0 2px 10px rgba(0,0,0,.5)}
body[data-mode="night"] .manage-btn,body[data-mode="night"] .add .cmd-row button,body[data-mode="night"] .srv-ops button,
body[data-mode="night"] .srv-ops button.ghost{
 background:rgba(43,47,53,.6);border:1px solid rgba(160,168,178,.4);color:#e2e8f0;
 backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
body[data-mode="night"] .srv-ops button.danger{background:rgba(90,36,48,.6);border:1px solid rgba(224,138,147,.45);color:#e8a0a8}
body[data-mode="night"] .pop,body[data-mode="night"].glass .pop,body[data-mode="night"] .modal,
body[data-mode="night"] .loginCard{
 background:linear-gradient(160deg,rgba(34,38,44,.94),rgba(22,25,29,.92));
 backdrop-filter:blur(22px) saturate(1.05);-webkit-backdrop-filter:blur(22px) saturate(1.05);
 border:1px solid rgba(160,168,178,.4);color:#e2e8f0;
 box-shadow:inset 0 1px 0 rgba(255,255,255,.12),0 24px 60px rgba(0,0,0,.55)}
body[data-mode="night"] .modalwrap,body[data-mode="night"] #lockwrap{background:rgba(0,0,0,.55)}
body[data-mode="night"] .pop .prow2{border-color:rgba(160,168,178,.22)}
body[data-mode="night"] .seg button,body[data-mode="night"] .switch-row{
 background:rgba(43,47,53,.55);border:1px solid rgba(160,168,178,.35);color:#e2e8f0}
body[data-mode="night"] .seg button.on{background:linear-gradient(145deg,#2b333d,#141a21);border-color:transparent;color:#fff;box-shadow:inset 0 0 0 1px rgba(255,255,255,.28)}
body[data-mode="night"] .seg button.on.red{background:rgba(90,36,48,.7);color:#e8a0a8;border-color:rgba(224,138,147,.5)}
body[data-mode="night"] .switch{background:rgba(160,168,178,.3)}
body[data-mode="night"] .switch.on{background:#232a33;box-shadow:inset 0 0 0 1px rgba(255,255,255,.28)}
body[data-mode="night"] input,body[data-mode="night"] select,body[data-mode="night"] code{
 background:rgba(18,20,23,.75);border:1px solid rgba(160,168,178,.4);color:#e2e8f0;color-scheme:dark}
body[data-mode="night"] .modal .save,body[data-mode="night"] .loginBtn{
 background:linear-gradient(145deg,#2b333d,#141a21);color:#fff;border:0}
body[data-mode="night"] .modal .note,body[data-mode="night"] .loginMsg{color:#e8a0a8}
body[data-mode="night"] .loginCard h3,body[data-mode="night"] .loginHead h2,
body[data-mode="night"] .modal h2{color:#f5f7f9}
body[data-mode="night"] .empty{color:#9aa3ad}
body[data-mode="night"] .tbar{background:rgba(160,168,178,.18)}
body[data-mode="night"] .tbar i{background:linear-gradient(90deg,#6b7684,#aeb6bf)}

/* Merged settings + traffic-limit modal, shrunk 20261227-47 (640->520 wide, rows 46->36) (20261227-44, mockup
   probe-settings-merge-20261227ab): one dialog, label-left/control-right
   rows, section heads with blue underline, equal cancel/save. */
.settings-modal{max-width:520px;padding:16px 18px 14px}
.set-head{display:flex;align-items:center;justify-content:space-between;gap:12px;
 padding-bottom:9px;border-bottom:1px solid rgba(140,152,166,.45)}
.set-head h2{font-size:18px;line-height:1.25;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.set-head .close{float:none;flex:0 0 auto;font-size:22px;min-height:28px;line-height:1}
.set-sec{padding:2px 0 0}
.set-sec+.set-sec{border-top:1px solid rgba(140,152,166,.45);margin-top:5px}
.set-sec-head{display:flex;align-items:center;justify-content:space-between;gap:12px;min-height:32px}
.set-sec-head h3{margin:0;font-size:15px;color:#232a33}
.set-sec-head h3:after{content:"";display:block;width:24px;height:2px;margin-top:2px;
 border-radius:2px;background:#232a33}
.set-row{display:grid;grid-template-columns:104px minmax(0,1fr);align-items:center;
 gap:10px;min-height:36px}
.set-basic{display:grid;grid-template-columns:36px minmax(0,1fr) 60px minmax(0,1fr);align-items:center;gap:8px;min-height:42px}
.set-lab{font-size:13px;color:#232a33;white-space:nowrap}
.set-ctl{min-width:0}
.set-ctl input,.set-ctl select{width:100%;height:32px;min-height:32px;border-radius:8px;
 padding:0 9px;font-size:13px;box-sizing:border-box}
.set-unit{display:flex;align-items:center;gap:7px}
.set-unit input{flex:1;min-width:0}
.set-unit span{font-size:12px;font-weight:600;color:#232a33;white-space:nowrap}
.settings-modal .switch-row{background:none;border:0;border-radius:0;box-shadow:none;
 padding:3px 0;margin:0;min-height:36px;font-size:13px;font-weight:400;color:#232a33}
.settings-modal .switch{flex:0 0 auto;width:46px;height:26px;min-height:26px}
.settings-modal .switch i{top:4px;left:4px;width:18px;height:18px}
.settings-modal .switch.on i{left:24px}
.settings-modal .switch.on{background:#232a33}
.settings-modal .seg{gap:3px;padding:2px;border-radius:8px;
 background:rgba(226,232,238,.72);border:1px solid rgba(155,167,180,.5)}
.settings-modal .seg button{flex:1 1 0;min-width:0;min-height:30px;padding:4px 3px;
 border:0;border-radius:6px;background:transparent;color:#232a33;font-size:13px;white-space:nowrap}
.settings-modal .seg button.on{background:linear-gradient(145deg,#2b333d,#141a21);
 border-color:transparent;color:#fff;font-weight:700}
.settings-modal .seg button.red{color:#d92d20}
.settings-modal .seg button.on.red{background:rgba(250,233,234,.92);color:#b4233a;
 box-shadow:inset 0 0 0 1px rgba(196,106,114,.55)}
.set-note{font-size:11px;line-height:1.45;color:#232a33;margin:7px 0 0}
.set-foot{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:11px}
.set-foot button{height:38px;min-height:38px;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer}
.set-foot .cancel{background:rgba(255,255,255,.62);border:1px solid rgba(140,152,166,.6);color:#232a33}
.settings-modal .set-foot .save{width:auto;margin:0;background:linear-gradient(145deg,#2b333d,#141a21);color:#fff;border:0}
body[data-mode="day"] .set-lab,body[data-mode="day"] .settings-modal .switch-row{color:#232a33}
body[data-mode="night"] .set-sec-head h3:after{background:#232a33}
body[data-mode="day"] .settings-modal .close{color:#232a33}
body[data-mode="day"] .settings-modal .switch i{background:#fff}
body[data-mode="night"] .settings-modal .close{color:#e2e8f0}
body[data-mode="night"] .settings-modal .switch i{background:#fff}
body[data-mode="night"] .set-head,body[data-mode="night"] .set-sec+.set-sec{border-color:rgba(160,168,178,.28)}
body[data-mode="night"] .set-sec-head h3{color:#e2e8f0}
body[data-mode="night"] .set-lab,body[data-mode="night"] .settings-modal .switch-row{color:#e2e8f0}
body[data-mode="night"] .set-unit span,body[data-mode="night"] .set-note{color:#e2e8f0}
body[data-mode="night"] .settings-modal .seg{background:rgba(28,31,36,.62);border-color:rgba(160,168,178,.35)}
body[data-mode="night"] .settings-modal .seg button{background:transparent;border:0;color:#e2e8f0}
body[data-mode="night"] .settings-modal .seg button.on{background:linear-gradient(145deg,#2b333d,#141a21);color:#fff;box-shadow:inset 0 0 0 1px rgba(255,255,255,.28)}
body[data-mode="night"] .settings-modal .seg button.red{color:#e8a0a8}
body[data-mode="night"] .settings-modal .seg button.on.red{background:rgba(90,36,48,.75);color:#e8a0a8}
body[data-mode="night"] .settings-modal .switch.on{background:#232a33;box-shadow:inset 0 0 0 1px rgba(255,255,255,.28)}
body[data-mode="night"] .set-foot .cancel{background:rgba(43,47,53,.6);border-color:rgba(160,168,178,.4);color:#e2e8f0}
body[data-mode="night"] .settings-modal .set-foot .save{background:linear-gradient(145deg,#2b333d,#141a21)}
/* Settings colour fix (20261227-49): older body[data-mode="day"] rules
   outranked the .settings-modal rules above, so in day mode the seg
   buttons kept blue text/light-blue borders, inputs kept blue borders
   and the seg-selected state stayed gray instead of black. Re-assert
   every settings control at body[data-mode] specificity; night settings
   borders/labels neutralised to slate gray, accents stay deep gray-black. */
body[data-mode="day"] .settings-modal{color:#232a33}
body[data-mode="day"] .settings-modal .seg{background:rgba(226,232,238,.72);border-color:rgba(155,167,180,.5)}
body[data-mode="day"] .settings-modal .seg button{background:transparent;border:0;color:#232a33}
body[data-mode="day"] .settings-modal .seg button.on{background:linear-gradient(145deg,#2b333d,#141a21);border-color:transparent;color:#fff}
body[data-mode="day"] .settings-modal .seg button.red{color:#d92d20}
body[data-mode="day"] .settings-modal .seg button.on.red{background:rgba(250,233,234,.92);color:#b4233a;box-shadow:inset 0 0 0 1px rgba(196,106,114,.55)}
body[data-mode="day"] .settings-modal input,body[data-mode="day"] .settings-modal select{
 background:rgba(255,255,255,.85);border:1px solid rgba(155,167,180,.6);color:#232a33;color-scheme:light}
body[data-mode="day"] .settings-modal .switch{background:rgba(205,213,222,.85)}
body[data-mode="day"] .settings-modal .switch.on{background:#232a33}
body[data-mode="night"] .settings-modal{border-color:rgba(148,163,184,.45)}
body[data-mode="night"] .settings-modal .set-head,
body[data-mode="night"] .settings-modal .set-sec+.set-sec{border-color:rgba(148,163,184,.35)}
body[data-mode="night"] .set-lab,body[data-mode="night"] .settings-modal .switch-row{color:#e2e8f0}
body[data-mode="night"] .settings-modal .close{color:#e2e8f0}
body[data-mode="night"] .set-unit span,body[data-mode="night"] .set-note{color:#e2e8f0}
body[data-mode="night"] .settings-modal .seg{border-color:rgba(148,163,184,.4)}
body[data-mode="night"] .settings-modal .seg button{color:#e2e8f0}
body[data-mode="night"] .settings-modal .switch{background:rgba(148,163,184,.35)}
body[data-mode="night"] .settings-modal .switch.on{background:#232a33;box-shadow:inset 0 0 0 1px rgba(255,255,255,.28)}
body[data-mode="night"] .settings-modal input,body[data-mode="night"] .settings-modal select{border-color:rgba(148,163,184,.45)}
body[data-mode="night"] .settings-modal .set-foot .cancel{border-color:rgba(148,163,184,.45)}
.settings-modal input:focus,.settings-modal select:focus{outline:2px solid rgba(35,42,51,.55);outline-offset:1px}
body[data-mode="night"] .settings-modal input:focus,body[data-mode="night"] .settings-modal select:focus{outline-color:rgba(226,232,240,.6)}
@media(max-width:640px){
 .settings-modal{padding:14px 13px 12px}
 .set-head h2{font-size:17px}
 .set-row{grid-template-columns:80px minmax(0,1fr);gap:8px;min-height:35px}
 .set-basic{grid-template-columns:60px minmax(0,1fr);gap:6px 8px;padding:4px 0} /* 20261227-53: 60px label col so 到期日期 is not overlapped by the date input on phones */
 .set-lab,.settings-modal .switch-row{font-size:13px}
 .settings-modal .seg button{font-size:12px;padding:4px 2px}
 .set-foot{gap:8px}
}
/* Settings text colour unified (20261227-50): EVERY word in the settings
   dialog is one colour per mode -- day deep gray-black #232a33, night
   #e2e8f0 -- title, section heads, labels, switch rows, seg options,
   inputs, units, note, cancel and close alike. Only exceptions: white
   on the black selected/save, and the red shutdown option. */
body[data-mode="day"] .settings-modal,body[data-mode="day"] .settings-modal h2,
body[data-mode="day"] .settings-modal h3,body[data-mode="day"] .settings-modal .set-lab,
body[data-mode="day"] .settings-modal .switch-row,body[data-mode="day"] .settings-modal .seg button,
body[data-mode="day"] .settings-modal input,body[data-mode="day"] .settings-modal select,
body[data-mode="day"] .settings-modal .set-unit span,body[data-mode="day"] .settings-modal .set-note,
body[data-mode="day"] .settings-modal .set-foot .cancel,body[data-mode="day"] .settings-modal .close{color:#232a33}
body[data-mode="night"] .settings-modal,body[data-mode="night"] .settings-modal h2,
body[data-mode="night"] .settings-modal h3,body[data-mode="night"] .settings-modal .set-lab,
body[data-mode="night"] .settings-modal .switch-row,body[data-mode="night"] .settings-modal .seg button,
body[data-mode="night"] .settings-modal input,body[data-mode="night"] .settings-modal select,
body[data-mode="night"] .settings-modal .set-unit span,body[data-mode="night"] .settings-modal .set-note,
body[data-mode="night"] .settings-modal .set-foot .cancel,body[data-mode="night"] .settings-modal .close{color:#e2e8f0}
body[data-mode="day"] .settings-modal .seg button.on,body[data-mode="night"] .settings-modal .seg button.on,
body[data-mode="day"] .settings-modal .set-foot .save,body[data-mode="night"] .settings-modal .set-foot .save{color:#fff}
body[data-mode="day"] .settings-modal .seg button.red{color:#d92d20}
body[data-mode="day"] .settings-modal .seg button.on.red{color:#b4233a}
body[data-mode="night"] .settings-modal .seg button.red,body[data-mode="night"] .settings-modal .seg button.on.red{color:#e8a0a8}
/* Night settings surface fix (20261227-52): the generic night
   .switch-row rule outranked the settings rule, painting the three
   switch rows as one pale gray box; the seg container was darker than
   its selected option, so the selection looked light gray instead of
   black. Rows now sit directly on the modal, the seg track is a faint
   lift, and switch-on / seg-selected / save are the same solid black. */
body[data-mode="day"] .settings-modal .switch-row,
body[data-mode="night"] .settings-modal .switch-row{
 background:transparent;border:0;box-shadow:none}
body[data-mode="night"] .settings-modal{
 background:linear-gradient(160deg,rgba(34,38,44,.96),rgba(22,25,29,.95));
 border-color:rgba(160,168,178,.32)}
body[data-mode="night"] .settings-modal .set-head,
body[data-mode="night"] .settings-modal .set-sec+.set-sec{border-color:rgba(160,168,178,.22)}
body[data-mode="night"] .set-sec-head h3:after{background:#e2e8f0}
body[data-mode="night"] .settings-modal .seg{
 background:rgba(255,255,255,.05);border-color:rgba(160,168,178,.28)}
body[data-mode="night"] .settings-modal .seg button{background:transparent;border:0;color:#e2e8f0}
body[data-mode="night"] .settings-modal .seg button.on{
 background:#111418;color:#fff;box-shadow:inset 0 0 0 1px rgba(255,255,255,.35)}
body[data-mode="night"] .settings-modal .switch{background:rgba(160,168,178,.25)}
body[data-mode="night"] .settings-modal .switch.on{
 background:#111418;box-shadow:inset 0 0 0 1px rgba(255,255,255,.35)}
body[data-mode="night"] .settings-modal input,body[data-mode="night"] .settings-modal select{
 background:rgba(0,0,0,.28);border-color:rgba(160,168,178,.32)}
body[data-mode="night"] .settings-modal .set-foot .cancel{
 background:rgba(255,255,255,.05);border-color:rgba(160,168,178,.32)}
body[data-mode="night"] .settings-modal .set-foot .save{background:#111418;color:#fff}
</style></head><body><div class="wrap" id="app"><div class="head"><div class="logo">MX</div><div class="hosted"><span class="cloud">☁</span>托管于 <b>Cloudflare Workers</b></div><div class="sub">正在加载…</div></div></div>
<script>
var app=document.getElementById('app');var MODE='day';try{MODE=localStorage.getItem('mxprobe-mode')==='night'?'night':'day'}catch(e){}document.body.dataset.mode=MODE;function setMode(m){MODE=m;document.body.dataset.mode=m;try{localStorage.setItem('mxprobe-mode',m)}catch(e){}if(S)render()}function modeToggle(){var sun='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';var moon='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';return '<div class="mode-seg"><button type="button" aria-label="day" class="'+(MODE==='day'?'on':'')+'" onclick="setMode(\\'day\\')">'+sun+'</button>'+'<button type="button" aria-label="night" class="'+(MODE==='night'?'on':'')+'" onclick="setMode(\\'night\\')">'+moon+'</button></div>'}var S=null;var LOCKED=false;var ADMIN=false;var LIMIT_ID=null;var LIM=null;var HIST={};var RATE_HIST=[];function pingV(s){return 'v4'}function stackBadge(s){return s.ipStack==='dual'?'双栈':s.ipStack==='v6only'?'IPv6':'IPv4'}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function fmt(n){n=+n||0;var u=['B','KB','MB','GB','TB'];var i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]}
function rate(n){return fmt(n)+'/s'}
function pct(used,total){return total>0?Math.min(100,used/total*100):0}
function pctText(v){return (+v||0).toFixed(1)+'%'}
function gbText(n){var v=(+n||0)/1073741824;return (v>=100?Math.round(v):v.toFixed(1).replace(/\.0$/,''))+' GB'}
function mbps(n){var v=(+n||0)*8/1000000;return (v>=100?Math.round(v):v.toFixed(1))+' Mbps'}
function pingAgg(s,v){var vals=['cu','ct','cm'].map(function(k){return ((s.ping||{})[k]||{})[v]}).filter(function(e){return e&&e.ms!=null});return{ms:vals.length?Math.round(vals.reduce(function(a,e){return a+e.ms},0)/vals.length):null,loss:vals.length?vals.reduce(function(a,e){return a+e.loss},0)/vals.length:null}}
function recordHistory(){(S.servers||[]).forEach(function(s){var h=HIST[s.id]||(HIST[s.id]=[]);if(!h.length||h[h.length-1].at!==s.at){var a4=pingAgg(s,'v4'),a6=pingAgg(s,'v6');h.push({at:s.at,ms4:a4.ms,loss4:a4.loss,ms6:a6.ms,loss6:a6.loss});if(h.length>60)h.splice(0,h.length-60)}});
 var rx=0,tx=0;(S.servers||[]).forEach(function(s){if(online(s)&&s.trafficStats!==false){rx+=s.rxRate||0;tx+=s.txRate||0}});
 RATE_HIST.push({rx:rx,tx:tx});if(RATE_HIST.length>60)RATE_HIST.splice(0,RATE_HIST.length-60)}
function squares(id,kind,v){var key=kind+(v==='v6'?'6':'4');var h=(HIST[id]||[]).slice(-24);var out='';for(var i=0;i<24;i++){var e=h[i-(24-h.length)];var c='';if(e&&e[key]!=null){var v=e[key];c=kind==='ms'?(v<=200?'g':v<=300?'y':'r'):(v<=0?'g':v<=10?'y':'r')}out+='<i class="'+c+'"></i>'}return '<div class="squares">'+out+'</div>'}
var ICON={
 cpu:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>',
 mem:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="3" y="7" width="18" height="10" rx="2"/><path d="M7 17v3M12 17v3M17 17v3M7 11h.01M12 11h.01M17 11h.01"/></svg>',
 disk:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v13c0 1.7 3.6 3 8 3s8-1.3 8-3v-13"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg>',
 month:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="12" r="9"/><path d="M12 3v9l6.5 4.5" fill="currentColor" stroke="none" opacity=".85"/></svg>',
 clock:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>',
 loss:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M4 20v-6M9 20V10M14 20V6M19 20V3"/><path d="M3 4l18 17"/></svg>',
 layers:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"><path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/></svg>',
 cal:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/></svg>',
 down:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v14M6 12l6 6 6-6"/></svg>',
 up:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20V6M6 12l6-6 6 6"/></svg>',
 cloudDown:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.88 18.09A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.29"/><path d="M8 17l4 4 4-4M12 12v9"/></svg>',
 cloudUp:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.88 18.09A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.29"/><path d="M16 16l-4-4-4 4M12 21v-9"/></svg>'};
function mbps2(n){return ((+n||0)*8/1000000).toFixed(2)+' Mbps'}
function uptimeShort(s){s=+s||0;var d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);if(d)return d+'d '+h+'h';if(h)return h+'h '+m+'m';return m+'m'}
function online(s){var iv=Math.max(5,Math.min(3600,s.reportInterval||5));return Date.now()-s.at<Math.max(20000,(iv*2+10)*1000)}
function flag(r){var m=String(r||'').trim().match(/([A-Za-z]{2})$/);if(!m)return '';var c=m[1].toLowerCase();if(c==='xx'||c==='t1')return '';return '<img class="flag" src="https://flagcdn.com/w80/'+c+'.png" alt="" onerror="this.remove()">'}
async function api(p,m,b){var r=await fetch(p,{method:m||'GET',headers:{'content-type':'application/json'},body:b?JSON.stringify(b):undefined});if(r.status===401){lock();throw new Error('未登录')}var d=await r.json().catch(function(){return{}});if(!r.ok)throw new Error(d.error||('请求失败 '+r.status));return d}
function lock(){if(LOCKED&&document.getElementById('pw'))return;LOCKED=true;var w=document.createElement('div');w.id='lockwrap';w.innerHTML='<section class="loginCard"><button class="loginClose" onclick="closeLock()" aria-label="关闭">✕</button><div class="loginHead"><div class="logo">MX</div><h2>MX 探针</h2></div><h3>输入密码</h3><input id="pw" type="password" placeholder="访问密码" autocomplete="current-password" onkeydown="if(event.key===\\'Enter\\')login()"><button class="loginBtn" onclick="login()">进入</button><p class="loginMsg" id="loginMsg"></p></section>';w.onclick=function(e){if(e.target===w)closeLock()};document.body.appendChild(w);var el=document.getElementById('pw');if(el)el.focus()}
function closeLock(){LOCKED=false;var w=document.getElementById('lockwrap');if(w)w.remove()}
async function login(){var pw=document.getElementById('pw'),msg=document.getElementById('loginMsg');if(!pw.value){msg.textContent='请输入密码';pw.focus();return}var r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({pw:pw.value})});if(r.ok){closeLock();liveReconnect();load()}else{msg.textContent='密码不对';pw.select()}}
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&LOCKED)closeLock()});
async function logout(){await fetch('/api/logout',{method:'POST'});liveReconnect();load()}
async function load(){if(LOCKED||LIMIT_ID)return;try{S=await api('/api/state');ADMIN=!!S.admin;recordHistory();render()}catch(e){if(!S)app.innerHTML='<div class="head"><div class="logo">MX</div><div class="hosted"><span class="cloud">☁</span>托管于 <b>Cloudflare Workers</b></div><div class="sub">加载失败，正在重试…</div></div>'}}
function limitUsed(s){var l=s.limit||{};var rx=s.periodRx!=null?s.periodRx:s.monthRx,tx=s.periodTx!=null?s.periodTx:s.monthTx;return l.mode==='max'?Math.max(rx,tx):l.mode==='tx'?tx:rx+tx}
function metric2(icon,label,value,p,detail,cls,title){
 return '<div class="metric2"'+(title?' title="'+esc(title)+'"':'')+'><div class="m2-head"><span class="lab">'+icon+label+'</span><b class="'+(cls||'')+'">'+value+'</b></div>'
 +'<div class="bar"><i class="'+(cls||'')+'" style="width:'+(p>0?Math.max(2.5,Math.min(100,p)):0)+'%"></i></div>'
 +'<div class="m2-detail">'+detail+'</div></div>';
}
function shortUsed(n){n=+n||0;if(n>=1073741824)return (n/1073741824).toFixed(1).replace(/\.0$/,'');if(n>=1048576)return Math.round(n/1048576)+'M';if(n>=1024)return Math.round(n/1024)+'K';return Math.round(n)+''}
function monthMetric(s){
 if(s.trafficStats===false)return metric2(ICON.month,'月度','—',0,'流量统计已关闭','');
 var l=s.limit;
 if(!l||!l.enabled)return metric2(ICON.month,'月度',fmt(s.monthRx+s.monthTx),0,'','');
 var used=limitUsed(s),total=l.gb*1024*1024*1024,p=total>0?used/total*100:0;
 var cls=p>=100?'over':p>=80?'warn':'';
 var status=p>=100?'已超限':p>=80?'接近上限':'正常';
 var act=l.action==='throttle'?(s.limitState&&s.limitState.throttled?' · 已限速 '+l.throttleMbps+' Mbps':' · 超限限速 '+l.throttleMbps+' Mbps'):l.action==='shutdown'?' · 超限自动关机':'';
 var err=s.limitState&&s.limitState.error?' · '+s.limitState.error:'';
 var detail=Math.round(p)+'%'+(cls?' · '+status:'');
 return metric2(ICON.month,'月度',shortUsed(used)+'/'+l.gb+'GB',p,detail,cls,'本月流量 '+fmt(used)+' / '+l.gb+' GB · 已用 '+Math.round(p)+'% · '+status+act+err+' · 剩余 '+fmt(Math.max(0,total-used))+' · 每月'+l.resetDay+'日重置');
}
function latCls(ms,loss){if(ms==null)return 'gray';if(loss>10||ms>300)return 'r';if(loss>0&&loss>5||ms>200)return 'y';return ''}
function latSection(s,on){
 var v=pingV(s);var agg=pingAgg(s,v);
 var msTxt=agg.ms==null?'— ms':agg.ms+' ms';
 var lossTxt=agg.loss==null?'— %':agg.loss.toFixed(1)+' %';
 var names=[['cu','联通'],['ct','电信'],['cm','移动']];
 var msRows=names.map(function(n){
  var e=((s.ping||{})[n[0]]||{})[v];
  return '<div class="prow2"><span class="pn">'+n[1]+'</span><span class="pms2">'+(!e?'—':e.ms==null?'不通':e.ms+' ms'+(e.via&&e.via!=='icmp'?' '+e.via.toUpperCase():''))+'</span></div>';
 }).join('');
 var lossRows=names.map(function(n){
  var e=((s.ping||{})[n[0]]||{})[v];
  return '<div class="prow2"><span class="pn">'+n[1]+'</span><span class="pl2">'+(!e||e.ms==null?'—':e.loss+'%')+'</span></div>';
 }).join('');
 var r=s.route||{};
 var routeTxt=['ct','cu','cm'].map(function(k){return r[k]?routeShort(r[k].label):null}).filter(Boolean).join(' · ');
 var off=s.pingEnabled===false;
 var popMs='<div class="pop"><h4>'+(off?'三网延迟已关闭':'三网延迟 · 最新探测')+'</h4>'+msRows+(routeTxt?'<div class="pop-route">回程线路：'+esc(routeTxt)+'</div>':'')+'</div>';
 var popLoss='<div class="pop"><h4>'+(off?'三网丢包已关闭':'三网丢包率 · 最新探测')+'</h4>'+lossRows+'</div>';
 return '<div class="latwrap"><div class="dual">'
 +'<div class="lat-col" tabindex="0">'+popMs+'<div class="lat-head"><span class="lab">'+ICON.clock+'延迟</span><span class="lat-pill '+latCls(agg.ms,agg.loss||0)+'">'+msTxt+'</span></div>'+squares(s.id,'ms',v)+'</div>'
 +'<div class="lat-col lat-col-loss" tabindex="0">'+popLoss+'<div class="lat-head"><span class="lab">'+ICON.loss+'丢包率</span><span class="lat-pill '+latCls(agg.ms,agg.loss||0)+'">'+lossTxt+'</span></div>'+squares(s.id,'loss',v)+'</div>'
 +'</div></div>';
}
function expiryText(s){
 if(!s.expiry)return '—';
 var today=new Date();today.setHours(0,0,0,0);
 var days=Math.round((new Date(s.expiry+'T00:00:00')-today)/86400000);
 return days<0?'已到期 '+(-days)+' 天':days===0?'今天到期':days>3650?'长期':'约 '+days+' 天';
}
function routeShort(label){
 return String(label||'电信 163').replace('电信 CN2 GIA','电信 GIA').replace('电信 CN2 GT','电信 GT')
  .replace('电信 CN2混合','电信 CN2混合').replace('线路未知','未知');
}
function routeRow(s,on){
 if(!on)return '<div class="route-row"></div>';
 var r=s.route||{};
 var when=(r.at?' · '+new Date(r.at*1000).toLocaleString('zh-CN')+' 检测':'')+(s.agentVer?' · Agent '+s.agentVer:'');
 var names=[['ct','电信','电信 163','normal'],['cu','联通','联通 4837','normal'],['cm','移动','移动 CMI','cmi']];
 if(r.label&&!r.ct&&!r.cu&&!r.cm){ // old agent: single badge spanning the row, do not invent carriers
  var tip2='主机到中国线路：'+r.label+(r.asn?' (AS'+r.asn+')':'')+when;
  return '<div class="route-row"><div class="badge route-single route-'+esc(r.kind||'unknown')+'" title="'+esc(tip2)+'">'+esc(routeShort(r.label))+'</div></div>';
 }
 // Always three equal slots in carrier order: a carrier not measured yet
 // keeps its slot as unknown/N/A instead of collapsing the row to one chip.
 var chips=names.map(function(n){
  var e=r[n[0]];
  if(!e){
   if(s.routeEnabled===false)return '<div class="badge route-unknown" title="回程线路已关闭">'+n[1]+' N/A</div>';
   return '<div class="badge route-'+n[3]+'" title="回程线路 '+n[1]+'：'+n[2]+esc(when)+'">'+routeShort(n[2])+'</div>';
  }
  var tip='回程线路 '+n[1]+'：'+(e.label||n[2])+(e.asn?' (AS'+e.asn+')':'')+when;
  return '<div class="badge route-'+esc(e.kind||'unknown')+'" title="'+esc(tip)+'">'+esc(routeShort(e.label))+'</div>';
 });
 return '<div class="route-row">'+chips.join('')+'</div>';
}
function card(s){
 var on=online(s);
 var meta=[s.os,ADMIN?s.ip:''].filter(Boolean).join(' · ');
 return '<div class="card" data-sid="'+esc(s.id)+'"><div class="srv-head"'+(meta?' title="'+esc(meta)+'"':'')+'><div class="srv-name">'+flag(s.region)+esc(s.name)+'</div>'
 +'<button class="ip-pill stack-'+esc(s.ipStack||'v4')+(on?'':' off')+'" title="'+stackBadge(s)+'">'+stackBadge(s)+'</button>'
 +'<div class="dot'+(on?'':' off')+'" title="'+(on?'在线':'离线')+'"></div></div>'
 +'<div class="card-body">'
 +routeRow(s,on)
 +'<div class="dual">'
 +metric2(ICON.cpu,'CPU',pctText(s.cpu),+s.cpu||0,s.cpuCores?s.cpuCores+' 核':'',(+s.cpu||0)>=90?'over':(+s.cpu||0)>=60?'warn':'')
 +metric2(ICON.mem,'内存',pctText(pct(s.memUsed,s.memTotal)),pct(s.memUsed,s.memTotal),gbText(s.memUsed)+' / '+gbText(s.memTotal))
 +'</div><div class="dual">'
 +metric2(ICON.disk,'硬盘',pctText(pct(s.diskUsed,s.diskTotal)),pct(s.diskUsed,s.diskTotal),'合计 '+gbText(s.diskUsed)+' / '+gbText(s.diskTotal))
 +monthMetric(s)
 +'</div>'
 +'<div class="rates dual"><div><div class="rate-line"><span class="arr">'+ICON.down+'</span><b data-live="rx">'+(s.trafficStats===false?'—':mbps2(s.rxRate))+'</b></div><div class="cum-line"><span>'+ICON.cloudDown+'</span><b>'+(s.trafficStats===false?'—':fmt(s.monthRx))+'</b></div></div>'
 +'<div><div class="rate-line"><span class="arr">'+ICON.up+'</span><b data-live="tx">'+(s.trafficStats===false?'—':mbps2(s.txRate))+'</b></div><div class="cum-line"><span>'+ICON.cloudUp+'</span><b>'+(s.trafficStats===false?'—':fmt(s.monthTx))+'</b></div></div></div>'
 +latSection(s,on)
 +'<div class="foot2 dual"><div class="foot-line"><span class="lab">'+ICON.cal+'到期</span><b>'+expiryText(s)+'</b></div>'
 +'<div class="foot-line"><span class="lab">'+ICON.clock+(on?'在线':'离线')+'</span><b class="'+(on?'on':'off')+'">'+(on?uptimeShort(s.uptime):'—')+'</b></div></div>'
 +(ADMIN?'<div class="srv-ops"><button class="ghost" onclick="openSettings(\\''+s.id+'\\')">设置</button><button class="danger" onclick="delSrv(\\''+s.id+'\\')">删除</button></div>':'')
 +'</div></div>';
}

/* No theme options (20261227-38): fixed gray-white frosted glass,
   blue globe; stored theme choices are ignored. */
/* Globe top panel (20261227-31): 3x2 aggregate stats + dot-matrix globe.
   Marker city/coords come from Cloudflare's cf data on the agent report
   request (no agent change, no rerun); country centroid until first report. */
var CITY_ZH={'Hong Kong':'香港','Singapore':'新加坡','Tokyo':'东京','Osaka':'大阪','Seoul':'首尔','Taipei':'台北','Shanghai':'上海','Beijing':'北京','Guangzhou':'广州','Shenzhen':'深圳','Los Angeles':'洛杉矶','San Jose':'圣何塞','San Francisco':'旧金山','Seattle':'西雅图','Portland':'波特兰','The Dalles':'达尔斯','Dallas':'达拉斯','Chicago':'芝加哥','New York':'纽约','Ashburn':'阿什本','Phoenix':'凤凰城','Denver':'丹佛','Miami':'迈阿密','Atlanta':'亚特兰大','Toronto':'多伦多','Vancouver':'温哥华','Montreal':'蒙特利尔','London':'伦敦','Frankfurt':'法兰克福','Nuremberg':'纽伦堡','Falkenstein':'法尔肯施泰因','Amsterdam':'阿姆斯特丹','Paris':'巴黎','Sydney':'悉尼','Melbourne':'墨尔本','Perth':'珀斯','Brisbane':'布里斯班','Auckland':'奥克兰','Mumbai':'孟买','Delhi':'德里','Bangkok':'曼谷','Kuala Lumpur':'吉隆坡','Jakarta':'雅加达','Manila':'马尼拉','Hanoi':'河内','Ho Chi Minh City':'胡志明','Dubai':'迪拜','Istanbul':'伊斯坦布尔','Warsaw':'华沙','Stockholm':'斯德哥尔摩','Helsinki':'赫尔辛基','Zurich':'苏黎世','Madrid':'马德里','Milan':'米兰','Johannesburg':'约翰内斯堡','Sao Paulo':'圣保罗','Mexico City':'墨西哥城','Oregon':'俄勒冈','Virginia':'弗吉尼亚','Ohio':'俄亥俄','Iowa':'爱荷华'};
var COUNTRY_GEO={HK:['香港',22.3,114.2],SG:['新加坡',1.35,103.8],JP:['日本',36.2,138.3],US:['美国',39.8,-98.6],CN:['中国',34.9,104.2],TW:['台湾',23.7,121],KR:['韩国',36.5,127.9],DE:['德国',51.1,10.4],NL:['荷兰',52.2,5.3],GB:['英国',54,-2.5],FR:['法国',46.6,2.5],CA:['加拿大',56.1,-106.3],AU:['澳大利亚',-25.3,133.8],IN:['印度',21.1,78.4],RU:['俄罗斯',60,90],BR:['巴西',-10.8,-52.9],ZA:['南非',-29,24.7],AE:['阿联酋',24.2,54.3],TR:['土耳其',38.9,35.2],PL:['波兰',51.9,19.1],SE:['瑞典',62,15],FI:['芬兰',63.2,25.9],ES:['西班牙',40.2,-3.6],IT:['意大利',42.8,12.8],CH:['瑞士',46.8,8.2],AT:['奥地利',47.6,14.1],CZ:['捷克',49.8,15.5],VN:['越南',15.9,107.8],TH:['泰国',15.9,101],MY:['马来西亚',4.2,101.9],ID:['印度尼西亚',-2.5,118],PH:['菲律宾',12.9,121.8],NZ:['新西兰',-41.8,172.8],MX:['墨西哥',23.6,-102.6],AR:['阿根廷',-35.4,-65.2],CL:['智利',-33.4,-70.7],EG:['埃及',26.8,30.8],NG:['尼日利亚',9.1,8.7],KE:['肯尼亚',0.5,37.9],IL:['以色列',31,34.9],SA:['沙特',24.6,45.1],QA:['卡塔尔',25.3,51.2],KW:['科威特',29.3,47.5]};
var LAND=[
[[-9,43],[-2,49],[0,52],[5,58],[10,57],[18,56],[21,60],[25,66],[30,70],[45,68],[60,69],[75,72],[90,75],[105,77],[120,73],[140,72],[160,70],[178,66],[178,62],[162,60],[156,51],[142,50],[141,45],[135,35],[129,33],[122,31],[121,25],[114,22],[108,15],[107,9],[103,6],[100,8],[98,15],[94,17],[91,22],[88,22],[80,13],[77,8],[73,18],[68,23],[61,25],[57,27],[51,28],[48,30],[50,25],[55,24],[59,22],[55,17],[48,14],[43,12],[40,15],[38,21],[35,28],[36,36],[30,36],[27,37],[23,36],[19,40],[15,38],[12,44],[7,44],[3,43],[-2,37],[-6,36],[-9,37]],
[[130,31],[133,34],[137,35],[140,36],[141,40],[142,44],[143,43],[141,39],[140,35],[136,34],[132,33]],
[[-5,50],[-3,53],[-5,56],[-3,58],[-1,55],[1,52],[0,50]],
[[95,5],[100,0],[104,-3],[106,-6],[102,-4],[97,2]],
[[109,1],[113,4],[117,6],[119,1],[116,-3],[110,-3]],
[[131,-1],[136,-2],[141,-3],[146,-6],[150,-9],[147,-9],[142,-8],[137,-7],[132,-4]],
[[-6,35],[10,37],[20,32],[30,31],[34,28],[38,22],[41,15],[43,12],[48,11],[51,12],[48,5],[42,-2],[40,-10],[38,-18],[35,-24],[31,-29],[26,-34],[19,-35],[16,-29],[14,-22],[12,-15],[13,-5],[9,0],[8,4],[2,6],[-4,5],[-8,5],[-13,8],[-17,15],[-17,21],[-15,27],[-10,31]],
[[44,-16],[49,-14],[50,-18],[47,-24],[45,-25],[44,-20]],
[[-168,66],[-158,71],[-145,70],[-135,69],[-125,70],[-115,68],[-105,68],[-95,69],[-88,66],[-82,66],[-78,62],[-72,58],[-65,50],[-60,46],[-66,44],[-70,42],[-74,39],[-76,35],[-80,31],[-81,26],[-84,30],[-89,30],[-94,29],[-97,26],[-97,22],[-94,18],[-90,15],[-86,13],[-83,9],[-79,9],[-83,15],[-87,16],[-91,19],[-97,16],[-102,18],[-105,20],[-108,23],[-110,24],[-114,29],[-117,33],[-121,35],[-124,40],[-124,46],[-128,51],[-133,56],[-140,60],[-152,60],[-162,58],[-166,61]],
[[-58,64],[-52,60],[-44,60],[-40,63],[-32,68],[-22,70],[-20,76],[-30,82],[-50,80],[-58,76],[-56,70]],
[[-79,9],[-75,11],[-68,11],[-62,10],[-52,5],[-50,0],[-44,-3],[-35,-8],[-39,-13],[-40,-21],[-46,-24],[-52,-28],[-57,-34],[-62,-39],[-65,-41],[-65,-45],[-67,-50],[-69,-54],[-71,-54],[-73,-47],[-73,-40],[-72,-32],[-70,-24],[-70,-18],[-75,-15],[-78,-8],[-80,-4],[-80,1],[-77,4]],
[[113,-22],[114,-28],[115,-34],[118,-35],[124,-33],[130,-32],[134,-33],[136,-35],[138,-36],[140,-38],[145,-38],[150,-37],[153,-32],[153,-27],[151,-24],[149,-20],[146,-19],[143,-15],[142,-11],[142,-14],[141,-17],[140,-18],[136,-15],[136,-12],[132,-11],[130,-13],[126,-14],[122,-17],[118,-20],[114,-21]],
[[167,-46],[170,-44],[173,-42],[174,-39],[176,-38],[178,-37],[176,-40],[174,-41],[172,-43],[169,-46]]];
function inLand(lon,lat){
 for(var i=0;i<LAND.length;i++){var poly=LAND[i],inside=false;
  for(var j=0,k=poly.length-1;j<poly.length;k=j++){
   var xi=poly[j][0],yi=poly[j][1],xj=poly[k][0],yj=poly[k][1];
   if(((yi>lat)!==(yj>lat))&&(lon<(xj-xi)*(lat-yi)/(yj-yi)+xi))inside=!inside;
  }
  if(inside)return true;
 }
 return false;
}
var GLOBE=null;var GLOBE_ROT=null;
function proj(lon,lat,lon0,lat0){
 var d=Math.PI/180,dl=(lon-lon0)*d,la=lat*d,la0=lat0*d;
 return{x:Math.cos(la)*Math.sin(dl),
  y:Math.cos(la0)*Math.sin(la)-Math.sin(la0)*Math.cos(la)*Math.cos(dl),
  z:Math.sin(la0)*Math.sin(la)+Math.cos(la0)*Math.cos(la)*Math.cos(dl)};
}
function globeMarkers(list){
 var groups={};
 list.forEach(function(s){
  var lat=s.lat,lon=s.lon,label='';
  if(lat==null||lon==null){var g=COUNTRY_GEO[String(s.region||'').toUpperCase()];if(!g)return;label=g[0];lat=g[1];lon=g[2]}
  else label=CITY_ZH[s.city]||s.city||(COUNTRY_GEO[String(s.region||'').toUpperCase()]||[])[0]||s.name;
  var key=Math.round(lat*2)/2+','+Math.round(lon*2)/2;
  if(!groups[key])groups[key]={lat:lat,lon:lon,label:label,n:0,on:0};
  groups[key].n++;if(online(s))groups[key].on++;
 });
 return Object.keys(groups).map(function(k){return groups[k]});
}
function sparkSvg(key){
 var vals=RATE_HIST.map(function(e){return e[key]||0});
 if(vals.length<2)vals=[vals[0]||0,vals[0]||0];
 var max=Math.max.apply(null,vals.concat([1]));
 var pts=vals.map(function(v,i){return (i/(vals.length-1)*100).toFixed(1)+','+(24-(v/max)*20).toFixed(1)}).join(' ');
 var last=pts.split(' ').pop().split(',');
 return '<svg viewBox="0 0 100 26" preserveAspectRatio="none" aria-hidden="true">'
  +'<polygon points="0,26 '+pts+' 100,26" fill="rgba(120,132,147,.18)"/>'
  +'<polyline points="'+pts+'" fill="none" stroke="#778391" stroke-width="1.6" vector-effect="non-scaling-stroke"/>'
  +'<circle cx="'+last[0]+'" cy="'+last[1]+'" r="2" fill="#525d6a"/></svg>';
}
function topStat(icon,label,value,extra,live){
 return '<div class="top-stat"><span>'+label+'</span><span class="ts-ic">'+icon+'</span><b'+(live?' data-live="'+live+'"':'')+'>'+value+'</b>'+extra+'</div>';
}
function topPanel(list,on){
 var sum=function(f){return list.reduce(function(a,s){return a+f(s)},0)};
 var tsum=function(f){return list.filter(function(s){return s.trafficStats!==false}).reduce(function(a,s){return a+f(s)},0)};
 var memT=sum(function(s){return s.memTotal||0}),memU=sum(function(s){return s.memUsed||0});
 var diskT=sum(function(s){return s.diskTotal||0}),diskU=sum(function(s){return s.diskUsed||0});
 var rxNow=on.filter(function(s){return s.trafficStats!==false}).reduce(function(a,s){return a+(s.rxRate||0)},0);
 var txNow=on.filter(function(s){return s.trafficStats!==false}).reduce(function(a,s){return a+(s.txRate||0)},0);
 var daily=(S&&S.dailyStats)||{};
 var peakRx=Math.max(daily.peakRx||0,rxNow,Math.max.apply(null,RATE_HIST.map(function(e){return e.rx}).concat([0])));
 var peakTx=Math.max(daily.peakTx||0,txNow,Math.max.apply(null,RATE_HIST.map(function(e){return e.tx}).concat([0])));
 var cumRx=tsum(function(s){return s.monthRx||0}),cumTx=tsum(function(s){return s.monthTx||0});
 var perRx=tsum(function(s){return s.periodRx!=null?s.periodRx:s.monthRx||0});
 var perTx=tsum(function(s){return s.periodTx!=null?s.periodTx:s.monthTx||0});
 var split=function(rx,tx){
  var total=rx+tx,rp=total>0?rx/total*100:50;
  return '<div class="ts-bar"><i class="rx" style="width:'+rp.toFixed(1)+'%"></i><i class="tx" style="width:'+(100-rp).toFixed(1)+'%"></i></div>'
   +'<div class="ts-detail">↓ '+fmt(rx)+'&nbsp;&nbsp;↑ '+fmt(tx)+'</div>';
 };
 var usage=function(used,total){
  return '<div class="ts-bar"><i style="width:'+(pct(used,total)>0?Math.max(2.5,pct(used,total)):0)+'%"></i></div>'
   +'<div class="ts-detail">已用 '+gbText(used)+' / '+gbText(total)+'</div>';
 };
 var statsHtml=
  topStat(ICON.mem,'内存用量',Math.round(pct(memU,memT))+'%',usage(memU,memT))
  +topStat(ICON.disk,'硬盘用量',Math.round(pct(diskU,diskT))+'%',usage(diskU,diskT))
  +topStat(ICON.down,'实时下行',mbps(rxNow),'<div class="ts-spark"><span data-live="spark-rx">'+sparkSvg('rx')+'</span><span class="ts-peak" data-live="peak-rx">峰值 '+mbps(peakRx)+'</span></div>','top-rx')
  +topStat(ICON.up,'实时上行',mbps(txNow),'<div class="ts-spark"><span data-live="spark-tx">'+sparkSvg('tx')+'</span><span class="ts-peak" data-live="peak-tx">峰值 '+mbps(peakTx)+'</span></div>','top-tx')
  +topStat(ICON.layers,'累计流量',fmt(cumRx+cumTx),split(cumRx,cumTx))
  +topStat(ICON.cal,'本月流量',fmt(perRx+perTx),split(perRx,perTx));
 var latVals=on.map(function(s){return pingAgg(s,pingV(s))}).filter(function(a){return a.ms!=null});
 var avgMs=latVals.length?Math.round(latVals.reduce(function(a,x){return a+x.ms},0)/latVals.length)+' ms':'— ms';
 var avgLoss=latVals.length?(latVals.reduce(function(a,x){return a+(x.loss||0)},0)/latVals.length).toFixed(1)+'%':'— %';
 var markers=globeMarkers(list);
 /* Initial centre: weight each marker by how face-on it is (z), online
    machines full weight. Counting only visible markers scored a rim
    marker the same as a centred one, so the globe opened on Africa with
    HK/SG stuck on the edge; z-weighting centres the fleet (Pacific view,
    HK/SG and US-west on the same face, none on the rim). */
 var mw=function(m){return m.on+(m.n-m.on)*0.2};
 var bestLon=155,bestScore=-1e9;
 for(var cand=-180;cand<180;cand+=2){
  var score=0;markers.forEach(function(m){score+=mw(m)*proj(m.lon,m.lat,cand,25).z});
  score-=Math.abs(((cand-155+540)%360)-180)/100000;
  if(score>bestScore){bestScore=score;bestLon=cand}
 }
 var lat0=markers.length?Math.max(0,Math.min(40,markers.reduce(function(a,m){return a+m.lat*mw(m)},0)/markers.reduce(function(a,m){return a+mw(m)},0))):25;
 if(GLOBE_ROT){bestLon=GLOBE_ROT.lon0;lat0=GLOBE_ROT.lat0}
 GLOBE={lon0:bestLon,lat0:lat0,markers:markers.map(function(m){
   var p=proj(m.lon,m.lat,bestLon,lat0);
   return{lat:m.lat,lon:m.lon,x:p.x,y:p.y,z:p.z,label:m.label+(m.n>1?' ×'+m.n:''),on:m.on>0};
 })};
 var tags=GLOBE.markers.map(function(m,i){
  var below=m.y<-0.35;
  return '<span class="globe-tag" data-i="'+i+'" style="left:'+((m.x+1)/2*100).toFixed(1)+'%;top:'+((1-m.y)/2*100).toFixed(1)+'%;'+(below?'transform:translate(-50%,45%);':'')+(m.z<=0.02?'display:none':'')+'">'+esc(m.label)+'</span>';
 }).join('');
 var regionCount=globeMarkers(on).length;
 var summary='<div class="top-summary"><span class="ts-item"><i class="ts-dot"></i>'+on.length+' 台在线</span>'
  +'<span class="ts-item">'+regionCount+' 个地区</span>'
  +'<span class="ts-item">平均延迟 '+avgMs+'</span>'
  +'<span class="ts-item">平均丢包 '+avgLoss+'</span>'
  +'<span class="ts-item">今日流量 '+fmt((daily.rx||0)+(daily.tx||0))+'</span></div>';
 return '<div class="top-panel"><div class="top-left">'+summary+'<div class="top-stats">'+statsHtml+'</div></div>'
  +'<div class="globe-box"><div class="globe-wrap"><canvas id="globe"></canvas>'+tags+'</div>'
  +'</div></div>';
}
/* Premium globe (20261227-33): atmosphere halo + rim light, specular
   highlight, terminator shading, two-tone glowing land dots over cached
   points, coastline stroke, gradient arcs with a travelling pulse and
   pulsing markers. Animation throttled, pauses when the tab is hidden. */
var LAND_PTS=null;var GLOBE_ANIM=false;var GLOBE_LAST=0;
function landPts(){
 if(LAND_PTS)return LAND_PTS;
 LAND_PTS=[];
 var step=2.2;
 for(var lat=-58;lat<=82;lat+=step){
  var lonStep=step/Math.max(0.25,Math.cos(lat*Math.PI/180));
  for(var lon=-180;lon<180;lon+=lonStep)if(inLand(lon,lat))LAND_PTS.push([lon,lat]);
 }
 return LAND_PTS;
}
function drawGlobe(now){
 var cv=document.getElementById('globe');if(!cv||!GLOBE)return;
 var w=cv.clientWidth;if(!w)return;
 var t=(typeof now==='number'?now:performance.now())/1000;
 var dpr=Math.min(2,window.devicePixelRatio||1);
 if(cv.width!==Math.round(w*dpr)){cv.width=w*dpr;cv.height=w*dpr}
 var ctx=cv.getContext('2d');ctx.setTransform(dpr,0,0,dpr,0,0);
 ctx.clearRect(0,0,w,w);
 var R=w/2-11,cx=w/2,cy=w/2; /* blue globe in every mode (20261227-38) */
 /* starfield behind the sphere */
 ctx.fillStyle='rgba(70,140,205,.45)';
 for(var si=0;si<46;si++){
  var sx=((si*73.7)%w),sy=((si*41.3+17)%w);
  var dx=sx-cx,dy=sy-cy;
  if(dx*dx+dy*dy<(R+3)*(R+3))continue;
  ctx.globalAlpha=0.25+0.55*Math.abs(Math.sin(si*2.7+t*0.7));
  ctx.beginPath();ctx.arc(sx,sy,si%5?0.8:1.3,0,7);ctx.fill();
 }
 ctx.globalAlpha=1;
 /* atmosphere halo */
 var halo=ctx.createRadialGradient(cx,cy,R*0.92,cx,cy,R+10);
 halo.addColorStop(0,'rgba(56,150,230,.42)');
 halo.addColorStop(0.72,'rgba(56,150,230,.18)');
 halo.addColorStop(1,'rgba(56,150,230,0)');
 ctx.beginPath();ctx.arc(cx,cy,R+10,0,7);ctx.fillStyle=halo;ctx.fill();
 /* ocean sphere */
 var grad=ctx.createRadialGradient(cx-R*0.48,cy-R*0.52,R*0.08,cx,cy,R*1.05);
 grad.addColorStop(0,'#4aa8e8');grad.addColorStop(0.38,'#1d76c4');
 grad.addColorStop(0.72,'#0d4f92');grad.addColorStop(1,'#073763')
 ctx.beginPath();ctx.arc(cx,cy,R,0,7);ctx.fillStyle=grad;ctx.fill();
 ctx.save();ctx.beginPath();ctx.arc(cx,cy,R,0,7);ctx.clip();
 /* graticule */
 ctx.lineWidth=1;
 var line=function(pts,style){ctx.strokeStyle=style;ctx.beginPath();var pen=false;pts.forEach(function(p){
   if(p.z<=0){pen=false;return}
   var X=cx+p.x*R,Y=cy-p.y*R;
   if(!pen){ctx.moveTo(X,Y);pen=true}else ctx.lineTo(X,Y);
 });ctx.stroke()};
 for(var la=-60;la<=60;la+=20){var pts=[];for(var lo=-180;lo<=180;lo+=3)pts.push(proj(lo,la,GLOBE.lon0,GLOBE.lat0));
  line(pts,'rgba(190,228,255,.28)')}
 for(var lo2=-180;lo2<180;lo2+=20){var pts2=[];for(var la2=-84;la2<=84;la2+=3)pts2.push(proj(lo2,la2,GLOBE.lon0,GLOBE.lat0));
  line(pts2,'rgba(190,228,255,.28)')}
 /* coastline glow under the dots */
 LAND.forEach(function(poly){
  var pp=poly.map(function(c){return proj(c[0],c[1],GLOBE.lon0,GLOBE.lat0)});
  pp.push(pp[0]);
  line(pp,'rgba(125,230,205,.55)');
 });
 /* land dots: deep teal at the rim to bright mint face-on, bright core */
 var dotR=Math.max(1.05,R/108);
 var pts3=landPts();
 for(var di=0;di<pts3.length;di++){
  var p=proj(pts3[di][0],pts3[di][1],GLOBE.lon0,GLOBE.lat0);
  if(p.z<=0.03)continue;
  var X=cx+p.x*R,Y=cy-p.y*R;
  ctx.globalAlpha=0.3+0.7*p.z;
  ctx.fillStyle=p.z>0.72?'#63e6c4':p.z>0.42?'#35c9a7':'#1f9d8a';
  ctx.beginPath();ctx.arc(X,Y,dotR*(0.65+0.55*p.z),0,7);ctx.fill();
  if(p.z>0.78){ctx.globalAlpha=0.85;ctx.fillStyle='#ffffff';
   ctx.beginPath();ctx.arc(X-dotR*0.25,Y-dotR*0.25,dotR*0.34,0,7);ctx.fill()}
 }
 ctx.globalAlpha=1;
 /* terminator shading + specular highlight */
 var shade=ctx.createRadialGradient(cx-R*0.55,cy-R*0.6,R*0.2,cx+R*0.35,cy+R*0.45,R*1.55);
 shade.addColorStop(0,'rgba(255,255,255,0)');
 shade.addColorStop(0.62,'rgba(2,10,22,0)');
 shade.addColorStop(1,'rgba(2,24,54,.42)');
 ctx.beginPath();ctx.arc(cx,cy,R,0,7);ctx.fillStyle=shade;ctx.fill();
 var spec=ctx.createRadialGradient(cx-R*0.42,cy-R*0.48,0,cx-R*0.42,cy-R*0.48,R*0.62);
 spec.addColorStop(0,'rgba(255,255,255,.62)');
 spec.addColorStop(1,'rgba(255,255,255,0)');
 ctx.beginPath();ctx.arc(cx,cy,R,0,7);ctx.fillStyle=spec;ctx.fill();
 /* gradient arcs with travelling pulse, west to east */
 var ms=GLOBE.markers.filter(function(m){return m.z>0.02}).slice().sort(function(x,y){return x.x-y.x});
 ctx.lineWidth=1.4;ctx.setLineDash([5,5]);ctx.lineDashOffset=-t*16;
 for(var i=0;i+1<ms.length;i++){
  var A=ms[i],B=ms[i+1];
  var ax=cx+A.x*R,ay=cy-A.y*R,bx=cx+B.x*R,by=cy-B.y*R;
  var qx=cx+(A.x+B.x)/2*R,qy=cy-Math.max(A.y,B.y)*R-R*0.2;
  var ag=ctx.createLinearGradient(ax,ay,bx,by);
  ag.addColorStop(0,'rgba(245,197,66,.25)');
  ag.addColorStop(0.5,'rgba(245,197,66,.95)');
  ag.addColorStop(1,'rgba(245,197,66,.25)');
  ctx.strokeStyle=ag;ctx.shadowColor='rgba(245,197,66,.55)';ctx.shadowBlur=6;
  ctx.beginPath();ctx.moveTo(ax,ay);ctx.quadraticCurveTo(qx,qy,bx,by);ctx.stroke();
  var u=(t*0.22+i*0.37)%1,iu=1-u;
  var px=iu*iu*ax+2*iu*u*qx+u*u*bx,py=iu*iu*ay+2*iu*u*qy+u*u*by;
  ctx.setLineDash([]);
  ctx.beginPath();ctx.arc(px,py,2.4,0,7);ctx.fillStyle='#ffd95e';ctx.fill();
  ctx.setLineDash([5,5]);
 }
 ctx.setLineDash([]);ctx.shadowBlur=0;
 /* markers: pulse ring, glow, white core */
 ms.forEach(function(m,mi){
  var X=cx+m.x*R,Y=cy-m.y*R;
  if(m.on){
   var ph=(t*0.55+mi*0.31)%1;
   ctx.beginPath();ctx.arc(X,Y,4+ph*11,0,7);
   ctx.strokeStyle='rgba(245,197,66,'+(0.6*(1-ph)).toFixed(3)+')';ctx.lineWidth=1.4;ctx.stroke();
  }
  ctx.beginPath();ctx.arc(X,Y,6.5,0,7);
  ctx.fillStyle=m.on?'rgba(245,197,66,.30)':'rgba(190,210,228,.25)';ctx.fill();
  ctx.shadowColor=m.on?'rgba(245,197,66,.85)':'transparent';ctx.shadowBlur=m.on?9:0;
  ctx.beginPath();ctx.arc(X,Y,3.2,0,7);
  ctx.fillStyle=m.on?'#f5c542':'#b9c9d8';ctx.fill();
  ctx.shadowBlur=0;
  ctx.beginPath();ctx.arc(X-0.8,Y-0.8,1.25,0,7);ctx.fillStyle='#ffffff';ctx.fill();
 });
 ctx.restore();
 /* rim light */
 ctx.beginPath();ctx.arc(cx,cy,R,0,7);
 ctx.strokeStyle='rgba(110,195,255,.85)';ctx.lineWidth=1.3;
 ctx.shadowColor='rgba(56,150,230,.65)';ctx.shadowBlur=10;ctx.stroke();ctx.shadowBlur=0;
 bindGlobeDrag(cv);
 if(!GLOBE_ANIM&&!document.hidden){
  GLOBE_ANIM=true;
  var stepFn=function(ts){
   if(document.hidden||!document.getElementById('globe')){GLOBE_ANIM=false;return}
   if(ts-GLOBE_LAST>40){GLOBE_LAST=ts;drawGlobe(ts)}
   requestAnimationFrame(stepFn);
  };
  requestAnimationFrame(stepFn);
 }
}
function globeReproject(){
 GLOBE.markers.forEach(function(m){var p=proj(m.lon,m.lat,GLOBE.lon0,GLOBE.lat0);m.x=p.x;m.y=p.y;m.z=p.z});
 var tags=document.querySelectorAll('.globe-tag');
 [].forEach.call(tags,function(t){
  var m=GLOBE.markers[+t.dataset.i];if(!m)return;
  t.style.display=m.z<=0.02?'none':'';
  t.style.left=((m.x+1)/2*100)+'%';t.style.top=((1-m.y)/2*100)+'%';
  t.style.transform=m.y<-0.35?'translate(-50%,45%)':'translate(-50%,-130%)';
 });
}
function bindGlobeDrag(cv){
 if(cv.dataset.dragBound)return;cv.dataset.dragBound='1';
 var dragging=false,lastX=0,lastY=0;
 cv.addEventListener('pointerdown',function(e){
  dragging=true;lastX=e.clientX;lastY=e.clientY;
  cv.classList.add('dragging');
  try{cv.setPointerCapture(e.pointerId)}catch(err){}
 });
 cv.addEventListener('pointermove',function(e){
  if(!dragging||!GLOBE)return;
  var k=180/Math.max(120,cv.clientWidth);
  GLOBE.lon0-= (e.clientX-lastX)*k;
  GLOBE.lat0=Math.max(-60,Math.min(75,GLOBE.lat0+(e.clientY-lastY)*k));
  lastX=e.clientX;lastY=e.clientY;
  GLOBE_ROT={lon0:GLOBE.lon0,lat0:GLOBE.lat0};
  globeReproject();drawGlobe();
 });
 var end=function(){dragging=false;cv.classList.remove('dragging')};
 cv.addEventListener('pointerup',end);
 cv.addEventListener('pointercancel',end);
}
window.addEventListener('resize',drawGlobe);

/* Visitor dual-IP bar (20261227-34, mockup probe-visitor-dualip-20261227x).
   Foreign exit = the IP Cloudflare sees on /api/state (no extra quota).
   Domestic exit cannot come from Cloudflare, and plain CN echo services
   (myip.ipip.net / 4.ipw.cn / ip.3322.net) send no CORS headers, so a
   browser fetch() to them is blocked and the box stayed —. Instead race
   cross-origin-capable CN endpoints once per page load: pconline JSONP
   (script tag, GBK), bilibili getIpInfo and uapis.cn (CORS JSON), with the
   old echoes as last fallbacks. Only a result located in China (and not
   equal to the foreign exit) counts, so split routing shows the 山西
   direct IP beside the proxy IP. Global proxy (no domestic exit
   measured): domestic box shows the same IP/place as foreign. */
var REGION_ZH={'Shanxi':'山西','Shaanxi':'陕西','Beijing':'北京','Shanghai':'上海','Tianjin':'天津','Chongqing':'重庆','Hebei':'河北','Henan':'河南','Shandong':'山东','Jiangsu':'江苏','Zhejiang':'浙江','Anhui':'安徽','Fujian':'福建','Jiangxi':'江西','Hubei':'湖北','Hunan':'湖南','Guangdong':'广东','Guangxi':'广西','Hainan':'海南','Sichuan':'四川','Guizhou':'贵州','Yunnan':'云南','Liaoning':'辽宁','Jilin':'吉林','Heilongjiang':'黑龙江','Inner Mongolia':'内蒙古','Xinjiang':'新疆','Tibet':'西藏','Qinghai':'青海','Gansu':'甘肃','Ningxia':'宁夏','Hong Kong':'香港','Macau':'澳门','Taiwan':'台湾'};
var CNIP;var FGIP;var VIS_FETCHED=false;var WIN_VER='';
function uaInfo(){
 var ua=navigator.userAgent||'',b='浏览器',m;
 if(m=ua.match(/Edg(?:e|A|iOS)?\\/(\\d+)/))b='Edge '+m[1];
 else if(m=ua.match(/OPR\\/(\\d+)/))b='Opera '+m[1];
 else if(/MicroMessenger/.test(ua))b='微信';
 else if(m=ua.match(/SamsungBrowser\\/(\\d+)/))b='三星浏览器 '+m[1];
 else if(m=ua.match(/Firefox\\/(\\d+)/))b='Firefox '+m[1];
 else if(m=ua.match(/CriOS\\/(\\d+)/))b='Chrome '+m[1];
 else if(m=ua.match(/Chrome\\/(\\d+)/))b='Chrome '+m[1];
 else if(m=ua.match(/Version\\/(\\d+)[\\d.]* Safari/))b='Safari '+m[1];
 var os='操作系统';
 if(/Windows NT 10/.test(ua))os=WIN_VER||'Windows 10/11';
 else if(m=ua.match(/Windows NT ([\\d.]+)/))os='Windows '+m[1];
 else if(m=ua.match(/Android (\\d+)/))os='Android '+m[1];
 else if(m=ua.match(/(?:iPhone|iPad).*?OS (\\d+)/))os='iOS '+m[1];
 else if(m=ua.match(/Mac OS X (\\d+)[._](\\d+)/))os='macOS '+m[1]+'.'+m[2];
 else if(/Linux/.test(ua))os='Linux';
 return{browser:b,os:os};
}
function echoFetch(url){
 var ctl=('AbortController' in window)?new AbortController():null;
 var t=ctl?setTimeout(function(){ctl.abort()},4500):0;
 return fetch(url,{cache:'no-store',signal:ctl?ctl.signal:undefined})
  .then(function(r){if(!r.ok)throw 0;return r.text()})
  .then(function(x){clearTimeout(t);return x});
}
function parseCnEcho(txt){
 var m=String(txt||'').match(/(\\d{1,3}(?:\\.\\d{1,3}){3})/);
 if(!m)return null;
 var loc='',lm=String(txt).match(/来自于[:：]\\s*([^\\n\\r]+)/);
 if(lm){
  var parts=lm[1].trim().split(/\\s+/).filter(function(x){return x&&x!=='中国'});
  var ispTok=parts.filter(function(x){return /电信|联通|移动|铁通|广电|教育网|鹏博士/.test(x)})[0]||'';
  parts=parts.filter(function(x){return !/电信|联通|移动|铁通|广电|教育网|鹏博士/.test(x)});
  loc=parts.slice(0,2).join(' · ');
 }
 return{ip:m[1],loc:loc,isp:ispTok||''};
}
var CN_PROV=/北京|天津|上海|重庆|河北|山西|辽宁|吉林|黑龙江|江苏|浙江|安徽|福建|江西|山东|河南|湖北|湖南|广东|海南|四川|贵州|云南|陕西|甘肃|青海|内蒙古|广西|西藏|宁夏|新疆/;
function ispName(s){
 s=String(s||'');
 if(/联通|unicom/i.test(s))return '中国联通';
 if(/电信|telecom|chinanet/i.test(s))return '中国电信';
 if(/移动|mobile|cmcc/i.test(s))return '中国移动';
 if(/广电/.test(s))return '中国广电';
 if(/教育网/.test(s))return '教育网';
 if(/铁通/.test(s))return '中国铁通';
 if(/鹏博士/.test(s))return '鹏博士';
 if(/长城宽带/.test(s))return '长城宽带';
 s=s.trim();return s.length<=24?s:'';
}
function cnResult(ip,loc,isp){
 ip=String(ip||'').trim();
 if(!/^\\d{1,3}(?:\\.\\d{1,3}){3}$/.test(ip))return null;
 loc=String(loc||'').replace(/省|市/g,'').trim();
 if(!CN_PROV.test(loc))return null;
 var v=(S&&S.visitor)||{};
 if(v.ip&&ip===v.ip&&String(v.country||'').toUpperCase()!=='CN')return null;
 var parts=loc.split(/[\\s·]+/).filter(Boolean);
 return{ip:ip,loc:parts.slice(0,2).join(' · '),isp:ispName(isp)};
}
function cnJsonp(){
 return new Promise(function(resolve,reject){
  var done=false;
  var finish=function(r){if(done)return;done=true;clearTimeout(t);try{delete window.IPCallBack}catch(e){window.IPCallBack=undefined}if(sc.parentNode)sc.parentNode.removeChild(sc);r?resolve(r):reject(0)};
  var t=setTimeout(function(){finish(null)},5000);
  window.IPCallBack=function(d){finish(d?cnResult(d.ip,[d.pro,d.city].filter(Boolean).join(' '),d.addr):null)};
  var sc=document.createElement('script');
  sc.src='https://whois.pconline.com.cn/ipJson.jsp';
  sc.charset='gbk';sc.referrerPolicy='no-referrer';
  sc.onerror=function(){finish(null)};
  document.head.appendChild(sc);
 });
}
function cnFetchJson(url,pick){
 return echoFetch(url).then(function(txt){var r=pick(JSON.parse(txt));if(!r)throw 0;return r});
}
function fetchCnIp(){
 var jobs=[
  cnJsonp(),
  cnFetchJson('https://api.live.bilibili.com/xlive/web-room/v1/index/getIpInfo',function(j){
   var d=(j&&j.data)||{};return d.country==='中国'?cnResult(d.addr,[d.province,d.city].filter(Boolean).join(' '),d.isp):null}),
  cnFetchJson('https://uapis.cn/api/v1/network/myip',function(j){return cnResult(j&&j.ip,j&&j.region,j&&j.isp)}),
  echoFetch('https://myip.ipip.net').then(function(txt){var r=parseCnEcho(txt);var c=r&&cnResult(r.ip,r.loc,r.isp);if(!c)throw 0;return c}),
  echoFetch('https://4.ipw.cn').then(function(txt){var r=parseCnEcho(txt);var v=(S&&S.visitor)||{};if(!r||(v.ip&&r.ip===v.ip&&String(v.country||'').toUpperCase()!=='CN'))throw 0;return{ip:r.ip,loc:'国内'}})
 ];
 return Promise.any(jobs);
}
/* Foreign exit must be geo-validated (20261229-1): when Cloudflare
   sees a CN visitor, the old code took any echo IP that merely
   differed from the domestic box, so a foreign echo routed direct
   (returning another domestic egress IP) showed a domestic IP in
   the foreign box. Race geo endpoints and accept only a result
   whose country is not CN (HK/MO/TW count as foreign, as before);
   direct-routed echoes reject and the race continues to a proxied
   one. Plain IP-only echoes (ipify) cannot be validated, dropped. */
function fgResult(ip,cc,city){
 ip=String(ip||'').trim();cc=String(cc||'').trim().toUpperCase();
 if(!ip||!cc||cc==='CN'||cc==='XX'||cc==='T1')return null;
 if(!/^\\d{1,3}(?:\\.\\d{1,3}){3}$/.test(ip)&&!/^[0-9a-fA-F:]+$/.test(ip))return null;
 var cap=CITY_ZH[city]||city||(COUNTRY_GEO[cc]||[])[0]||'国外';
 return{ip:ip,cap:cap};
}
function fgTrace(url){
 return echoFetch(url).then(function(txt){
  var m=String(txt).match(/^ip=(.+)$/m),l=String(txt).match(/^loc=(.+)$/m);
  var r=m&&fgResult(m[1],l&&l[1],'');if(!r)throw 0;return r});
}
function fgJson(url,pick){
 return echoFetch(url).then(function(txt){var r=pick(JSON.parse(txt));if(!r)throw 0;return r});
}
function fetchFgIp(){
 return Promise.any([
  fgTrace('https://www.cloudflare.com/cdn-cgi/trace'),
  fgTrace('https://discord.com/cdn-cgi/trace'),
  fgJson('https://ipapi.co/json/',function(j){return fgResult(j&&j.ip,j&&j.country_code,j&&j.city)}),
  fgJson('https://ipinfo.io/json',function(j){return fgResult(j&&j.ip,j&&j.country,j&&j.city)}),
  fgJson('https://ipwho.is/',function(j){return j&&j.success!==false?fgResult(j.ip,j.country_code,j.city):null}),
  fgJson('https://api.ip.sb/geoip',function(j){return fgResult(j&&j.ip,j&&j.country_code,j&&j.city)}),
  fgJson('https://get.geojs.io/v1/ip/geo.json',function(j){return fgResult(j&&j.ip,j&&j.country_code,j&&j.city)}),
  fgJson('https://freeipapi.com/api/json',function(j){return fgResult(j&&j.ipAddress,j&&j.countryCode,j&&j.cityName)})
 ]);
}
function fetchVisitorIps(){
 if(VIS_FETCHED)return;VIS_FETCHED=true;
 var done=function(){var el=document.getElementById('visitor-panel');if(el)el.outerHTML=visitorBar()};
 fetchCnIp().then(function(r){CNIP=r;done()}).catch(function(){CNIP=null;done()});
 var v=(S&&S.visitor)||{};
 var vc=String(v.country||'').toUpperCase();
 if(!vc||vc==='CN'||vc==='XX'||vc==='T1'){
  fetchFgIp().then(function(r){FGIP=r;done()}).catch(function(){FGIP=null;done()});
 }
 if(navigator.userAgentData&&navigator.userAgentData.getHighEntropyValues){
  navigator.userAgentData.getHighEntropyValues(['platformVersion']).then(function(h){
   var pv=parseInt(h.platformVersion,10);
   if(!isNaN(pv)){WIN_VER=pv>=13?'Windows 11':'Windows 10';done()}
  }).catch(function(){});
 }
}
function visBox(label,ip,cap,cls){
 return '<div class="vis-box"><span class="vis-lab">'+label+'</span>'
  +'<span class="vis-ip" title="'+esc(ip||'')+'">'+esc(ip||'—')+'</span>'
  +(cap?'<span class="vis-cap '+cls+'">'+esc(cap)+'</span>':'')+'</div>';
}
function visitorBar(){
 var v=(S&&S.visitor)||{};
 var country=String(v.country||'').toUpperCase();
 var cfPlace=CITY_ZH[v.city]||v.city||(COUNTRY_GEO[country]||[])[0]||country;
 var cfCnPlace=[REGION_ZH[v.region]||v.region,CITY_ZH[v.city]||v.city].filter(Boolean).join(' · ');
 var cn,fg;
 if(country&&country!=='CN'){
  fg={ip:v.ip,cap:cfPlace};
  // Global proxy: no separate domestic exit measured, domestic = foreign.
  cn=CNIP===undefined?{ip:'检测中…',cap:''}:CNIP?{ip:CNIP.ip,cap:CNIP.loc||'国内'}:{ip:v.ip||'—',cap:v.ip?cfPlace:''};
 }else{
  cn={ip:(CNIP&&CNIP.ip)||v.ip,cap:(CNIP&&CNIP.loc)||cfCnPlace||'国内'};
  if(CNIP===undefined&&!v.ip)cn={ip:'检测中…',cap:''};
  // Direct (no proxy): accessing foreign sites exits via the domestic
  // IP, so the foreign box shows that same IP/place, not —.
  fg=FGIP===undefined?{ip:'检测中…',cap:''}
    :(FGIP&&FGIP.ip&&FGIP.ip!==cn.ip)?{ip:FGIP.ip,cap:FGIP.cap||'国外'}:{ip:cn.ip,cap:cn.cap};
 }
 var ua=uaInfo();
 // Carrier box (20261229-3, mockup probe-visitor-carrier-20261229a):
 // prefer the ISP measured with the domestic exit (split routing must
 // not show the proxy provider); fall back to Cloudflare's
 // asOrganization for the connection it sees (direct = domestic ISP).
 var isp=(CNIP&&CNIP.isp)||ispName(v.isp)||'—';
 return '<div class="visitor-panel" id="visitor-panel"><div class="visitor-grid">'
  +visBox('访问国内 IP',cn.ip,cn.cap,'cn')
  +visBox('访问国外 IP',fg.ip,fg.cap,'fg')
  +'<div class="vis-box vis-ua vis-isp"><div><span>运营商</span><b title="'+esc(isp)+'">'+esc(isp)+'</b></div></div>'
  +'<div class="vis-box vis-ua"><div><span>浏览器</span><b>'+esc(ua.browser)+'</b></div>'
  +'<div><span>操作系统</span><b>'+esc(ua.os)+'</b></div></div>'
  +'</div></div>';
}
function render(){
 var list=S.servers||[];var on=list.filter(online);
 app.innerHTML='<div class="head"><div class="logo">MX</div><div class="hosted"><span class="cloud">☁</span>托管于 <b>Cloudflare Workers</b></div>'
 +'<div class="head-right"><div class="head-actions">'+modeToggle()+'<button class="manage-btn" onclick="'+(ADMIN?'logout()':'lock()')+'">'+(ADMIN?'退出管理':'管理')+'</button></div></div></div>'
 +visitorBar()
 +(list.length?topPanel(list,on)+'<div class="grid">'+list.map(card).join('')+'</div><div style="height:14px"></div>':'<div class="card empty">'+(ADMIN?'还没有服务器，在 VPS 运行下面一条命令即可接入':'暂无服务器')+'</div>')
 +(ADMIN?'<div class="card add"><div style="font-size:17px;font-weight:600">添加服务器</div><div class="cmd-row"><code>'+esc(S.install)+'</code><button onclick="copyCmd(this,\\'install\\')">复制安装命令</button></div><div class="cmd-row"><code>'+esc(S.uninstall)+'</code><button onclick="copyCmd(this,\\'uninstall\\')">复制卸载命令</button></div>'
 +'<div class="cmd-row mail-row"><span class="mail-lab">邮件提醒</span><input id="alert-email" type="email" placeholder="流量到阈值发到这个邮箱" value="'+esc(MAIL_DRAFT!=null?MAIL_DRAFT:(S.alertEmail||''))+'" oninput="MAIL_DRAFT=this.value"><button onclick="saveAlertEmail()">保存邮箱</button><button onclick="testAlertEmail()">发测试邮件</button></div>'
 +(MAIL_MSG?'<div class="mail-msg">'+esc(MAIL_MSG)+'</div>':'')+'</div>':'');
 drawGlobe();fetchVisitorIps();
}
function segHtml(name,opts,val){return '<div class="seg" id="seg-'+name+'">'+opts.map(function(o){return '<button type="button" data-v="'+o[0]+'" class="'+(val===o[0]?'on':'')+(o[0]==='shutdown'?' red':'')+'" onclick="pickSeg(\\''+name+'\\',\\''+o[0]+'\\')">'+o[1]+'</button>'}).join('')+'</div>'}
function pickSeg(name,v){LIM[name]=v;var el=document.getElementById('seg-'+name);if(el)[].forEach.call(el.children,function(b){b.className=(b.dataset.v===v?'on':'')+(b.dataset.v==='shutdown'?' red':'')});var tr=document.getElementById('throttle-row');if(tr)tr.style.display=LIM.action==='throttle'?'':'none'}
function toggleLimit(){LIM.enabled=!LIM.enabled;document.getElementById('lim-switch').className='switch'+(LIM.enabled?' on':'')}
function closeLimit(){LIMIT_ID=null;LIM=null;SET=null;var w=document.getElementById('limitwrap');if(w)w.remove();load()}
async function copyCmd(btn,kind){var t=kind==='uninstall'?S.uninstall:S.install;var label=btn.textContent;try{await navigator.clipboard.writeText(t)}catch(e){var ta=document.createElement('textarea');ta.value=t;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove()}btn.textContent='已复制';setTimeout(function(){btn.textContent=label},1500)}
var MAIL_DRAFT=null;var MAIL_MSG='';
async function saveAlertEmail(){var v=document.getElementById('alert-email').value.trim();try{var r=await api('/api/servers','POST',{op:'alertEmail',email:v});MAIL_DRAFT=null;MAIL_MSG=v?'提醒邮箱已保存，流量到阈值会发邮件':'提醒邮箱已清空，不再发邮件';if(S)S.alertEmail=r.alertEmail||''}catch(e){MAIL_MSG='保存失败：'+e.message}render()}
async function testAlertEmail(){var v=document.getElementById('alert-email').value.trim();MAIL_MSG='正在发测试邮件…';render();try{await api('/api/servers','POST',{op:'alertTest',email:v});MAIL_MSG='测试邮件已发出，去邮箱看看（没收到查垃圾箱）'}catch(e){MAIL_MSG='测试邮件没发出去：'+e.message}render()}
var SET=null;
function setSwitch(k){SET[k]=!SET[k];document.getElementById('set-sw-'+k).className='switch'+(SET[k]?' on':'')}
function switchRow(k,label,desc){
 return '<div class="switch-row" title="'+esc(desc)+'"><span>'+label+'</span>'
 +'<button type="button" id="set-sw-'+k+'" class="switch'+(SET[k]?' on':'')+'" onclick="setSwitch(\\''+k+'\\')"><i></i></button></div>';
}
function openSettings(id){
 var s=(S.servers||[]).find(function(x){return x.id===id});if(!s)return;
 LIMIT_ID=id;
 var cfg=s.probeCfg||{};
 SET={ping:cfg.ping!=null?cfg.ping:s.pingEnabled!==false,
      route:cfg.route!=null?cfg.route:s.routeEnabled!==false,
      traffic:cfg.traffic!=null?cfg.traffic:s.trafficStats!==false};
 var l=s.limit||{};
 LIM={enabled:!!l.enabled,gb:l.gb||180,mode:l.mode||'both',resetDay:l.resetDay||1,warn:l.warn||'80,90',action:l.action||'remind',throttleMbps:l.throttleMbps||10};
 var days='';for(var d=1;d<=28;d++)days+='<option value="'+d+'"'+(d===LIM.resetDay?' selected':'')+'>每月 '+d+' 日</option>';
 var w=document.createElement('div');w.id='limitwrap';w.className='modalwrap';
 w.innerHTML='<div class="card modal settings-modal"><div class="set-head"><h2>服务器设置 · '+esc(s.name)+'</h2><button class="close" onclick="closeLimit()" aria-label="关闭">×</button></div>'
 +'<div class="set-sec"><div class="set-basic"><span class="set-lab">名称</span><div class="set-ctl"><input id="set-name" value="'+esc(s.name)+'"></div><span class="set-lab">到期日期</span><div class="set-ctl"><input id="set-expiry" type="date" value="'+esc(s.expiry||'')+'"></div></div></div>'
 +'<div class="set-sec"><div class="set-sec-head"><h3>探测设置</h3></div>'
 +switchRow('ping','三网延迟 · 丢包','关了不测延迟，省流量')
 +switchRow('route','回程线路','安装后测一次，之后每月测一次')
 +switchRow('traffic','流量统计','关了速率和本月流量显示 —')
 +'</div>'
 +'<div class="set-sec"><div class="set-sec-head"><h3>流量限制</h3><button type="button" id="lim-switch" class="switch'+(LIM.enabled?' on':'')+'" onclick="toggleLimit()"><i></i></button></div>'
 +'<div class="set-row"><span class="set-lab">每月上限</span><div class="set-ctl set-unit"><input id="lim-gb" type="number" min="0.1" step="any" value="'+LIM.gb+'"><span>GB</span></div></div>'
 +'<div class="set-row"><span class="set-lab">计数方式</span><div class="set-ctl">'+segHtml('mode',[['both','双向合计'],['max','单向取大'],['tx','只算上传']],LIM.mode)+'</div></div>'
 +'<div class="set-row"><span class="set-lab">重置日</span><div class="set-ctl"><select id="lim-reset">'+days+'</select></div></div>'
 +'<div class="set-row"><span class="set-lab">提醒阈值</span><div class="set-ctl">'+segHtml('warn',[['80','80%'],['90','90%'],['80,90','80% + 90%']],LIM.warn)+'</div></div>'
 +'<div class="set-row"><span class="set-lab">超限动作</span><div class="set-ctl">'+segHtml('action',[['remind','只提醒'],['throttle','限速'],['shutdown','关机']],LIM.action)+'</div></div>'
 +'<div class="set-row" id="throttle-row" style="display:'+(LIM.action==='throttle'?'':'none')+'"><span class="set-lab">限速到</span><div class="set-ctl set-unit"><input id="lim-mbps" type="number" min="1" step="1" value="'+LIM.throttleMbps+'"><span>Mbps</span></div></div>'
 +'</div>'
 +'<div class="set-note">保存后下次上报生效，不用重跑命令（旧探针先重跑一次安装命令更新，限速/关机才生效；限速重置后自动恢复，关机后需要手动开机）。到期日期留空就是不显示。</div>'
 +'<div class="set-foot"><button type="button" class="cancel" onclick="closeLimit()">取消</button><button type="button" class="save" onclick="saveSettings()">保存</button></div></div>';
 document.body.appendChild(w);
}
async function saveSettings(){
 var name=document.getElementById('set-name').value.trim();
 var expiry=document.getElementById('set-expiry').value;
 LIM.gb=parseFloat(document.getElementById('lim-gb').value)||180;
 LIM.resetDay=parseInt(document.getElementById('lim-reset').value,10)||1;
 LIM.throttleMbps=parseInt(document.getElementById('lim-mbps').value,10)||10;
 if(LIM.enabled&&LIM.action==='shutdown'&&!confirm('流量用完后自动关机，关机后需要手动开机，确定？'))return;
 await api('/api/servers','POST',{op:'settings',id:LIMIT_ID,name:name,expiry:expiry,
   probeCfg:{ping:SET.ping,route:SET.route,traffic:SET.traffic},limit:LIM});
 closeLimit();
}
async function renameSrv(id){var s=(S.servers||[]).find(function(x){return x.id===id});var name=prompt('服务器名称',s?s.name:'');if(name===null||!name.trim())return;await api('/api/servers','POST',{op:'rename',id:id,name:name.trim()});load()}
async function delSrv(id){if(!confirm('删除这台服务器？探针还在上报的话会重新出现。'))return;await api('/api/servers','POST',{op:'delete',id:id});load()}
/* Live watch socket (20261228-2): while this page is open and
   visible, agents stream rates every 2s over WebSocket and the DO
   broadcasts them -- no polling, no storage writes, ~no quota.
   Rate frames patch only the rate numbers (no full render, so hover
   popups and globe drag are not interrupted). Full reports (60s)
   arrive as server frames. Hidden tab closes the socket, which
   switches agents back to quiet 60s reporting. */
var LIVE=null;var LIVE_RETRY=2000;var LIVE_OPENED=false;var LIVE_HIST_AT=0;
function liveSet(sel,txt){var el=document.querySelector(sel);if(el)el.textContent=txt}
function livePatchRate(d){
 if(!S)return;
 var s=(S.servers||[]).find(function(x){return x.id===d.id});if(!s)return;
 s.rxRate=d.rxRate;s.txRate=d.txRate;
 if(d.cpu!=null)s.cpu=d.cpu;
 if(d.memUsed)s.memUsed=d.memUsed;
 s.at=d.at||Date.now();
 var card=document.querySelector('[data-sid="'+s.id+'"]');
 if(card){
  var rx=card.querySelector('[data-live="rx"]'),tx=card.querySelector('[data-live="tx"]');
  if(rx)rx.textContent=s.trafficStats===false?'—':mbps2(s.rxRate);
  if(tx)tx.textContent=s.trafficStats===false?'—':mbps2(s.txRate);
 }
 var rxNow=0,txNow=0;
 (S.servers||[]).forEach(function(x){if(online(x)&&x.trafficStats!==false){rxNow+=x.rxRate||0;txNow+=x.txRate||0}});
 liveSet('[data-live="top-rx"]',mbps(rxNow));
 liveSet('[data-live="top-tx"]',mbps(txNow));
 var now=Date.now();
 if(now-LIVE_HIST_AT>=1800){
  LIVE_HIST_AT=now;
  RATE_HIST.push({rx:rxNow,tx:txNow});
  if(RATE_HIST.length>60)RATE_HIST.splice(0,RATE_HIST.length-60);
  var daily=(S&&S.dailyStats)||{};
  var peakRx=Math.max(daily.peakRx||0,Math.max.apply(null,RATE_HIST.map(function(e){return e.rx}).concat([0])));
  var peakTx=Math.max(daily.peakTx||0,Math.max.apply(null,RATE_HIST.map(function(e){return e.tx}).concat([0])));
  var sr=document.querySelector('[data-live="spark-rx"]'),st=document.querySelector('[data-live="spark-tx"]');
  if(sr)sr.innerHTML=sparkSvg('rx');
  if(st)st.innerHTML=sparkSvg('tx');
  liveSet('[data-live="peak-rx"]','峰值 '+mbps(peakRx));
  liveSet('[data-live="peak-tx"]','峰值 '+mbps(peakTx));
 }
}
function liveMsg(e){
 var d;try{d=JSON.parse(e.data)}catch(err){return}
 if(d.type==='rate')livePatchRate(d);
 else if(d.type==='server'&&S){
  var i=(S.servers||[]).findIndex(function(x){return x.id===d.server.id});
  if(i>=0)S.servers[i]=d.server;else S.servers.push(d.server);
  if(d.dailyStats)S.dailyStats=d.dailyStats;
  if(!LIMIT_ID&&!LOCKED){recordHistory();render()}
 }
 else if(d.type==='reload')load();
}
function liveReconnect(){LIVE_RETRY=10;if(LIVE)LIVE.close();else connectLive()}
function connectLive(){
 if(document.hidden)return;
 if(LIVE&&(LIVE.readyState===0||LIVE.readyState===1))return;
 var proto=location.protocol==='https:'?'wss:':'ws:';
 LIVE=new WebSocket(proto+'//'+location.host+'/api/live');
 LIVE.onopen=function(){LIVE_RETRY=2000;if(LIVE_OPENED)load();LIVE_OPENED=true};
 LIVE.onmessage=liveMsg;
 LIVE.onclose=function(){LIVE=null;if(!S)load();setTimeout(connectLive,LIVE_RETRY);LIVE_RETRY=Math.min(30000,LIVE_RETRY*2)};
 LIVE.onerror=function(){try{LIVE.close()}catch(e){}};
}
document.addEventListener('visibilitychange',function(){
 if(document.hidden){
  if(LIVE){var w=LIVE;LIVE=null;w.onclose=null;try{w.close()}catch(e){}}
 }else{load();connectLive()}
});
load();connectLive();
setInterval(function(){if(!LIVE||LIVE.readyState!==1)load()},60000);
</script></body></html>`;

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    if (p === "/agent.py") return new Response(AGENT_PY, { headers: { "content-type": "text/x-python" } });
    if (p === "/install.sh") return new Response(INSTALL_SH.replaceAll("__PANEL__", url.origin), { headers: { "content-type": "text/x-shellscript" } });
    if (p === "/api/login" && req.method === "POST") {
      const { pw } = await req.json().catch(() => ({}));
      if (!timingSafe(String(pw || ""), env.SITE_PASSWORD)) return json({ error: "bad password" }, 401);
      const v = await hmac(env.SITE_PASSWORD, "mxprobe-login");
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "content-type": "application/json",
                   "set-cookie": `mxprobe_auth=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000` },
      });
    }
    if (p === "/api/live" && req.method === "GET") {
      // Panel page socket: presence of a viewer switches agents to
      // watch mode (2s rate frames). Original upgrade request goes
      // straight to the DO, which checks the admin cookie itself
      // and filters IPs per viewer.
      return store(env).fetch(req);
    }
    if (p === "/api/agent-live" && req.method === "GET") {
      if (!agentAuthed(req, env)) return json({ error: "unauthorized" }, 401);
      return store(env).fetch(req);
    }
    if (p === "/api/report" && req.method === "POST") {
      if (!agentAuthed(req, env)) return json({ error: "unauthorized" }, 401);
      const b = await req.json().catch(() => null);
      if (!b) return json({ error: "bad json" }, 400);
      b.ip = req.headers.get("cf-connecting-ip") || "";
      const cf = req.cf || {};
      b.region = String(cf.country || "");
      b.city = String(cf.city || "");
      b.lat = cf.latitude == null ? null : Number(cf.latitude);
      b.lon = cf.longitude == null ? null : Number(cf.longitude);
      return store(env).fetch(new Request("https://do/report", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b),
      }));
    }
    if (p === "/api/logout" && req.method === "POST") {
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "content-type": "application/json",
                   "set-cookie": "mxprobe_auth=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" },
      });
    }
    if (p.startsWith("/api/")) {
      if (p === "/api/state" && req.method === "GET") {
        const r = await store(env).fetch(new Request("https://do/servers"));
        const data = await r.json();
        data.visitor = visitorInfo(req);
        data.admin = await authed(req, env);
        if (!data.admin) {
          delete data.alertEmail;
          for (const s of data.servers || []) { delete s.ip; delete s.alertState; }
        }
        if (data.admin) {
          data.install = `bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mxprobe/main/install.sh) ${env.AGENT_TOKEN}`;
          data.uninstall = `bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mxprobe/main/install.sh) uninstall`;
        }
        return json(data);
      }
      if (!(await authed(req, env))) return json({ error: "unauthorized" }, 401);
      if (p === "/api/servers" && req.method === "POST") {
        return store(env).fetch(new Request("https://do/servers", {
          method: "POST", headers: { "content-type": "application/json" }, body: await req.text(),
        }));
      }
      return json({ error: "not found" }, 404);
    }
    return new Response(PAGE, { headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store" } });
  },
};
