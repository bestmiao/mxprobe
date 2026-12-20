import assert from "node:assert";
import worker, { Store } from "../src/index.js";

// In-memory Durable Object stand-in.
class FakeStorage {
  constructor() { this.map = new Map(); }
  async get(k) { return this.map.get(k); }
  async put(k, v) { this.map.set(k, v); }
}
const storeObj = new Store({ storage: new FakeStorage() });
const env = {
  SITE_PASSWORD: "test-pw",
  AGENT_TOKEN: "test-token",
  STORE: { idFromName: () => "main", get: () => storeObj },
};
const call = (path, opts = {}) => worker.fetch(new Request("https://probe.example" + path, opts), env);

// Page + agent + install script served, panel origin substituted.
let r = await call("/");
assert.equal(r.status, 200);
const page = await r.text();
assert.match(page, /MX 探针/);
assert.equal(r.headers.get("cache-control"), "no-store");
assert.match(page, /正在加载/);
// Regression: inline page script must parse (a bad \' escape once killed
// the whole UI and left a blank page).
new Function(page.match(/<script>([\s\S]*)<\/script>/)[1]);
// Regression: 5s polling must not redraw the lock screen and wipe a
// password being typed. lock() is idempotent and load() stops while locked.
assert.match(page, /if\(LOCKED&&document\.getElementById\('pw'\)\)return/);
assert.match(page, /async function load\(\)\{if\(LOCKED\)return;/);
assert.match(page, /closeLock\(\);load\(\)/);
// Default view is the public probe; management (rename/delete/install) is admin-only.
assert.match(page, /ADMIN=!!S\.admin/);
assert.match(page, /退出管理/);
// Region shows flag image only (flag emoji does not render on Windows),
// no city/country text, and the IP is hidden from the page.
assert.match(page, /flag\(s\.region\)\+esc\(s\.name\)/);
assert.match(page, /flagcdn\.com\/w80\//);
assert.doesNotMatch(page, /s\.ip/);
assert.match(page, /\(ADMIN\?'<div class="srv-ops">/);
assert.match(page, /\(ADMIN\?'<div class="card add">/);
r = await call("/install.sh");
assert.match(await r.text(), /https:\/\/probe\.example/);
r = await call("/agent.py");
assert.match(await r.text(), /MX probe agent/);

// State is public (no install command / token); management requires login.
r = await call("/api/state");
assert.equal(r.status, 200);
let pub = await r.json();
assert.equal(pub.admin, false);
assert.equal(pub.install, undefined);
assert.equal((await call("/api/servers", { method: "POST", body: JSON.stringify({ op: "delete", id: "x" }) })).status, 401);
r = await call("/api/login", { method: "POST", body: JSON.stringify({ pw: "no" }) });
assert.equal(r.status, 401);
r = await call("/api/login", { method: "POST", body: JSON.stringify({ pw: "test-pw" }) });
assert.equal(r.status, 200);
const cookie = r.headers.get("set-cookie").split(";")[0];

// Report requires agent token.
const report = {
  agentId: "abc123", name: "香港", host: "hk", os: "Alpine Linux v3.25",
  cpu: 23, cpuCores: 2, load: [0.1, 0.2, 0.3],
  memTotal: 1000, memUsed: 580, diskTotal: 2000, diskUsed: 820,
  rxRate: 3200000, txRate: 800000, monthRx: 100, monthTx: 28, uptime: 518400,
};
r = await call("/api/report", { method: "POST", body: JSON.stringify(report) });
assert.equal(r.status, 401);
r = await call("/api/report", {
  method: "POST",
  headers: { authorization: "Bearer test-token", "cf-connecting-ip": "203.0.113.7" },
  body: JSON.stringify(report),
});
assert.equal(r.status, 200);

// State lists the server and install command; IP is never exposed.
r = await call("/api/state");
pub = await r.json();
assert.equal(pub.servers[0].ip, undefined);
r = await call("/api/state", { headers: { cookie } });
let data = await r.json();
assert.equal(data.servers.length, 1);
assert.equal(data.servers[0].name, "香港");
assert.equal(data.servers[0].ip, undefined);
assert.equal(data.admin, true);
assert.match(data.install, /install\.sh\) test-token/);

// Rename sticks across later reports; delete removes.
r = await call("/api/servers", { method: "POST", headers: { cookie }, body: JSON.stringify({ op: "rename", id: "abc123", name: "阿里云香港" }) });
assert.equal(r.status, 200);
await call("/api/report", {
  method: "POST", headers: { authorization: "Bearer test-token" },
  body: JSON.stringify({ ...report, cpu: 30 }),
});
r = await call("/api/state", { headers: { cookie } });
data = await r.json();
assert.equal(data.servers[0].name, "阿里云香港");
assert.equal(data.servers[0].cpu, 30);
r = await call("/api/servers", { method: "POST", headers: { cookie }, body: JSON.stringify({ op: "delete", id: "abc123" }) });
assert.equal(r.status, 200);
r = await call("/api/state", { headers: { cookie } });
assert.equal((await r.json()).servers.length, 0);

r = await call("/api/logout", { method: "POST", headers: { cookie } });
assert.equal(r.status, 200);
assert.match(r.headers.get("set-cookie"), /Max-Age=0/);

console.log("panel tests passed");
