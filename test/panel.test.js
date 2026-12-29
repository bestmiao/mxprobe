import assert from "node:assert";
import worker, { Store } from "../src/index.js";

// In-memory Durable Object stand-in.
class FakeStorage {
  constructor() { this.map = new Map(); }
  async get(k) { return this.map.get(k); }
  async put(k, v) { if (k && typeof k === "object") for (const [kk, vv] of Object.entries(k)) this.map.set(kk, vv); else this.map.set(k, v); }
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
assert.match(page, /托管于 <b>Cloudflare Workers<\/b>/);
assert.doesNotMatch(page, /<h1>MX 探针<\/h1>/);
// Compact row-of-4 layout: full-row metrics, side-by-side Mbps rates with
// in-page 60-point sparklines (no extra polling/quota), rectangular flag.
assert.match(page, /mxprobe 20261229-3/);
assert.match(page, /安装后测一次，之后每月测一次/);
// Loss aggregate counts only carriers that answered: silent v6 anycast DNS
// targets are unmeasurable, not 100% loss (was bogus 66.7% with 2 silent).
assert.match(page, /filter\(function\(e\)\{return e&&e\.ms!=null\}\)/);
assert.match(page, /!e\|\|e\.ms==null\?'—':e\.loss\+'%'/);
// Day track/badges visible on white glass + route row always 3 equal slots
// + card compressed again (~377 admin).
assert.match(page, /body\[data-mode="day"\] \.metric2 \.bar\{background:#a9c6da/);
assert.match(page, /body\[data-mode="day"\]\.glass \.metric2 \.bar\{background:rgba\(70,106,132,\.45\)\}/);
assert.match(page, /body\[data-mode="day"\] \.squares i\{background:#a9c6da\}/);
assert.match(page, /body\[data-mode="day"\] \.badge\.route-normal,body\[data-mode="day"\] \.badge\.route-intl,body\[data-mode="day"\] \.badge\.route-unknown\{background:#dbe9f4;border-color:#7fa8c4/);
assert.match(page, /Always three equal slots/); assert.match(page, /route-single/);
assert.match(page, /\.srv-head\{height:44px;flex:0 0 44px/); assert.match(page, /\.metric2\{height:50px;flex:0 0 50px/);
assert.match(page, /p>0\?Math\.max\(2\.5,Math\.min\(100,p\)\):0/);
// Partial route (only mobile measured, IPv6) still renders 3 chips in order.
{
  const src = page.match(/function routeShort[\s\S]*?(?=\nfunction card\()/)[0];
  const esc = (s) => String(s == null ? "" : s);
  const routeRow = new Function("esc", src + ";return routeRow;")(esc);
  const html = routeRow({ route: { cm: { label: "移动 CMIN2", kind: "cmin2" } } }, true);
  assert.equal((html.match(/class="badge /g) || []).length, 3);
  assert.ok(html.indexOf("电信 163") < html.indexOf("联通 4837") && html.indexOf("联通 4837") < html.indexOf("移动 CMIN2")); assert.doesNotMatch(html, /未知/);
}
// Up/down values share one smaller size + fixed height (mockup 20261226q).
assert.match(page, /\.rate-line b\{font-size:13px\}/); assert.match(page, /\.srv-head\{height:38px/); assert.match(page, /\.metric2\{height:42px/); assert.match(page, /font-variant-numeric:tabular-nums/); assert.match(page, /\.lat-pill\{width:54px/); assert.match(page, /\.srv-name\{display:flex;align-items:center/);
assert.match(page, /mbps2/); assert.match(page, /cum-line/); assert.match(page, /\.metric2\{height:50px/); assert.match(page, /\.rate-line\{height:24px/); assert.match(page, /\.cum-line\{height:21px/);
// Route badge (host -> China): colored per backbone, tooltip detail.
assert.match(page, /routeRow\(s,on\)/);
assert.match(page, /\.badge\.route-gia\{/); assert.match(page, /\.badge\.route-cu9929\{/);
assert.match(page, /\.badge\.route-cmi\{/); assert.match(page, /\.badge\.route-normal\{/);
assert.match(page, /回程线路/); assert.match(page, /电信 163/); assert.match(page, /route-cmin2/); assert.match(page, /route-row/);
assert.match(page, /metric2/); assert.match(page, /class="rates dual"/); assert.match(page, /latSection\(s,on\)/); assert.match(page, /squares/); assert.match(page, /ip-pill/); assert.match(page, /到期/); assert.match(page, /丢包率/);
assert.match(page, /\.grid\{grid-template-columns:repeat\(3,minmax\(0,1fr\)\)\}/);
// Reference-sized cards (~600x485 admin) + hidden page scrollbar (wheel still scrolls).
assert.match(page, /\.wrap\{max-width:1880px/); assert.match(page, /\.srv-head\{height:50px;flex:0 0 50px/); assert.match(page, /\.metric2\{height:64px;flex:0 0 64px/); assert.match(page, /\.card-body\{padding:16px 18px\}/); assert.match(page, /\.route-row\{height:24px;flex:0 0 24px;margin:0 0 12px\}/);
assert.match(page, /\.srv-head\{height:48px;flex:0 0 48px/); assert.match(page, /\.metric2\{height:56px;flex:0 0 56px/); // compressed ~434 admin
assert.match(page, /三网延迟 · 丢包/); assert.doesNotMatch(page, /上报间隔/); assert.match(page, /probeCfg/);
assert.match(page, /scrollbar-width:none/); assert.match(page, /::-webkit-scrollbar\{width:0/); assert.match(page, /body\{overflow-y:auto\}/);
assert.match(page, /days>3650\?'长期'/);
// Day/night icon-only toggle (20261227-41): sun/moon segmented control,
// no text labels, no theme menu/accent/wallpaper options.
assert.doesNotMatch(page, /☾ 主题/); assert.doesNotMatch(page, /toggleThemeMenu|themeMenu\(\)|setTheme|mxprobe-theme/);
assert.match(page, /mode-seg/); assert.match(page, /setMode/); assert.match(page, /mxprobe-mode/);
assert.match(page, /aria-label="day"/); assert.match(page, /aria-label="night"/);
assert.doesNotMatch(page, /mode-seg[^<]*>\s*(白天|晚上)/);
assert.match(page, /body\[data-mode="night"\]/);
assert.match(page, /Separate latency \/ loss hovers/); assert.match(page, /body\.glass \.card/); assert.match(page, /body\.wall\{/);
assert.match(page, /\.head\{align-items:center;gap:10px\}/); assert.match(page, /\.head \.logo,\.hosted\{width:auto;height:auto;background:none;border:0;border-radius:0;box-shadow:none;padding:0;font-size:18px/); assert.match(page, /body\[data-accent="green"\] \.head \.logo,body\[data-accent="green"\] \.hosted\{background:none;color:#4ade80\}/); assert.match(page, /body\[data-mode="day"\]\[data-accent="green"\] \.head \.logo,body\[data-mode="day"\]\[data-accent="green"\] \.hosted\{color:#15803d\}/);
assert.match(page, /body\[data-mode="day"\] input,body\[data-mode="day"\] select\{background:#ffffff/); assert.match(page, /body\[data-mode="day"\] \.f-label\{color:#466a84\}/); assert.match(page, /\.hosted \.cloud,\.hosted b\{color:inherit;font-size:inherit\}/); assert.match(page, /body\[data-mode="day"\] \.rate-line b,body\[data-mode="day"\] \.foot-line b\.on\{color:#0369a1\}/); assert.doesNotMatch(page, /data-wall/);
assert.match(page, /@media\(max-width:1023px\)\{\.grid\{grid-template-columns:repeat\(2,minmax\(0,1fr\)\)\}\}/);
assert.match(page, /三网延迟 · 最新探测/); assert.match(page, /三网丢包率 · 最新探测/);
// Latency and loss hovers are separate columns, not one shared pop.
assert.match(page, /lat-col" tabindex="0"/); assert.match(page, /lat-col lat-col-loss/);
assert.match(page, /\.lat-col:hover \.pop/); assert.doesNotMatch(page, /\.latwrap:hover \.pop/);
// 20261227-42: .dual>* has overflow:hidden, which clipped the pop inside
// .lat-col so hover showed nothing; lat-col must overflow visible.
assert.match(page, /\.lat-col\{position:relative;min-width:0;overflow:visible\}/);
// Latency pill is the mean of responding carriers, not the min (min read
// as the fastest carrier only and looked too low vs the detail rows).
assert.doesNotMatch(page, /Math\.min\.apply\(null,vals\.map/);
assert.match(page, /ICON\.down/); assert.match(page, /ICON\.up/); assert.match(page, /ICON\.cloudDown/); assert.match(page, /ICON\.cloudUp/); assert.doesNotMatch(page, /☁ ↓/); assert.doesNotMatch(page, /☁ ↑/); assert.match(page, /Mbps/);
assert.match(page, /HIST/); assert.match(page, /h\.length>60/); assert.match(page, /recordHistory\(\);render\(\)/);
assert.match(page, /\.flag\{[^}]*border-radius:4px/); assert.doesNotMatch(page, /\.flag\{[^}]*border-radius:50%/);
assert.match(page, /foot2/); assert.match(page, /本月流量 /);
// Regression: inline page script must parse (a bad \' escape once killed
// the whole UI and left a blank page).
new Function(page.match(/<script>([\s\S]*)<\/script>/)[1]);
// Regression: 5s polling must not redraw the lock screen and wipe a
// password being typed. lock() is idempotent and load() stops while locked.
assert.match(page, /if\(LOCKED&&document\.getElementById\('pw'\)\)return/);
assert.match(page, /async function load\(\)\{if\(LOCKED\|\|LIMIT_ID\)return;/);
assert.match(page, /closeLock\(\);liveReconnect\(\);load\(\)/);
// Live watch socket (20261228-2): no 5s polling; rates stream over
// WebSocket while the page is open+visible, patching only rate
// numbers. Online window follows the 60s report interval.
assert.doesNotMatch(page, /setInterval\(load,5000\)/);
assert.match(page, /connectLive/); assert.match(page, /\/api\/live/);
assert.match(page, /visibilitychange/); assert.match(page, /data-live="rx"/);
assert.match(page, /data-live="top-rx"/); assert.match(page, /livePatchRate/);
assert.match(page, /s\.reportInterval\|\|5/);
assert.match(page, /Math\.max\(20000,\(iv\*2\+10\)\*1000\)/);
// Default view is the public probe; management (rename/delete/install) is admin-only.
assert.match(page, /ADMIN=!!S\.admin/);
assert.match(page, /退出管理/);
// Unified SSH-style login card.
assert.match(page, /loginCard/);assert.match(page, /输入密码/);assert.match(page, /访问密码/);assert.match(page, /loginBtn/);assert.doesNotMatch(page, /进入管理/);assert.doesNotMatch(page, /alert\('密码不对'\)/);
// Region shows flag image only (flag emoji does not render on Windows),
// no city/country text. IP shows only in admin mode.
assert.match(page, /flag\(s\.region\)\+esc\(s\.name\)/);
assert.match(page, /flagcdn\.com\/w80\//);
assert.match(page, /ADMIN\?s\.ip:''/);
// Header summary per Gomami mockup; no stat cards.
assert.match(page, /台在线/); assert.doesNotMatch(page, /globe-on">●/); // no online line under globe
// Globe top panel (mockup probe-globe-20261227v): 3x2 stats + dot globe,
// city markers from CF cf data on report, contained in panel.
assert.match(page, /class="top-panel"/); assert.match(page, /内存用量/); assert.match(page, /硬盘用量/);
assert.match(page, /实时下行/); assert.match(page, /实时上行/); assert.match(page, /累计流量/); assert.match(page, /本月流量/);
assert.match(page, /id="globe"/); assert.match(page, /drawGlobe\(\);/); assert.match(page, /globe-tag/);
assert.match(page, /CITY_ZH/); assert.match(page, /inLand/);
// Globe drag-rotate: pointer drag turns lon/lat, rotation survives re-render.
assert.match(page, /bindGlobeDrag/); assert.match(page, /pointerdown/); assert.match(page, /pointermove/);
assert.match(page, /GLOBE_ROT/); assert.match(page, /cursor:grab/); assert.match(page, /touch-action:pan-y/);
// Globe enlarged (368px, mockup probe-globe-big-20261227z) and initial centre z-weighted, not visible-count
// (which opened on Africa with HK/SG on the rim).
assert.match(page, /\.globe-wrap\{position:relative;width:min\(368px,100%\)/);
assert.match(page, /score\+=mw\(m\)\*proj\(m\.lon,m\.lat,cand,25\)\.z/);
// Premium globe: atmosphere halo, cached land points, animated arc pulse.
assert.match(page, /LAND_PTS/); assert.match(page, /atmosphere halo/);
assert.match(page, /requestAnimationFrame/); assert.match(page, /lineDashOffset/);
assert.match(page, /terminator shading/);
assert.doesNotMatch(page, /width:min\(215px,100%\)/);
// Stats fill (mockup probe-stats-fill-20261227y): summary strip, icons,
// usage bars, rate sparklines + peak, traffic split bars.
assert.match(page, /top-summary/); assert.match(page, /个地区/);
assert.match(page, /平均延迟/); assert.match(page, /平均丢包/); assert.match(page, /今日流量/);
assert.match(page, /ts-ic/); assert.match(page, /ts-bar/); assert.match(page, /已用 /);
assert.match(page, /sparkSvg/); assert.match(page, /RATE_HIST/); assert.match(page, /峰值 /);
assert.match(page, /class="ts-bar"><i class="rx"/); assert.match(page, /dailyStats/);
// Gray-white frosted glass overall, submenus included; globe stays blue.
assert.match(page, /Gray-white frosted glass overall/);
assert.match(page, /linear-gradient\(165deg,#f4f6f8,#e7ebef\)/);
assert.match(page, /body\.glass \.theme-menu,body\.glass \.pop,body\.glass \.modal,body\.glass \.loginCard,[\s\S]*?backdrop-filter:blur\(22px\) saturate\(1\.05\)/);
assert.match(page, /blue globe in every mode/);
assert.match(page, /#1d76c4/); assert.match(page, /#63e6c4/); assert.doesNotMatch(page, /gray-white globe/);

// Merged settings + traffic-limit modal (mockup probe-settings-merge-20261227ab):
// one dialog, one card entry, label-left/control-right, equal cancel/save.
assert.match(page, /settings-modal/); assert.match(page, /探测设置/);
assert.match(page, /\.settings-modal\{max-width:520px;padding:16px 18px 14px\}/);
// Settings colours unified (20261227-48): deep gray-black accents day and night, no blue switch/save/underline.
assert.match(page, /\.settings-modal \.switch\.on\{background:#232a33\}/);
assert.match(page, /\.settings-modal \.set-foot \.save\{width:auto;margin:0;background:linear-gradient\(145deg,#2b333d,#141a21\)/);
assert.match(page, /body\[data-mode="day"\] \.set-lab,body\[data-mode="day"\] \.settings-modal \.switch-row\{color:#232a33\}/);
assert.match(page, /body\[data-mode="night"\] \.set-sec-head h3:after\{background:#232a33\}/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.switch\.on\{background:#232a33;box-shadow/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.set-foot \.save\{background:linear-gradient\(145deg,#2b333d,#141a21\)\}/);
// Settings colour fix (20261227-49): day seg/input re-asserted at body[data-mode]
// specificity so older blue day rules cannot win; seg-selected black, not gray.
assert.match(page, /body\[data-mode="day"\] \.settings-modal \.seg button\{background:transparent;border:0;color:#232a33\}/);
assert.match(page, /body\[data-mode="day"\] \.settings-modal \.seg button\.on\{background:linear-gradient\(145deg,#2b333d,#141a21\)/);
assert.match(page, /body\[data-mode="day"\] \.settings-modal input,body\[data-mode="day"\] \.settings-modal select\{/);
assert.match(page, /body\[data-mode="day"\] \.settings-modal \.switch\.on\{background:#232a33\}/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.switch\{background:rgba\(148,163,184,\.35\)\}/);
// Settings text colour unified (20261227-50): every word one colour per mode,
// unselected seg options included (they were pale gray); only white-on-black
// selected/save and red shutdown differ.
assert.match(page, /Settings text colour unified \(20261227-50\)/);
assert.match(page, /body\[data-mode="day"\] \.settings-modal \.seg button,[\s\S]*?body\[data-mode="day"\] \.settings-modal \.close\{color:#232a33\}/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.seg button,[\s\S]*?body\[data-mode="night"\] \.settings-modal \.close\{color:#e2e8f0\}/);
assert.doesNotMatch(page, /\.settings-modal \.seg button\{[^}]*color:#5d6876/);
// Night colours unified deep gray-black (20261227-51): whole night UI
// (bg/cards/pills/bars/toggle/buttons/submenus) neutral deep gray-black,
// same black as settings accents; no blue accent left in night CSS.
// Globe canvas stays blue (asserted above via #1d76c4).
assert.match(page, /Night colours unified deep gray-black \(20261227-51\)/);
assert.match(page, /linear-gradient\(165deg,#141619,#1e2126\);color:#e2e8f0/);
assert.match(page, /body\[data-mode="night"\] \.mode-seg button\.on\{background:linear-gradient\(145deg,#2b333d,#141a21\)/);
assert.match(page, /body\[data-mode="night"\] \.vis-cap\.cn\{background:linear-gradient\(145deg,#2b333d,#141a21\)/);
assert.match(page, /body\[data-mode="night"\] \.vis-cap\.fg\{background:linear-gradient\(145deg,#2b333d,#141a21\)/);
assert.match(page, /body\[data-mode="night"\] \.switch\.on\{background:#232a33/);
{
  const nightCss = page.slice(page.indexOf('body[data-mode="night"],body[data-mode="night"].wall{'), page.indexOf('</style>'));
  assert.doesNotMatch(nightCss, /#2563eb|#1d4ed8|#38bdf8|#22d3ee|#0ea5e9|#6366f1|#a78bfa|#93c5fd|#7dd3fc|96,165,250|37,99,235/);
}
// Night settings surface fix (20261227-52): switch rows transparent (no
// pale box from the generic night rule), seg track faint, selected /
// switch-on / save the same solid black, section underline visible.
assert.match(page, /Night settings surface fix \(20261227-52\)/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.switch-row\{\s*background:transparent;border:0;box-shadow:none\}/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.seg\{\s*background:rgba\(255,255,255,\.05\)/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.seg button\.on\{\s*background:#111418/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.switch\.on\{\s*background:#111418/);
assert.match(page, /body\[data-mode="night"\] \.settings-modal \.set-foot \.save\{background:#111418/);
assert.match(page, /body\[data-mode="night"\] \.set-sec-head h3:after\{background:#e2e8f0\}/);
assert.match(page, /\.set-basic\{grid-template-columns:60px minmax\(0,1fr\);gap:6px 8px/); // mobile expiry label not overlapped (20261227-53)
assert.match(page, /流量限制/); assert.match(page, /计数方式/);
assert.match(page, /提醒阈值/); assert.match(page, /超限动作/);
assert.match(page, /80% \+ 90%/); assert.match(page, /set-foot/);
assert.match(page, /只提醒/); assert.match(page, /限速/); assert.match(page, /关机/);
assert.match(page, /单向取大/); assert.doesNotMatch(page, /openLimit/);
assert.doesNotMatch(page, /流量限制设置/); assert.doesNotMatch(page, /流量用完以后/);
assert.match(page, /limit:LIM/);
assert.match(page, /if\(LOCKED\|\|LIMIT_ID\)return/);
assert.match(page, /\(ADMIN\?'<div class="srv-ops">/);
assert.match(page, /\(ADMIN\?'<div class="card add">/);
// No subtitle under the title; add-server card has no explanation text
// and the install command carries no server name (rename in the panel).
assert.doesNotMatch(page, /服务器状态监控/);
assert.doesNotMatch(page, /命令后面可加服务器名称/);
assert.doesNotMatch(page, /S\.install\+' 服务器名称'/);
assert.match(page, /esc\(S\.install\)/);
assert.match(page, /esc\(S\.uninstall\)/);
assert.match(page, /复制卸载命令/);
assert.match(page, /copyCmd\(this,\\'uninstall\\'\)/);
r = await call("/install.sh");
assert.match(await r.text(), /https:\/\/probe\.example/);
r = await call("/agent.py");
const agentPy = await r.text();
assert.match(agentPy, /MX probe agent/);
assert.match(agentPy, /INTERVAL = 60/);
assert.doesNotMatch(agentPy, /GCP_INTERVAL|def is_gcp/); // no GCP special case
assert.match(agentPy, /"reportInterval": _probe/);
assert.match(agentPy, /def three_net_enabled/); assert.match(agentPy, /"threeNet": bool\(_probe/); assert.match(agentPy, /apply_probe_directive/); assert.match(agentPy, /trace_hops6/); assert.match(agentPy, /origin6\.asn\.cymru\.com/);
assert.match(page, /三网延迟已关闭/); assert.match(page, /回程线路已关闭/); assert.match(page, /N\/A/);

// Visitor IP bar: info piggybacks on /api/state (no extra requests),
// from CF headers/cf object; page renders flag + IP + version badge.
assert.doesNotMatch(page, /visitorRow\(\)/);
// Visitor dual-IP bar (mockup probe-visitor-dualip-20261227x): domestic exit
// via CN echo once per load, foreign exit from CF visitor, browser/OS boxes.
assert.match(page, /visitorBar\(\)/); assert.match(page, /访问国内 IP/); assert.match(page, /访问国外 IP/);
assert.doesNotMatch(page, /<h4>访客 IP<\/h4>/); assert.doesNotMatch(page, /visitor-panel>h4/);
// Domestic IP: plain CN echoes send no CORS headers (fetch blocked, box
// stayed —), so race pconline JSONP + bilibili/uapis CORS JSON instead.
assert.match(page, /whois\.pconline\.com\.cn\/ipJson\.jsp/); assert.match(page, /IPCallBack/);
assert.match(page, /api\.live\.bilibili\.com\/xlive\/web-room\/v1\/index\/getIpInfo/);
assert.match(page, /uapis\.cn\/api\/v1\/network\/myip/); assert.match(page, /Promise\.any/);
assert.match(page, /myip\.ipip\.net/); assert.match(page, /4\.ipw\.cn/);
// Foreign exit geo-validated (20261229-1): a direct-routed echo
// returning another domestic IP must not show in the foreign box;
// only country != CN results count, IP-only ipify dropped.
assert.match(page, /function fgResult/); assert.match(page, /cc==='CN'/);
assert.match(page, /ipapi\.co\/json/); assert.match(page, /ipinfo\.io\/json/);
assert.match(page, /cdn-cgi\/trace/); assert.match(page, /\^loc=/);
assert.doesNotMatch(page, /api\.ipify\.org/);
// Global proxy: domestic box falls back to the same IP/place as foreign.
assert.match(page, /Global proxy: no separate domestic exit/); assert.match(page, /\{ip:v\.ip\|\|'—',cap:v\.ip\?cfPlace:''\}/);
// Direct (no proxy): foreign box falls back to the domestic IP/place.
assert.match(page, /Direct \(no proxy\): accessing foreign sites/); assert.match(page, /\{ip:cn\.ip,cap:cn\.cap\}/);
// Carrier box (20261229-3, mockup probe-visitor-carrier-20261229a):
// between foreign IP and browser/OS, domestic-measured ISP first,
// Cloudflare asOrganization fallback, normalized to 中国联通 style.
assert.match(page, /<span>运营商<\/span>/); assert.match(page, /vis-ua vis-isp/);
assert.match(page, /function ispName/); assert.match(page, /中国联通/); assert.match(page, /中国电信/); assert.match(page, /中国移动/);
assert.match(page, /\(CNIP&&CNIP\.isp\)\|\|ispName\(v\.isp\)/);
assert.match(page, /\.visitor-grid\{display:grid;grid-template-columns:minmax\(0,1\.12fr\) minmax\(0,1\.12fr\) minmax\(0,\.58fr\) minmax\(0,\.92fr\)/);
assert.match(page, /class="visitor-panel"/);
assert.match(page, /\.visitor-panel\{[^}]*border-radius:12px;padding:8px 10px;margin:4px 0 8px\}/); assert.match(page, /\.vis-box\{[^}]*padding:7px 12px/); assert.match(page, /\.vis-box \.vis-ip\{font-size:15px/); assert.match(page, /\.vis-cap\.cn/); assert.match(page, /\.vis-cap\.fg/);
assert.match(page, /浏览器/); assert.match(page, /操作系统/); assert.match(page, /fetchVisitorIps\(\)/);
// Frosted glass on cards/panels and every submenu (theme menu, pop, modal,
// login card), day white-glass variants included.
assert.match(page, /body\.glass \.theme-menu,body\.glass \.pop,body\.glass \.modal,body\.glass \.loginCard\{[^}]*backdrop-filter:blur\(22px\)/);
assert.match(page, /body\.glass \.card,body\.glass \.top-panel,body\.glass \.visitor-panel\{[^}]*backdrop-filter:blur\(18px\)/);
assert.match(page, /body\[data-mode="day"\]\.glass \.theme-menu/);
// Title drops 山西; latency+loss share one compact line, numbers shrink
// instead of overflowing; long IPv6 stays on one line.
assert.doesNotMatch(page, /山西三网/); assert.match(page, /pms/);
assert.match(page, /lat-pill/); assert.match(page, /latwrap/);

r = await call("/api/state", { headers: { "cf-connecting-ip": "123.45.67.89", "cf-ipcountry": "CN" } });
let vis = (await r.json()).visitor;
assert.equal(vis.ip, "123.45.67.89"); assert.equal(vis.version, "IPv4"); assert.equal(vis.country, "CN");
r = await call("/api/state", { headers: { "cf-connecting-ip": "2408:8207::1", "cf-ipcountry": "CN" } });
vis = (await r.json()).visitor;
assert.equal(vis.version, "IPv6");

// State is public (no install command / token); management requires login.
r = await call("/api/state");
assert.equal(r.status, 200);
let pub = await r.json();
assert.equal(pub.admin, false);
assert.equal(pub.install, undefined);
assert.equal(pub.uninstall, undefined);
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
  rxRate: 3200000, txRate: 800000, monthRx: 100, monthTx: 28, uptime: 518400, reportInterval: 60,
  route: { at: 1798260000,
           ct: { label: "电信 CN2 GIA", kind: "gia", asn: 4809 },
           cu: { label: "联通混合", kind: "cn2mix", asn: 9929 }, // old agent; panel maps to 9929
           cm: { label: "移动 CMIN2", kind: "cmin2", asn: 58807 } },
};
r = await call("/api/report", { method: "POST", body: JSON.stringify(report) });
assert.equal(r.status, 401);
r = await call("/api/report", {
  method: "POST",
  headers: { authorization: "Bearer test-token", "cf-connecting-ip": "203.0.113.7" },
  body: JSON.stringify(report),
});
assert.equal(r.status, 200);

// State lists the server and install command; IP is admin-only.
r = await call("/api/state");
pub = await r.json();
assert.equal(pub.servers[0].ip, undefined);
r = await call("/api/state", { headers: { cookie } });
let data = await r.json();
assert.equal(data.servers.length, 1);
assert.equal(data.servers[0].name, "香港");
assert.equal(data.servers[0].ip, "203.0.113.7");
// Route stored + sanitized (bogus kind -> unknown); public too (no IP leak).
assert.equal(data.servers[0].route.label, undefined); // no cross-carrier best badge
assert.equal(data.servers[0].route.ct.label, "电信 CN2 GIA");
assert.equal(data.servers[0].route.cu.label, "联通 9929"); assert.equal(data.servers[0].route.cu.kind, "cu9929"); assert.equal(data.servers[0].route.cu.asn, 9929);
assert.equal(data.servers[0].route.cm.kind, "cmin2");
assert.equal(pub.servers[0].route.cu.label, "联通 9929");
assert.equal(data.admin, true);
assert.match(data.install, /install\.sh\) test-token/);
assert.equal(data.uninstall, "bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mxprobe/main/install.sh) uninstall");
assert.match(data.install, /raw\.githubusercontent\.com\/bestmiao\/mxprobe\/main\/install\.sh\) test-token/); assert.doesNotMatch(data.install, /jsdelivr/); assert.doesNotMatch(data.uninstall, /jsdelivr/);

// Traffic limit: admin-only save, sanitized, directive returned to agent.
assert.equal((await call("/api/servers", { method: "POST", body: JSON.stringify({ op: "limit", id: "abc123", limit: { enabled: true } }) })).status, 401);
r = await call("/api/servers", { method: "POST", headers: { cookie }, body: JSON.stringify({ op: "limit", id: "abc123", limit: { enabled: true, gb: 0.0000001, mode: "max", resetDay: 99, warn: "80,90", action: "throttle", throttleMbps: 10 } }) });
assert.equal(r.status, 200);
r = await call("/api/state");
pub = await r.json();
assert.equal(pub.servers[0].limit.enabled, true);
assert.equal(pub.servers[0].limit.mode, "max");
assert.equal(pub.servers[0].limit.resetDay, 28);
assert.equal(pub.servers[0].limit.action, "throttle");
assert.equal(pub.servers[0].ip, undefined);
// Report over the (tiny) limit -> directive says over + throttle.
r = await call("/api/report", {
  method: "POST", headers: { authorization: "Bearer test-token" },
  body: JSON.stringify({ ...report, periodRx: 200 * 1024 * 1024, periodTx: 10, periodStart: "2026-12-01" }),
});
assert.equal(r.status, 200);
let directive = (await r.json()).limit;
assert.equal(directive.over, true);
assert.equal(directive.action, "throttle");
assert.equal(directive.throttleMbps, 10);
assert.equal(directive.used, 200 * 1024 * 1024);
// Under limit with both-mode -> not over; limit survives reports.
await call("/api/servers", { method: "POST", headers: { cookie }, body: JSON.stringify({ op: "limit", id: "abc123", limit: { enabled: true, gb: 180, mode: "both", resetDay: 1, warn: "80", action: "shutdown", throttleMbps: 5 } }) });
r = await call("/api/report", {
  method: "POST", headers: { authorization: "Bearer test-token" },
  body: JSON.stringify({ ...report, periodRx: 100, periodTx: 28 }),
});
directive = (await r.json()).limit;
assert.equal(directive.over, false);
assert.equal(directive.action, "shutdown");
assert.equal(directive.used, 128);

// Rename sticks across later reports; delete removes.
r = await call("/api/servers", { method: "POST", headers: { cookie }, body: JSON.stringify({ op: "rename", id: "abc123", name: "阿里云香港" }) });
assert.equal(r.status, 200);
const { route: _drop, ...reportNoRoute } = report;
await call("/api/report", {
  method: "POST", headers: { authorization: "Bearer test-token" },
  body: JSON.stringify({ ...reportNoRoute, cpu: 30 }),
});
r = await call("/api/state", { headers: { cookie } });
data = await r.json();
assert.equal(data.servers[0].name, "阿里云香港");
assert.equal(data.servers[0].cpu, 30);
assert.equal(data.servers[0].reportInterval, 60); // kept when old agent omits it
assert.equal(data.servers[0].route.ct.label, "电信 CN2 GIA"); // kept when agent omits it
r = await call("/api/servers", { method: "POST", headers: { cookie }, body: JSON.stringify({ op: "delete", id: "abc123" }) });
assert.equal(r.status, 200);
r = await call("/api/state", { headers: { cookie } });
assert.equal((await r.json()).servers.length, 0);

r = await call("/api/logout", { method: "POST", headers: { cookie } });
assert.equal(r.status, 200);
assert.match(r.headers.get("set-cookie"), /Max-Age=0/);


// Stack badge 双栈/IPv4/IPv6 + per-card latency version + hover glow.
assert.match(page, /stackBadge/); assert.match(page, /双栈/);
assert.match(page, /\.grid \.card:hover\{border-color:#38bdf8;box-shadow:0 0 0 1px/);
assert.match(page, /pingV\(s\)/); assert.doesNotMatch(page, /var PINGV='v4'/);
// All hosts measure the same three-carrier targets in the v4 slot
// (v6-only via IPv4 egress / NAT64); old agents' v6 anycast latency
// (nearest node) is dropped, never displayed.
await call("/api/report", { method: "POST", headers: { authorization: "Bearer test-token" },
  body: JSON.stringify({ ...report, agentId: "v6only1", ipStack: "v6only", route: {},
    ping: { at: 1, ct: { v4: { ms: 88, loss: 0, via: "tcp" }, v6: { ms: 14, loss: 0 } },
      cu: { v4: { ms: 90, loss: 20, via: "bogus" }, v6: { ms: 15, loss: 0 } } } }) });
r = await call("/api/state", { headers: { cookie } });
data = await r.json();
const v6s = data.servers.find(x => x.id === "v6only1");
assert.equal(v6s.ipStack, "v6only");
assert.equal(v6s.ping.ct.v4.ms, 88); // v6-only host keeps v4-slot latency
assert.equal(v6s.ping.ct.v4.via, "tcp"); // 禁ping fallback method kept
assert.equal(v6s.ping.ct.v6, undefined); // old anycast latency dropped
assert.equal(v6s.ping.cu.v6, undefined);
assert.equal(v6s.ping.cu.v4.via, undefined); // unknown method dropped
assert.match(page, /function pingV\(s\)\{return 'v4'\}/); // fixed slot, no v6 toggle
assert.match(page, /e\.via\.toUpperCase\(\)/);
assert.deepEqual(v6s.route, {});

// threeNet:false (panel toggle off): stale ping + route cleared, rates kept.
await call("/api/report", { method: "POST", headers: { authorization: "Bearer test-token" },
  body: JSON.stringify({ ...report, agentId: "gcp1", threeNet: true,
    ping: { at: 1, ct: { v4: { ms: 178, loss: 0 } } } }) });
await call("/api/report", { method: "POST", headers: { authorization: "Bearer test-token" },
  body: JSON.stringify({ ...report, agentId: "gcp1", threeNet: false, ping: {}, route: {} }) });
r = await call("/api/state", { headers: { cookie } });
data = await r.json();
const gcps = data.servers.find(x => x.id === "gcp1");
assert.equal(gcps.threeNet, false);
assert.deepEqual(gcps.ping, {}); assert.deepEqual(gcps.route, {});
assert.equal(gcps.rxRate, report.rxRate); // online + rates still reported


// Panel toggles: settings probeCfg wins, directive returned to agent.
r = await call("/api/servers", { method: "POST", headers: { cookie },
  body: JSON.stringify({ op: "settings", id: "gcp1", name: "GCP", expiry: "",
    probeCfg: { ping: false, route: true, traffic: false, interval: 20 },
    limit: { enabled: true, gb: 180, mode: "tx", resetDay: 1, warn: "90", action: "remind", throttleMbps: 10 } }) });
assert.equal(r.status, 200);
r = await call("/api/report", { method: "POST", headers: { authorization: "Bearer " + "test-token" },
  body: JSON.stringify({ ...report, agentId: "gcp1", threeNet: true,
    ping: { at: 2, ct: { v4: { ms: 50, loss: 0 } } } }) });
data = await r.json();
assert.deepEqual(data.probe, { ping: false, route: true, traffic: false, interval: 60 }); // stored 20s dropped: always 60s + watch
r = await call("/api/state", { headers: { cookie } }); data = await r.json();
const tg = data.servers.find(x => x.id === "gcp1");
assert.equal(tg.pingEnabled, false); assert.deepEqual(tg.ping, {});
assert.equal(tg.routeEnabled, true); assert.equal(tg.trafficStats, false);
assert.equal(tg.limit.enabled, true); assert.equal(tg.limit.mode, "tx"); // merged save
assert.equal(tg.reportInterval, 60);

// v6only route measured over IPv6 is kept (not dropped as NAT egress).
await call("/api/report", { method: "POST", headers: { authorization: "Bearer " + "test-token" },
  body: JSON.stringify({ ...report, agentId: "v6only1", ipStack: "v6only",
    route: { at: 3, ct: { label: "电信 163", kind: "normal", asn: 4134 },
             cu: { label: "联通 9929", kind: "cu9929", asn: 9929 },
             cm: { label: "移动 CMI", kind: "cmi", asn: 58453 } } }) });
r = await call("/api/state", { headers: { cookie } }); data = await r.json();
const v6r = data.servers.find(x => x.id === "v6only1");
assert.equal(v6r.route.cu.label, "联通 9929");
assert.equal(v6r.route.ct.asn, 4134);

// Globe marker geo: city/lat/lon from report are stored for the panel.
await storeObj.fetch(new Request("https://do/report", { method: "POST",
  body: JSON.stringify({ ...report, agentId: "geo1", city: "Hong Kong", lat: 22.3, lon: 114.2 }) }));
r = await call("/api/state", { headers: { cookie } }); data = await r.json();
const geo = data.servers.find(x => x.id === "geo1");
assert.equal(geo.city, "Hong Kong"); assert.equal(geo.lat, 22.3); assert.equal(geo.lon, 114.2);


// Daily stats: same-day report deltas accumulate today traffic; peak is
// the aggregate fresh rate; traffic-off reports do not add.
{
  const base = { ...report, agentId: "daily1", monthRx: 1000, monthTx: 500, rxRate: 100, txRate: 50 };
  await call("/api/report", { method: "POST", headers: { authorization: "Bearer test-token" }, body: JSON.stringify(base) });
  await call("/api/report", { method: "POST", headers: { authorization: "Bearer test-token" },
    body: JSON.stringify({ ...base, monthRx: 1600, monthTx: 900, rxRate: 300, txRate: 80 }) });
  r = await call("/api/state"); data = await r.json();
  assert.equal(data.dailyStats.rx, 600);
  assert.equal(data.dailyStats.tx, 400);
  assert.ok(data.dailyStats.peakRx >= 300);
  assert.ok(data.dailyStats.peakTx >= 80);
  assert.match(data.dailyStats.date, /^\d{4}-\d{2}-\d{2}$/);
  await call("/api/report", { method: "POST", headers: { authorization: "Bearer test-token" },
    body: JSON.stringify({ ...base, monthRx: 5000, monthTx: 5000, trafficStats: false }) });
  r = await call("/api/state"); data = await r.json();
  assert.equal(data.dailyStats.rx, 600);
  assert.equal(data.dailyStats.tx, 400);
}

console.log("panel tests passed");

// Default 60s report + watch-mode realtime (20261228-2): report
// response carries interval 60, so existing 5s agents switch on
// their next report; rates stream every 2s only while watched.
assert.match(agentPy, /LIVE_SAMPLE = 2/);
assert.match(agentPy, /live_loop/); assert.match(agentPy, /\/api\/agent-live/);
assert.match(agentPy, /"type": "rate"/);
assert.match(agentPy, /"rxRate": rx_rate/);
r = await call("/api/report", { method: "POST",
  headers: { authorization: "Bearer test-token" },
  body: JSON.stringify({ ...report, agentId: "def60", reportInterval: 5 }) });
assert.equal((await r.json()).probe.interval, 60); // existing 5s agent auto-switches
r = await call("/api/state", { headers: { cookie } });
assert.equal((await r.json()).servers.find(x => x.id === "def60").reportInterval, 60);

// Watch mode: rate frames broadcast to viewers with NO storage write
// (quota), wrong-agent frames dropped, last viewer leaving turns
// agents back to quiet.
{
  const storage = new FakeStorage();
  let puts = 0;
  const origPut = storage.put.bind(storage);
  storage.put = async (...a) => { puts++; return origPut(...a); };
  const st = new Store({ storage });
  const mk = (att) => ({ readyState: 1, sent: [], att,
    send(m) { this.sent.push(JSON.parse(m)); },
    deserializeAttachment() { return this.att; } });
  const viewer = mk({ role: "viewer", admin: false });
  const agentSock = mk({ role: "agent", id: "a1" });
  st.sockets = (tag) => tag === "viewer" ? [viewer] : [agentSock];
  st.webSocketMessage(agentSock, JSON.stringify(
    { type: "rate", id: "a1", rxRate: 123, txRate: 45, cpu: 9, memUsed: 7 }));
  assert.equal(viewer.sent.length, 1);
  assert.equal(viewer.sent[0].rxRate, 123);
  assert.equal(puts, 0); // rate frames never touch storage
  st.webSocketMessage(agentSock, JSON.stringify(
    { type: "rate", id: "other", rxRate: 1, txRate: 1 }));
  assert.equal(viewer.sent.length, 1); // spoofed id dropped
  viewer.readyState = 3;
  st.webSocketClose(viewer);
  assert.deepEqual(agentSock.sent, [{ type: "watch", on: false }]);
  // Agent socket needs the token; viewer socket is public like state.
  r = await call("/api/agent-live");
  assert.equal(r.status, 401);
}
console.log("live watch tests passed");


// Traffic-threshold email (20261228-3): 80/90/100 each once per
// period, re-arms next period, public state never leaks the address.
assert.match(page, /邮件提醒/); assert.match(page, /保存邮箱/);
assert.match(page, /发测试邮件/); assert.match(page, /alertEmail/);
{
  const sentMail = [];
  const mailEnv = { EMAIL: { send: async m => { sentMail.push(m); } } };
  const st = new Store({ storage: new FakeStorage() }, mailEnv);
  const doCall = (path, body) => st.fetch(new Request("https://do" + path,
    { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify(body) }));
  const GB = 1024 ** 3;
  const rep = usedGB => ({ agentId: "mail1", name: "MailBox",
    monthRx: usedGB * GB, monthTx: 0,
    periodRx: usedGB * GB, periodTx: 0, periodStart: "2026-12-01" });
  // No address configured yet: crossing sends nothing, marks nothing.
  await doCall("/report", rep(85));
  await doCall("/servers", { op: "limit", id: "mail1",
    limit: { enabled: true, gb: 100, mode: "both", resetDay: 1, warn: "80,90", action: "remind" } });
  await doCall("/report", rep(85));
  assert.equal(sentMail.length, 0);
  // Configure address: still-over usage alerts on next report, once.
  await doCall("/servers", { op: "alertEmail", email: "me@example.com" });
  await doCall("/report", rep(85));
  assert.equal(sentMail.length, 1);
  assert.equal(sentMail[0].to, "me@example.com");
  assert.match(sentMail[0].subject, /80%/);
  await doCall("/report", rep(86));
  assert.equal(sentMail.length, 1); // no repeat for same threshold
  await doCall("/report", rep(95));
  assert.equal(sentMail.length, 2);
  assert.match(sentMail[1].subject, /90%/);
  await doCall("/report", rep(101));
  assert.equal(sentMail.length, 3);
  assert.match(sentMail[2].subject, /超限/);
  await doCall("/report", rep(102));
  assert.equal(sentMail.length, 3);
  // Next period re-arms.
  await doCall("/report", { ...rep(85), periodStart: "2027-01-01" });
  assert.equal(sentMail.length, 4);
  // Test mail + bad address rejected.
  let rr = await doCall("/servers", { op: "alertTest", email: "me@example.com" });
  assert.equal(rr.status, 200); assert.equal(sentMail.length, 5);
  rr = await doCall("/servers", { op: "alertEmail", email: "not-an-email" });
  assert.equal(rr.status, 400);
}
console.log("traffic email tests passed");
