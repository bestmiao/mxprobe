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

export class Store {
  constructor(state) { this.state = state; }
  async fetch(req) {
    const url = new URL(req.url);
    const get = async (k, d) => (await this.state.storage.get(k)) ?? d;
    if (url.pathname === "/servers" && req.method === "GET") {
      const servers = await get("servers", {});
      return json({ servers: Object.values(servers).sort((a, b) => String(a.name).localeCompare(String(b.name), "zh")) });
    }
    if (url.pathname === "/report" && req.method === "POST") {
      const b = await req.json();
      const id = String(b.agentId || "").slice(0, 64);
      if (!id) return json({ error: "bad report" }, 400);
      const servers = await get("servers", {});
      const old = servers[id] || {};
      servers[id] = {
        id,
        name: old.customName || String(b.name || b.host || id).slice(0, 64),
        customName: old.customName || "",
        host: String(b.host || "").slice(0, 128),
        os: String(b.os || "").slice(0, 128),
        ip: String(b.ip || old.ip || "").slice(0, 64),
        region: String(b.region || old.region || "").slice(0, 64),
        cpu: Math.min(100, num(b.cpu)),
        cpuCores: num(b.cpuCores),
        load: Array.isArray(b.load) ? b.load.slice(0, 3).map(num) : [],
        memTotal: num(b.memTotal), memUsed: num(b.memUsed),
        diskTotal: num(b.diskTotal), diskUsed: num(b.diskUsed),
        rxRate: num(b.rxRate), txRate: num(b.txRate),
        monthRx: num(b.monthRx), monthTx: num(b.monthTx),
        uptime: num(b.uptime),
        at: Date.now(),
      };
      const keep = Object.entries(servers).sort((a, b2) => b2[1].at - a[1].at).slice(0, 50);
      await this.state.storage.put("servers", Object.fromEntries(keep));
      return json({ ok: true });
    }
    if (url.pathname === "/servers" && req.method === "POST") {
      const b = await req.json();
      const servers = await get("servers", {});
      const s = servers[String(b.id || "")];
      if (!s) return json({ error: "not found" }, 404);
      if (b.op === "delete") delete servers[s.id];
      else if (b.op === "rename") {
        s.customName = String(b.name || "").trim().slice(0, 64);
        if (s.customName) s.name = s.customName;
      } else return json({ error: "bad op" }, 400);
      await this.state.storage.put("servers", servers);
      return json({ ok: true });
    }
    return json({ error: "not found" }, 404);
  }
}

function store(env) {
  return env.STORE.get(env.STORE.idFromName("main"));
}

const PAGE = `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>MX 探针</title>
<style>
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}body{margin:0;font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:radial-gradient(900px 500px at 85% -10%,#14507e 0,transparent 60%),radial-gradient(700px 500px at -10% 110%,#0d3a5c 0,transparent 55%),linear-gradient(160deg,#081426,#0a1c30);color:#e8f2f8;min-height:100vh;overflow-x:hidden}
.wrap{width:100%;max-width:1080px;margin:0 auto;padding:20px 16px 40px}
.head{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:16px}
.logo{width:52px;height:52px;border-radius:14px;background:rgba(16,60,92,.8);border:1px solid #1f6f9e;color:#5fd4f2;font-size:22px;font-weight:700;display:flex;align-items:center;justify-content:center}
h1{font-size:24px;margin:0}.sub{color:#8fb3c7;font-size:13px;margin-top:2px}
.pill{margin-left:auto;background:rgba(10,46,38,.85);border:1px solid #14532d;color:#2ee6a8;border-radius:999px;padding:8px 16px;font-size:14px;white-space:nowrap}
.pill.warn{background:rgba(58,42,10,.85);border-color:#7a5a12;color:#f5c542}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}
.stat{background:rgba(16,38,60,.85);border:1px solid #1f425f;border-radius:16px;padding:14px;min-width:0}
.stat span{color:#8fb3c7;font-size:13px}.stat b{font-size:26px;display:block;margin-top:4px;overflow-wrap:anywhere}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.card{background:rgba(16,38,60,.85);border:1px solid #1f425f;border-radius:16px;padding:16px;margin-bottom:14px}
.grid .card{margin-bottom:0}
.srv-head{display:flex;align-items:flex-start;gap:10px}
.dot{width:12px;height:12px;border-radius:50%;background:#2ee6a8;margin-top:7px;flex:0 0 auto}
.dot.off{background:#5b7183}
.srv-name{font-size:19px;font-weight:600;overflow-wrap:anywhere}
.flag{width:26px;height:19px;object-fit:cover;border-radius:4px;vertical-align:-3px;margin-right:8px;border:1px solid rgba(255,255,255,.18)}
.srv-meta{color:#8fb3c7;font-size:13px;margin-top:2px;overflow-wrap:anywhere}
.badge{margin-left:auto;background:rgba(10,46,38,.9);color:#2ee6a8;border-radius:999px;padding:4px 14px;font-size:13px;white-space:nowrap}
.badge.off{background:rgba(40,52,64,.9);color:#8fb3c7}
.bar-row{display:flex;align-items:center;gap:12px;margin-top:12px;font-size:14px}
.bar-row label{width:34px;color:#c7dbe8;flex:0 0 auto}
.bar{flex:1;height:10px;border-radius:999px;background:#1b3049;overflow:hidden}
.bar i{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,#22d3ee,#3b82f6)}
.bar i.hot{background:linear-gradient(90deg,#f5c542,#f97316)}
.bar-row b{width:46px;text-align:right;color:#5fd4f2;font-weight:600;flex:0 0 auto}
.srv-foot{display:flex;gap:16px;flex-wrap:wrap;margin-top:14px;font-size:14px;color:#c7dbe8}
.srv-foot .down{color:#2ee6a8}.srv-foot .up{color:#5fd4f2}
.srv-foot .right{margin-left:auto;color:#8fb3c7}
.srv-ops{display:flex;gap:8px;margin-top:12px}
button{background:linear-gradient(90deg,#0e7490,#1d6fb8);border:0;color:#fff;border-radius:10px;padding:10px 18px;min-height:44px;cursor:pointer;font-weight:600;font-size:15px}
button.ghost{background:#16324a;min-height:36px;padding:6px 14px;font-size:13px}
button.danger{background:#5a2430;min-height:36px;padding:6px 14px;font-size:13px}
input{background:#0a1a2b;border:1px solid #27506e;color:#e8f2f8;border-radius:10px;padding:10px 12px;width:100%;min-height:44px;font-size:16px}
code{background:#0a1a2b;padding:8px 10px;border-radius:8px;display:block;word-break:break-all;overflow-wrap:anywhere;font-size:13px;line-height:1.55;margin:10px 0}
.add{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
.add .grow{flex:1;min-width:220px}
.empty{color:#8fb3c7;text-align:center;padding:28px 0}
#lockwrap{position:fixed;inset:0;background:rgba(4,12,22,.72);display:flex;align-items:center;justify-content:center;padding:16px;z-index:10}
#lock{width:100%;max-width:360px;text-align:center;margin:0}
#lock .row{display:flex;gap:8px}#lock .row button{flex:1}
#lock button{width:100%}
@media(max-width:760px){
 .wrap{padding:14px max(12px,env(safe-area-inset-left)) calc(28px + env(safe-area-inset-bottom)) max(12px,env(safe-area-inset-right))}
 .stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
 .stat b{font-size:21px}
 .grid{grid-template-columns:minmax(0,1fr)}
 .pill{margin-left:0}
 .add button{width:100%}
}
</style></head><body><div class="wrap" id="app"><div class="head"><div class="logo">MX</div><div><h1>MX 探针</h1><div class="sub">正在加载…</div></div></div></div>
<script>
var app=document.getElementById('app');var S=null;var LOCKED=false;var ADMIN=false;
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function fmt(n){n=+n||0;var u=['B','KB','MB','GB','TB'];var i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]}
function rate(n){return fmt(n)+'/s'}
function pct(used,total){return total>0?Math.min(100,Math.round(used/total*100)):0}
function uptime(s){s=+s||0;var d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);if(d)return '运行 '+d+'天 '+h+'时';if(h)return '运行 '+h+'时 '+m+'分';return '运行 '+m+'分'}
function online(s){return Date.now()-s.at<20000}
function flag(r){var m=String(r||'').trim().match(/([A-Za-z]{2})$/);if(!m)return '';var c=m[1].toLowerCase();if(c==='xx'||c==='t1')return '';return '<img class="flag" src="https://flagcdn.com/w80/'+c+'.png" alt="" onerror="this.remove()">'}
async function api(p,m,b){var r=await fetch(p,{method:m||'GET',headers:{'content-type':'application/json'},body:b?JSON.stringify(b):undefined});if(r.status===401){lock();throw new Error('未登录')}var d=await r.json().catch(function(){return{}});if(!r.ok)throw new Error(d.error||('请求失败 '+r.status));return d}
function lock(){if(LOCKED&&document.getElementById('pw'))return;LOCKED=true;var w=document.createElement('div');w.id='lockwrap';w.innerHTML='<div id="lock" class="card"><h1>管理</h1><p class="sub">输入管理密码</p><input id="pw" type="password" placeholder="密码" autocomplete="current-password" onkeydown="if(event.key===\\'Enter\\')login()"><br><br><div class="row"><button class="ghost" onclick="closeLock()">取消</button><button onclick="login()">进入管理</button></div></div>';document.body.appendChild(w);var el=document.getElementById('pw');if(el)el.focus()}
function closeLock(){LOCKED=false;var w=document.getElementById('lockwrap');if(w)w.remove()}
async function login(){var pw=document.getElementById('pw').value;var r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({pw:pw})});if(r.ok){closeLock();load()}else alert('密码不对')}
async function logout(){await fetch('/api/logout',{method:'POST'});load()}
async function load(){if(LOCKED)return;try{S=await api('/api/state');ADMIN=!!S.admin;render()}catch(e){if(!S)app.innerHTML='<div class="head"><div class="logo">MX</div><div><h1>MX 探针</h1><div class="sub">加载失败，正在重试…</div></div></div>'}}
function bar(label,p){return '<div class="bar-row"><label>'+label+'</label><div class="bar"><i class="'+(p>=85?'hot':'')+'" style="width:'+p+'%"></i></div><b>'+p+'%</b></div>'}
function card(s){
 var on=online(s);
 var meta=[s.os].filter(Boolean).join(' · ');
 return '<div class="card"><div class="srv-head"><div class="dot'+(on?'':' off')+'"></div><div><div class="srv-name">'+flag(s.region)+esc(s.name)+'</div><div class="srv-meta">'+esc(meta)+'</div></div><div class="badge'+(on?'':' off')+'">'+(on?'在线':'离线')+'</div></div>'
 +bar('CPU',Math.round(s.cpu))+bar('内存',pct(s.memUsed,s.memTotal))+bar('硬盘',pct(s.diskUsed,s.diskTotal))
 +'<div class="srv-foot"><span class="down">↓ '+rate(s.rxRate)+'</span><span class="up">↑ '+rate(s.txRate)+'</span><span>本月 '+fmt(s.monthRx+s.monthTx)+'</span><span class="right">'+uptime(s.uptime)+'</span></div>'
 +(ADMIN?'<div class="srv-ops"><button class="ghost" onclick="renameSrv(\\''+s.id+'\\')">改名</button><button class="danger" onclick="delSrv(\\''+s.id+'\\')">删除</button></div>':'')+'</div>';
}
function render(){
 var list=S.servers||[];var on=list.filter(online);
 var avg=on.length?Math.round(on.reduce(function(a,s){return a+s.cpu},0)/on.length):0;
 var month=list.reduce(function(a,s){return a+s.monthRx+s.monthTx},0);
 var rx=on.reduce(function(a,s){return a+s.rxRate},0),tx=on.reduce(function(a,s){return a+s.txRate},0);
 var pill=list.length===0?'暂无服务器':(on.length===list.length?on.length+' 台在线 · 全部正常':on.length+'/'+list.length+' 台在线');
 app.innerHTML='<div class="head"><div class="logo">MX</div><div><h1>MX 探针</h1><div class="sub">服务器状态监控 · Cloudflare 面板</div></div><div class="pill'+(on.length===list.length&&list.length?'':' warn')+'">● '+pill+'</div><button class="ghost" onclick="'+(ADMIN?'logout()':'lock()')+'">'+(ADMIN?'退出管理':'管理')+'</button></div>'
 +'<div class="stats"><div class="stat"><span>服务器</span><b>'+on.length+' 台在线</b></div><div class="stat"><span>平均 CPU</span><b>'+avg+'%</b></div><div class="stat"><span>总流量（本月）</span><b>'+fmt(month)+'</b></div><div class="stat"><span>当前总速率</span><b>↓ '+rate(rx)+' ↑ '+rate(tx)+'</b></div></div>'
 +(list.length?'<div class="grid">'+list.map(card).join('')+'</div><div style="height:14px"></div>':'<div class="card empty">'+(ADMIN?'还没有服务器，在 VPS 运行下面一条命令即可接入':'暂无服务器')+'</div>')
 +(ADMIN?'<div class="card add"><div class="grow"><div style="font-size:17px;font-weight:600">添加服务器</div><div class="sub">在 VPS 运行一条命令即可接入探针，每 5 秒上报 CPU / 内存 / 硬盘 / 流量。命令后面可加服务器名称。</div><code>'+esc(S.install)+' 服务器名称</code></div><button onclick="copyInstall(this)">复制安装命令</button></div>':'');
}
async function copyInstall(btn){var t=S.install+' 服务器名称';try{await navigator.clipboard.writeText(t)}catch(e){var ta=document.createElement('textarea');ta.value=t;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove()}btn.textContent='已复制';setTimeout(function(){btn.textContent='复制安装命令'},1500)}
async function renameSrv(id){var s=(S.servers||[]).find(function(x){return x.id===id});var name=prompt('服务器名称',s?s.name:'');if(name===null||!name.trim())return;await api('/api/servers','POST',{op:'rename',id:id,name:name.trim()});load()}
async function delSrv(id){if(!confirm('删除这台服务器？探针还在上报的话会重新出现。'))return;await api('/api/servers','POST',{op:'delete',id:id});load()}
load();setInterval(load,5000);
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
    if (p === "/api/report" && req.method === "POST") {
      if (!agentAuthed(req, env)) return json({ error: "unauthorized" }, 401);
      const b = await req.json().catch(() => null);
      if (!b) return json({ error: "bad json" }, 400);
      b.ip = req.headers.get("cf-connecting-ip") || "";
      const cf = req.cf || {};
      b.region = String(cf.country || "");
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
        for (const s of data.servers || []) delete s.ip;
        data.admin = await authed(req, env);
        if (data.admin) data.install = `bash <(curl -fsSL ${url.origin}/install.sh) ${env.AGENT_TOKEN}`;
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
