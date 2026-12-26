#!/usr/bin/env python3
"""MX probe agent: report CPU / memory / disk / traffic every 5 seconds."""
import hashlib
import ipaddress
import json
import os
import platform
import shutil
import socket
import re
import struct
import subprocess
import threading
import time
import urllib.request

CONF = "/etc/mxprobe.conf"
STATE = "/var/lib/mxprobe/state.json"
INTERVAL = 5
PING_INTERVAL = 60  # Shanxi three-carrier probe once a minute; rides the 5s report
# ICMP ping to Shanxi provincial carrier DNS IPs (real in-province nodes).
# Carrier websites sit on CDN anycast, so TCP to them reads near-node latency
# (HK CU 3ms / LA CU 56ms) -- not Shanxi. DNS UDP queries from overseas get
# no reply, so ICMP it is; slow rate (0.5s) keeps DNS ping rate-limiting low.
#   ct 219.149.135.188 (Shanxi CT DNS) / 240e:4c:4008::1 (CT v6 anycast)
#   cu 202.99.192.66   (Shanxi CU DNS) / 2408:8899::8    (CU v6 anycast)
#   cm 211.138.106.2   (Shanxi CM DNS) / 2409:8088::a    (CM v6 anycast)
# No public Shanxi provincial v6 DNS exists, so v6 uses carrier anycast.
PING_TARGETS = {
    "ct": {"v4": "219.149.135.188", "v6": "240e:4c:4008::1"},
    "cu": {"v4": "202.99.192.66", "v6": "2408:8899::8"},
    "cm": {"v4": "211.138.106.2", "v6": "2409:8088::a"},
}
PING_COUNT = 20     # packets per round; loss in 5% steps
PING_GAP = "0.5"    # seconds between packets; faster trips DNS rate-limit
_ping_cache = {}
_ping_lock = threading.Lock()
ROUTE_INTERVAL = 3600  # host -> China route check hourly; rides the 5s report
# Backbone ASNs seen on the path from this host toward the China targets
# above. This is the host -> China direction (the return path to a user in
# China), not China -> host. Premium first.
ROUTE_ASNS = [
    (4809, "电信 CN2 GIA", "gia"),
    (9929, "联通 9929", "cu9929"),
    (58453, "移动 CMI", "cmi"),
    (4847, "电信 CN2 GT", "cngt"),
    (4837, "普通 4837", "normal"),
    (4134, "电信 163", "normal"),
    (9808, "移动普通", "normal"),
    (17621, "联通普通", "normal"),
]
_route_cache = {}
_route_lock = threading.Lock()
_asn_cache = {}


def load_conf():
    conf = {}
    try:
        with open(CONF) as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    conf[k] = v
    except OSError:
        pass
    conf.setdefault("PANEL", os.environ.get("MXPROBE_PANEL", ""))
    conf.setdefault("TOKEN", os.environ.get("MXPROBE_TOKEN", ""))
    conf.setdefault("NAME", os.environ.get("MXPROBE_NAME", ""))
    return conf


def agent_id():
    raw = ""
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            raw = open(p).read().strip()
            if raw:
                break
        except OSError:
            pass
    if not raw:
        raw = socket.gethostname()
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def cpu_times():
    with open("/proc/stat") as f:
        parts = [int(x) for x in f.readline().split()[1:]]
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    return sum(parts), idle


def mem_info():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, _, rest = line.partition(":")
            info[k] = int(rest.split()[0]) * 1024
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    return total, max(0, total - avail)


def disk_info():
    st = os.statvfs("/")
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    return total, max(0, total - free)


SKIP_IFACE = ("lo", "docker", "veth", "br-", "virbr")


def net_bytes():
    rx = tx = 0
    with open("/proc/net/dev") as f:
        for line in f.readlines()[2:]:
            name, _, rest = line.partition(":")
            name = name.strip()
            if name.startswith(SKIP_IFACE):
                continue
            cols = rest.split()
            rx += int(cols[0])
            tx += int(cols[8])
    return rx, tx


def os_name():
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.strip().split("=", 1)[1].strip('"')
    except OSError:
        pass
    return platform.system()


def month_key():
    # Asia/Shanghai month, regardless of server timezone.
    return time.strftime("%Y-%m", time.gmtime(time.time() + 8 * 3600))


def period_start(reset_day, now=None):
    """Start date (Asia/Shanghai) of the current traffic period."""
    reset_day = max(1, min(28, int(reset_day or 1)))
    t = time.gmtime((now if now is not None else time.time()) + 8 * 3600)
    y, m = t.tm_year, t.tm_mon
    if t.tm_mday < reset_day:
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return "%04d-%02d-%02d" % (y, m, reset_day)


def limit_used(rx, tx, mode):
    if mode == "max":
        return max(rx, tx)
    if mode == "tx":
        return tx
    return rx + tx


def default_iface():
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                cols = line.split()
                if len(cols) > 1 and cols[1] == "00000000":
                    return cols[0]
    except OSError:
        pass
    try:
        with open("/proc/net/dev") as f:
            for line in f.readlines()[2:]:
                name = line.partition(":")[0].strip()
                if name and not name.startswith(SKIP_IFACE):
                    return name
    except OSError:
        pass
    return ""


def _run(cmd):
    if os.environ.get("MXPROBE_DRY_RUN"):
        print("dry-run:", " ".join(cmd), flush=True)
        return ""
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout or "command failed").strip()[:200])
    return r.stdout


def throttle_cmds(iface, mbps):
    rate = "%dmbit" % max(1, int(mbps))
    burst = "%dkb" % max(32, int(mbps) * 4)
    return [
        ["tc", "qdisc", "replace", "dev", iface, "root", "tbf",
         "rate", rate, "burst", burst, "latency", "50ms"],
        ["tc", "qdisc", "replace", "dev", iface, "handle", "ffff:", "ingress"],
        ["tc", "filter", "replace", "dev", iface, "parent", "ffff:", "protocol", "ip",
         "prio", "1", "u32", "match", "ip", "src", "0.0.0.0/0",
         "police", "rate", rate, "burst", burst, "drop", "flowid", ":1"],
    ]


def ensure_tc():
    if shutil.which("tc") or os.environ.get("MXPROBE_DRY_RUN"):
        return
    for cmd in (["apk", "add", "--no-cache", "iproute2"],
                ["apt-get", "install", "-y", "-qq", "iproute2"],
                ["yum", "install", "-y", "iproute"]):
        if shutil.which(cmd[0]):
            try:
                _run(cmd)
            except Exception:
                pass
            break
    if not shutil.which("tc"):
        raise RuntimeError("tc not installed (iproute2)")


def apply_throttle(mbps):
    iface = default_iface()
    if not iface:
        raise RuntimeError("no network interface")
    ensure_tc()
    for cmd in throttle_cmds(iface, mbps):
        _run(cmd)
    return iface


def remove_throttle():
    iface = default_iface()
    if not iface or (not shutil.which("tc") and not os.environ.get("MXPROBE_DRY_RUN")):
        return
    for cmd in (["tc", "qdisc", "del", "dev", iface, "root"],
                ["tc", "qdisc", "del", "dev", iface, "ingress"]):
        try:
            _run(cmd)
        except Exception:
            pass  # nothing to remove


def do_shutdown():
    if os.environ.get("MXPROBE_DRY_RUN"):
        print("dry-run: poweroff", flush=True)
        return
    for cmd in (["poweroff"], ["shutdown", "-h", "now"]):
        if shutil.which(cmd[0]):
            subprocess.Popen(cmd)
            return
    raise RuntimeError("no poweroff command")


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(state):
    try:
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        tmp = STATE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, STATE)
    except OSError:
        pass


def enforce_limit(state, directive):
    """Apply panel directive (or local config when panel is unreachable).

    directive: {enabled, gb, mode, resetDay, action, throttleMbps, over}
    Shutdown needs two consecutive over-limit checks, once per period.
    """
    lim = directive if isinstance(directive, dict) else (state.get("limit") or {})
    if directive:
        state["limit"] = {k: lim.get(k) for k in
                          ("enabled", "gb", "mode", "resetDay", "warn", "action", "throttleMbps")}
    over = lim.get("over")
    if over is None:
        used = limit_used(int(state.get("periodRx", 0)), int(state.get("periodTx", 0)),
                          lim.get("mode", "both"))
        over = bool(lim.get("enabled")) and used >= float(lim.get("gb") or 0) * 1024 ** 3
    action = lim.get("action") or "remind"
    try:
        if not lim.get("enabled") or not over or action == "remind":
            if state.get("throttled"):
                remove_throttle()
                state["throttled"] = False
            state["overStreak"] = 0
        elif action == "throttle":
            mbps = int(lim.get("throttleMbps") or 10)
            if not state.get("throttled") or state.get("throttledMbps") != mbps:
                apply_throttle(mbps)
                state["throttled"] = True
                state["throttledMbps"] = mbps
            state["overStreak"] = 0
        elif action == "shutdown":
            if state.get("throttled"):
                remove_throttle()
                state["throttled"] = False
            state["overStreak"] = int(state.get("overStreak", 0)) + 1
            if state["overStreak"] >= 2 and state.get("shutdownDone") != state.get("periodStart"):
                state["shutdownDone"] = state.get("periodStart")
                save_state(state)
                do_shutdown()
        state["limitError"] = ""
    except Exception as e:
        state["limitError"] = str(e)[:200]
        print("limit error:", e, flush=True)
    save_state(state)


def _has_v4():
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                cols = line.split()
                if len(cols) > 1 and cols[1] == "00000000":
                    return True
    except OSError:
        pass
    return False


def _has_v6():
    try:
        with open("/proc/net/if_inet6") as f:
            for line in f:
                cols = line.split()
                # scope 00 = global; skip loopback
                if len(cols) >= 6 and cols[3] == "00" and cols[5] != "lo":
                    return True
    except OSError:
        pass
    return False


def parse_ping(out):
    """Parse ping summary: {ms avg or None, loss %}."""
    m = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
    loss = round(float(m.group(1))) if m else 100
    m = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/", out)
    if not m:
        m = re.search(r"round-trip min/avg/max = [\d.]+/([\d.]+)/", out)
    ms = round(float(m.group(1))) if m else None
    if ms is None:
        loss = 100
    return {"ms": ms, "loss": loss}


def ping_one(host, v6):
    cmd = ["ping", "-6" if v6 else "-4", "-c", str(PING_COUNT),
           "-i", PING_GAP, "-W", "2", host]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=PING_COUNT + 15).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {"ms": None, "loss": 100}
    return parse_ping(out)


def ping_loop():
    while True:
        try:
            result = {"at": int(time.time())}
            v4, v6 = _has_v4(), _has_v6()
            jobs = []
            for key, targets in PING_TARGETS.items():
                result[key] = {}
                if v4:
                    jobs.append((key, "v4", targets["v4"], False))
                if v6:
                    jobs.append((key, "v6", targets["v6"], True))
            def run(job):
                key, ver, host, is6 = job
                result[key][ver] = ping_one(host, is6)
            threads = [threading.Thread(target=run, args=(j,)) for j in jobs]
            for t in threads: t.start()
            for t in threads: t.join(20)
            with _ping_lock:
                _ping_cache.clear()
                _ping_cache.update(result)
        except Exception as e:
            print("ping error:", e, flush=True)
        time.sleep(PING_INTERVAL)


def ping_snapshot():
    with _ping_lock:
        return dict(_ping_cache)


def _icmp_checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _parse_icmp_reply(packet):
    """Return (src_ip, icmp_type) from a raw IPv4 packet, or (None, None)."""
    if len(packet) < 28 or packet[0] >> 4 != 4:
        return None, None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl + 8 or packet[9] != 1:
        return None, None
    src = socket.inet_ntoa(packet[12:16])
    return src, packet[ihl]


def trace_hops_icmp(target, max_hops=30, wait=1.0):
    """ICMP traceroute without external tools (agent runs as root)."""
    hops = []
    ident = os.getpid() & 0xFFFF
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
        for ttl in range(1, max_hops + 1):
            payload = b"mxprobe-route" + struct.pack("!I", ttl)
            header = struct.pack("!BBHHH", 8, 0, 0, ident, ttl)
            checksum = _icmp_checksum(header + payload)
            packet = struct.pack("!BBHHH", 8, 0, checksum, ident, ttl) + payload
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            s.settimeout(wait)
            try:
                s.sendto(packet, (target, 0))
                deadline = time.time() + wait
                while time.time() < deadline:
                    s.settimeout(max(0.05, deadline - time.time()))
                    src, itype = _parse_icmp_reply(s.recv(2048))
                    if src and itype in (0, 11):
                        hops.append(src)
                        if itype == 0 or src == target:
                            return hops
                        break
            except (OSError, socket.timeout):
                continue  # hidden hop; keep going
    return hops


def parse_traceroute(out):
    hops = []
    for line in out.splitlines():
        m = re.match(r"\s*\d+\s+.*?(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            hops.append(m.group(1))
    return hops


def trace_hops(target):
    try:
        hops = trace_hops_icmp(target)
        if hops:
            return hops
    except OSError:
        pass  # no raw socket (not root / blocked); try the binary
    exe = shutil.which("traceroute")
    if not exe:
        return []
    for extra in (["-I"], []):
        try:
            out = subprocess.run(
                [exe, "-n", "-q", "1", "-w", "1", "-m", "30"] + extra + [target],
                capture_output=True, text=True, timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        hops = parse_traceroute(out)
        if hops:
            return hops
    return []


def _dns_txt_query(name, server, timeout=2.0):
    """Minimal DNS TXT lookup (stdlib has no TXT resolver)."""
    txid = struct.unpack("!H", os.urandom(2))[0]
    qname = b"".join(struct.pack("B", len(p)) + p.encode()
                     for p in name.split(".")) + b"\0"
    query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 16, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(query, (server, 53))
        data = s.recv(4096)
    if len(data) < 12 or struct.unpack("!H", data[:2])[0] != txid:
        return []
    qd, an = struct.unpack("!HH", data[4:8])
    pos = 12

    def skip_name(p):
        while p < len(data):
            ln = data[p]
            if ln == 0:
                return p + 1
            if ln & 0xC0 == 0xC0:
                return p + 2
            p += ln + 1
        return p

    for _ in range(qd):
        pos = skip_name(pos) + 4
    texts = []
    for _ in range(an):
        pos = skip_name(pos)
        if pos + 10 > len(data):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == 16 and rdata:
            out, i = b"", 0
            while i < len(rdata):
                ln = rdata[i]
                out += rdata[i + 1:i + 1 + ln]
                i += ln + 1
            texts.append(out.decode("utf-8", "replace"))
    return texts


def _nameservers():
    servers = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1]:
                    servers.append(parts[1])
    except OSError:
        pass
    return servers + ["223.5.5.5", "1.1.1.1"]


def asn_of(ip):
    """Origin ASN of a hop IP via Team Cymru DNS (no API key, hourly only)."""
    if ip in _asn_cache:
        return _asn_cache[ip]
    asn = None
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_global:
            name = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
            for server in _nameservers()[:3]:
                try:
                    texts = _dns_txt_query(name, server)
                except OSError:
                    continue
                if texts:
                    first = texts[0].split("|")[0].strip().split()
                    if first and first[0].isdigit():
                        asn = int(first[0])
                    break
    except ValueError:
        pass
    _asn_cache[ip] = asn
    return asn


def classify_route(asns):
    """Best (label, kind, asn) from ASNs seen toward China; premium first."""
    seen = set(a for a in asns if a)
    for asn, label, kind in ROUTE_ASNS:
        if asn in seen:
            return {"label": label, "kind": kind, "asn": asn}
    return {"label": "线路未知", "kind": "unknown", "asn": 0}


def route_check():
    """Traceroute to the three China targets; classify each + overall."""
    if not _has_v4():
        return {"label": "线路未知", "kind": "unknown", "asn": 0, "at": int(time.time())}
    per, all_asns = {}, []
    for key, targets in PING_TARGETS.items():
        hops = trace_hops(targets["v4"])
        asns = [asn_of(h) for h in dict.fromkeys(hops)]
        all_asns += asns
        per[key] = classify_route(asns)
    best = classify_route(all_asns)
    best.update({"ct": per.get("ct"), "cu": per.get("cu"), "cm": per.get("cm"),
                 "at": int(time.time())})
    return best


def route_loop():
    while True:
        try:
            result = route_check()
            with _route_lock:
                _route_cache.clear()
                _route_cache.update(result)
        except Exception as e:
            print("route error:", e, flush=True)
        time.sleep(ROUTE_INTERVAL)


def route_snapshot():
    with _route_lock:
        return dict(_route_cache)


def main():
    conf = load_conf()
    panel, token = conf["PANEL"].rstrip("/"), conf["TOKEN"]
    if not panel or not token:
        raise SystemExit("missing PANEL/TOKEN in " + CONF)
    aid = agent_id()
    state = load_state()
    if state.get("month") != month_key():
        state.update({"month": month_key(), "rx": 0, "tx": 0})
    threading.Thread(target=ping_loop, daemon=True).start()
    threading.Thread(target=route_loop, daemon=True).start()
    prev_cpu = cpu_times()
    prev_net = net_bytes()
    prev_t = time.time()
    while True:
        time.sleep(INTERVAL)
        now = time.time()
        dt = max(0.1, now - prev_t)
        cur_cpu = cpu_times()
        total_d = cur_cpu[0] - prev_cpu[0]
        idle_d = cur_cpu[1] - prev_cpu[1]
        cpu = round(100.0 * (1 - idle_d / total_d), 1) if total_d > 0 else 0.0
        prev_cpu = cur_cpu
        cur_net = net_bytes()
        drx = max(0, cur_net[0] - prev_net[0])
        dtx = max(0, cur_net[1] - prev_net[1])
        prev_net = cur_net
        prev_t = now
        if state.get("month") != month_key():
            state.update({"month": month_key(), "rx": 0, "tx": 0})
        state["rx"] = int(state.get("rx", 0)) + drx
        state["tx"] = int(state.get("tx", 0)) + dtx
        # Traffic-limit period (reset day from panel config, default 1st).
        lim = state.get("limit") or {}
        pstart = period_start(lim.get("resetDay", 1), now)
        old_start = state.get("periodStart") or ""
        if not old_start:
            state["periodStart"] = pstart
            state.setdefault("periodRx", state["rx"])
            state.setdefault("periodTx", state["tx"])
        elif pstart > old_start:
            # New period: reset counters and undo last period's action.
            state.update({"periodStart": pstart, "periodRx": 0, "periodTx": 0,
                          "throttled": False, "overStreak": 0, "shutdownDone": ""})
            remove_throttle()
        elif pstart < old_start:
            state["periodStart"] = pstart  # reset day changed; keep counters
        state["periodRx"] = int(state.get("periodRx", 0)) + drx
        state["periodTx"] = int(state.get("periodTx", 0)) + dtx
        save_state(state)
        mem_total, mem_used = mem_info()
        disk_total, disk_used = disk_info()
        try:
            uptime = int(float(open("/proc/uptime").read().split()[0]))
        except (OSError, ValueError, IndexError):
            uptime = 0
        try:
            load = [round(x, 2) for x in os.getloadavg()]
        except OSError:
            load = []
        body = {
            "agentId": aid,
            "name": conf.get("NAME") or socket.gethostname(),
            "host": socket.gethostname(),
            "os": os_name(),
            "cpu": max(0.0, min(100.0, cpu)),
            "cpuCores": os.cpu_count() or 1,
            "load": load,
            "memTotal": mem_total,
            "memUsed": mem_used,
            "diskTotal": disk_total,
            "diskUsed": disk_used,
            "rxRate": int(drx / dt),
            "txRate": int(dtx / dt),
            "monthRx": state["rx"],
            "monthTx": state["tx"],
            "periodRx": state["periodRx"],
            "periodTx": state["periodTx"],
            "periodStart": state["periodStart"],
            "limitState": {
                "throttled": bool(state.get("throttled")),
                "error": str(state.get("limitError") or "")[:200],
            },
            "uptime": uptime,
            "ping": ping_snapshot(),
            "route": route_snapshot(),
        }
        req = urllib.request.Request(
            panel + "/api/report",
            data=json.dumps(body).encode(),
            headers={
                "content-type": "application/json",
                "authorization": "Bearer " + token,
                # Cloudflare 403s the default python-urllib agent.
                "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                              "(KHTML, like Gecko) Chrome/120.0 Safari/537.36",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                resp = json.loads(r.read() or b"{}")
            enforce_limit(state, resp.get("limit"))
        except Exception as e:  # keep reporting; enforce locally meanwhile
            print("report error:", e, flush=True)
            enforce_limit(state, None)


if __name__ == "__main__":
    main()
