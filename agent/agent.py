#!/usr/bin/env python3
"""MX probe agent: panel toggles for ping/route/traffic.

Defaults for every host (no cloud-vendor special case): full report
every 60s, three-net probing on. While someone has the panel open,
rates stream every 2s over one WebSocket (watch mode) -- messages on
an open socket are not Workers requests and are never stored, so
realtime speed does not burn the daily quota. Nobody watching =
no rate messages, just the 60s report. Panel settings override via
the report response directive; explicit INTERVAL / THREE_NET=off
in conf still win.
"""
import base64
import concurrent.futures
import errno
import hashlib
import ipaddress
import json
import os
import platform
import select
import shutil
import socket
import ssl
import re
import struct
import subprocess
import threading
import time
import urllib.parse
import urllib.request

AGENT_VER = "20261228-2"  # reported to panel; proves the agent updated
CONF = "/etc/mxprobe.conf"
STATE = "/var/lib/mxprobe/state.json"
INTERVAL = 60
LIVE_SAMPLE = 2  # local net sampling; watch-mode rate every sample
WS_PING = 50  # idle keepalive; DO auto-responds pong without waking
PING_INTERVAL = 60  # Shanxi three-carrier probe once a minute; rides the report
# ICMP ping to Shanxi provincial carrier DNS IPs (real in-province nodes).
# Carrier websites sit on CDN anycast, so TCP to them reads near-node latency
# (HK CU 3ms / LA CU 56ms) -- not Shanxi. DNS UDP queries from overseas get
# no reply, so ICMP it is; slow rate (0.5s) keeps DNS ping rate-limiting low.
#   ct 219.149.135.188 (Shanxi CT DNS) / 240e:4c:4008::1 (CT v6 anycast)
#   cu 202.99.192.66   (Shanxi CU DNS) / 2408:8899::8    (CU v6 anycast)
#   cm 211.138.106.2   (Shanxi CM DNS) / 2409:8088::a    (CM v6 anycast)
# Latency/loss on EVERY host measures these Shanxi targets -- never
# the carrier v6 anycast DNS (240e:4c:4008::1 / 2408:8899::8 /
# 2409:8088::a), which answers at the nearest node and reads far
# lower than the true latency to Shanxi (HK host ~14ms). No public
# Shanxi provincial v6 DNS exists, so a v6-only host probes the same
# Shanxi v4 targets through its provider IPv4 egress (same facility,
# so the path to Shanxi is the host's own), or, with no IPv4 egress
# at all, through NAT64 embedding of the same target IPs. The "v6"
# entries below are route-check targets only, never latency targets.
PING_TARGETS = {
    "ct": {"v4": "219.149.135.188", "v6": "240e:4c:4008::1"},
    "cu": {"v4": "202.99.192.66", "v6": "2408:8899::8"},
    "cm": {"v4": "211.138.106.2", "v6": "2409:8088::a"},
}
# v4 fallback when the primary is silent on ICMP: the carrier's Shanxi
# secondary DNS, NOT another city (route extra targets are Shanghai /
# Beijing / Guangdong -- pinging those would not be Shanxi latency).
PING_FALLBACK_V4 = {
    "ct": "59.49.49.49",     # Shanxi CT DNS #2
    "cu": "202.99.192.68",   # Shanxi CU DNS #2
    "cm": "211.138.106.3",   # Shanxi CM DNS #2
}
PING_COUNT = 20     # packets per round; loss in 5% steps
PING_GAP = "0.5"    # seconds between packets; faster trips DNS rate-limit
# Some carrier DNS anycast nodes drop ICMP echo entirely (禁ping) while
# the host is perfectly reachable -- panel showed 不通 for CT/CU v6.
# When ICMP is silent, measure the SAME target IP another way so the
# path (and latency) is unchanged: TCP SYN to port 53 (SYN-ACK or RST
# both prove the round trip), then a UDP DNS query to port 53 (any
# reply, even REFUSED, proves it). Only if all three are silent is the
# carrier truly unmeasurable.
TCP_PROBE_PORT = 53
# CT/CU v6 anycast nodes seen silent on ICMP + TCP/53 + UDP DNS alike;
# a SYN to 443/80 on the same IP still draws SYN-ACK/RST from the host
# stack, and a UDP datagram to a closed high port draws ICMP port
# unreachable -- both measure the same path without echo.
TCP_PROBE_PORTS = (53, 443, 80)
UDP_UNREACH_PORT = 33434  # traceroute-style closed port
TCP_PROBE_COUNT = 10   # samples; loss in 10% steps
TCP_PROBE_TIMEOUT = 2.0
UDP_PROBE_COUNT = 5    # samples; loss in 20% steps
UDP_PROBE_TIMEOUT = 1.5
_ping_cache = {}
_ping_lock = threading.Lock()
ROUTE_INTERVAL = 30 * 24 * 3600  # route check once at startup (install), then monthly
# Return-path (host -> China) backbone ASNs, classified PER CARRIER from the
# ordered hop sequence. Never merge carriers into one "best" badge: a GIA
# hop toward Telecom says nothing about the Unicom path.
#   Telecom: 4809/59.43 CN2 (GIA/GT/mixed by hop order, see classify_ct),
#            4134/202.97 = 163, 23764 = CTGNet international segment.
#   Unicom:  9929/218.105/210.51 = 9929, 4837/219.158 = 4837.
#            10099 is only Unicom international; alone it does NOT prove
#            9929 -- the post-entry 9929/4837 hops decide.
#   Mobile:  58807 = CMIN2 premium, 58453 = CMI ordinary, 9808 = ordinary.
# Well-known backbone hop prefixes, used when the origin-ASN lookup fails or
# a hop IP is originated by a different AS than the backbone carrying it
# (peer/interface addresses). 218.105/210.51 = CU 9929, 59.43 = CN2,
# 219.158 = CU 4837 (169), 202.97 = CT 163.
ROUTE_PREFIXES = [
    ("218.105.", 9929), ("210.51.", 9929),
    ("59.43.", 4809),
    ("219.158.", 4837),
    ("202.97.", 4134),
]
# Extra route targets per carrier: routing is per destination prefix, so a
# single provincial DNS IP can take an ordinary path (e.g. enter via 163)
# while the carrier's premium backbone serves other destinations. A second
# well-known carrier DNS in another region gives the premium path a chance
# to show. Route check only; latency targets stay Shanxi.
ROUTE_EXTRA_TARGETS = {
    "ct": "202.96.209.133",   # Shanghai CT DNS
    "cu": "202.106.0.20",     # Beijing CU DNS
    "cm": "211.136.112.50",   # Guangdong CM DNS
}
ROUTE_EXTRA_TARGETS_V6 = {
    "ct": "240e:4c:4808::1",  # CT v6 DNS #2
    "cu": "2408:8888::8",     # CU v6 DNS #2
    "cm": "2409:8088::b",     # CM v6 DNS #2
}
_route_cache = {}
_route_lock = threading.Lock()
# Effective probe toggles, resolved from defaults + panel directive.
_probe = {"ping": True, "route": True, "traffic": True, "interval": INTERVAL}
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
    conf.setdefault("INTERVAL", os.environ.get("MXPROBE_INTERVAL", ""))
    conf.setdefault("IP_STACK", os.environ.get("MXPROBE_IP_STACK", ""))
    conf.setdefault("THREE_NET", os.environ.get("MXPROBE_THREE_NET", ""))
    return conf




def report_interval(conf):
    """Seconds between reports: explicit INTERVAL conf wins; else 60."""
    try:
        v = int(str(conf.get("INTERVAL") or "").strip())
        if v > 0:
            return max(5, min(3600, v))
    except ValueError:
        pass
    return INTERVAL


def three_net_enabled(conf):
    """Three-carrier latency/loss/route probing, on by default on
    every host; explicit THREE_NET=on/off in conf wins."""
    v = str(conf.get("THREE_NET") or "").strip().lower()
    if v in ("off", "0", "no", "false"):
        return False
    if v in ("on", "1", "yes", "true"):
        return True
    return True


def _conf_interval(conf):
    try:
        v = int(str(conf.get("INTERVAL") or "").strip())
        return max(5, min(3600, v)) if v > 0 else None
    except ValueError:
        return None


def apply_probe_directive(conf, directive):
    """Resolve effective toggles: panel directive over auto defaults.

    directive: {ping, route, traffic, interval} with None = auto.
    Auto: ping/route on + 60s on every host. Explicit conf
    INTERVAL wins for interval; THREE_NET=off hard-disables ping+route.
    Returns the resolved dict (also stored in the _probe global).
    """
    d = directive if isinstance(directive, dict) else {}
    auto_net = three_net_enabled(conf)
    hard_off = str(conf.get("THREE_NET") or "").strip().lower() in (
        "off", "0", "no", "false")
    def pick(key, auto):
        v = d.get(key)
        return auto if v is None else bool(v)
    resolved = {
        "ping": False if hard_off else pick("ping", auto_net),
        "route": False if hard_off else pick("route", auto_net),
        "traffic": pick("traffic", True),
        "interval": _conf_interval(conf) or (
            int(d["interval"]) if str(d.get("interval") or "").isdigit()
            and 5 <= int(d["interval"]) <= 3600 else report_interval(conf)),
    }
    _probe.clear()
    _probe.update(resolved)
    return resolved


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


def _local_v4_addrs():
    """[(ip, prefixlen)] on real interfaces, via SIOCGIFADDR/NETMASK."""
    try:
        import fcntl
    except ImportError:
        return []
    addrs = []
    for _idx, name in socket.if_nameindex():
        if name == "lo" or name.startswith(SKIP_IFACE):
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                def ioctl(req):
                    r = fcntl.ioctl(sock, req, struct.pack("256s", name.encode()[:15]))
                    return socket.inet_ntoa(r[20:24])
                ip, mask = ioctl(0x8915), ioctl(0x891B)  # SIOCGIFADDR, SIOCGIFNETMASK
            plen = bin(struct.unpack("!I", socket.inet_aton(mask))[0]).count("1")
            addrs.append((ip, plen))
        except OSError:
            continue
    return addrs


# Shared-egress-only ranges: CGNAT, benchmarking/fake-ip, IETF special.
_EGRESS_NETS = [ipaddress.ip_network(n) for n in
                ("100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "240.0.0.0/4")]


def classify_ip_stack(v4_addrs, has_v6, cloud_nat=False):
    """'dual' | 'v4' | 'v6only' from interface addresses.

    IPv6-only VPS often get a provider IPv4 *egress* (shared NAT/CGNAT,
    outbound only): a v4 default route exists and ping -4 answers, but
    through the provider's NAT, so three-carrier v4 latency/loss and the
    v4 return route describe the NAT exit, not this host. No public v4
    address on any interface + global v6 therefore means v6only, unless
    this is a big-cloud 1:1 NAT subnet (private addr, dedicated public
    mapping, e.g. AWS/GCP) where v4 measurements are the host's own.
    """
    native = False
    for ip, plen in v4_addrs:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            continue
        if addr.is_global:
            native = True
        elif any(addr in net for net in _EGRESS_NETS):
            pass  # shared egress, not this host's IPv4
        elif plen >= 31:
            pass  # /32 point-to-point shared egress
        elif addr.is_private and cloud_nat:
            native = True  # cloud 1:1 NAT: dedicated public IPv4
        # else: private addr behind shared NAT egress
    if has_v6 and not native:
        return "v6only"
    if native and has_v6:
        return "dual"
    return "v4"


def _is_cloud_nat():
    """Big-cloud DMI: private interface addr is a dedicated 1:1 public IPv4."""
    for path in ("/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/product_name",
                 "/sys/class/dmi/id/bios_vendor", "/sys/class/dmi/id/board_vendor",
                 "/sys/devices/virtual/dmi/id/sys_vendor",
                 "/sys/devices/virtual/dmi/id/product_name"):
        try:
            text = open(path).read().lower()
        except OSError:
            continue
        if any(k in text for k in ("google", "amazon", "microsoft", "oracle",
                                   "ibm", "alibaba", "tencent", "openstack")):
            return True
    return False


def ip_stack(conf=None):
    """Detected stack; IP_STACK=v6only|dual|v4 in conf overrides detection."""
    override = str((conf or {}).get("IP_STACK") or "").strip().lower()
    override = {"ipv6only": "v6only", "ipv6": "v6only", "6": "v6only",
                "ipv4": "v4", "4": "v4"}.get(override, override)
    if override in ("v6only", "dual", "v4"):
        return override
    return classify_ip_stack(_local_v4_addrs(), _has_v6(), _is_cloud_nat())


def parse_ping(out):
    """Parse ping output: {ms median or None, loss %}.

    Median of per-reply times, not the summary avg: one rate-limit /
    jitter spike (e.g. a 900ms reply among 10ms ones) drags avg far
    from the typical latency. Falls back to summary avg when the
    output has no per-reply lines.
    """
    m = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
    loss = round(float(m.group(1))) if m else 100
    times = sorted(float(x) for x in re.findall(r"time[=<]([\d.]+) ?ms", out))
    if times:
        n = len(times)
        ms = round(times[n // 2] if n % 2
                   else (times[n // 2 - 1] + times[n // 2]) / 2)
    else:
        m = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/", out)
        if not m:
            m = re.search(r"round-trip min/avg/max = [\d.]+/([\d.]+)/", out)
        ms = round(float(m.group(1))) if m else None
    if ms is None:
        loss = 100
    return {"ms": ms, "loss": loss}


def _median_ms(times):
    times = sorted(times)
    n = len(times)
    return round(times[n // 2] if n % 2
                 else (times[n // 2 - 1] + times[n // 2]) / 2)


def _samples_result(times, total, via):
    if not times:
        return None
    return {"ms": _median_ms(times),
            "loss": round((total - len(times)) * 100 / total), "via": via}


def _parallel_samples(fn, count, stagger):
    """Run count samples staggered in threads; collect non-None ms."""
    times = []
    lock = threading.Lock()
    def run(i):
        if i:
            time.sleep(stagger * i)
        try:
            ms = fn(i)
        except Exception:
            ms = None
        if ms is not None:
            with lock:
                times.append(ms)
    threads = [threading.Thread(target=run, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(TCP_PROBE_TIMEOUT + stagger * count + 2)
    return times


def _tcp_sample(host, v6, port=None):
    """One TCP SYN round trip to port 53, ms or None.

    SYN-ACK (open) and RST (refused) both come from the target host
    stack, so both measure the real path even when ICMP echo is
    dropped. A dropped SYN (firewall) times out -> None.
    """
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.setblocking(False)
        start = time.monotonic()
        err = s.connect_ex((host, port or TCP_PROBE_PORT))
        if err in (0, errno.ECONNREFUSED):
            return (time.monotonic() - start) * 1000
        if err not in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
            return None
        _, writable, _ = select.select([], [s], [], TCP_PROBE_TIMEOUT)
        if not writable:
            return None
        err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if err in (0, errno.ECONNREFUSED):
            return (time.monotonic() - start) * 1000
        return None
    except OSError:
        return None
    finally:
        try:
            # RST on close: no TIME_WAIT pile-up from probe connects.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                         struct.pack("ii", 1, 0))
        except OSError:
            pass
        s.close()


def tcp_probe(host, v6, port=None):
    times = _parallel_samples(lambda i: _tcp_sample(host, v6, port),
                              TCP_PROBE_COUNT, 0.08)
    return _samples_result(times, TCP_PROBE_COUNT, "tcp")


def _udp_unreach_sample(host, v6):
    """One UDP datagram to a closed high port, ms or None.

    The target host stack answers ICMP port unreachable, which a
    connected UDP socket surfaces as ConnectionRefusedError on recv --
    a real round trip to the target even when echo/53 are filtered.
    A silent drop (firewall) times out -> None.
    """
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.settimeout(UDP_PROBE_TIMEOUT)
        s.connect((host, UDP_UNREACH_PORT))
        start = time.monotonic()
        s.send(b"\x00" * 32)
        try:
            s.recv(2048)
        except ConnectionRefusedError:
            pass  # ICMP port unreachable from the target host
        return (time.monotonic() - start) * 1000
    except OSError:
        return None
    finally:
        s.close()


def udp_unreach_probe(host, v6):
    times = _parallel_samples(lambda i: _udp_unreach_sample(host, v6),
                              UDP_PROBE_COUNT, 0.15)
    return _samples_result(times, UDP_PROBE_COUNT, "udp")


def _dns_query(ident, v6):
    qname = b"".join(bytes([len(p)]) + p.encode()
                     for p in "www.baidu.com".split(".")) + b"\0"
    qtype = 28 if v6 else 1  # AAAA / A
    return (struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
            + qname + struct.pack("!HH", qtype, 1))


def _udp_dns_sample(host, v6, ident):
    """One UDP DNS query round trip to port 53, ms or None.

    Any response (even REFUSED -- carrier DNS often only serves its
    own customers) proves the round trip to the target.
    """
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.settimeout(UDP_PROBE_TIMEOUT)
        start = time.monotonic()
        s.sendto(_dns_query(ident, v6), (host, 53))
        while True:
            data, addr = s.recvfrom(2048)
            if addr[0] == host and len(data) >= 2 \
                    and struct.unpack("!H", data[:2])[0] == ident:
                return (time.monotonic() - start) * 1000
    except OSError:
        return None
    finally:
        s.close()


def udp_dns_probe(host, v6):
    base = int(time.time()) & 0x7FFF
    times = _parallel_samples(
        lambda i: _udp_dns_sample(host, v6, base + i),
        UDP_PROBE_COUNT, 0.15)
    return _samples_result(times, UDP_PROBE_COUNT, "dns")


def _icmp_ping(host, v6):
    cmd = ["ping", "-6" if v6 else "-4", "-c", str(PING_COUNT),
           "-i", PING_GAP, "-W", "2", host]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=PING_COUNT + 15).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""
    r = parse_ping(out)
    if r["ms"] is not None:
        r["via"] = "icmp"
    return r


def ping_one(host, v6, fallback=None):
    r = _icmp_ping(host, v6)
    if r["ms"] is not None:
        return r
    # ICMP silent: 禁ping is not 不通. Try the carrier's second DNS on
    # ICMP first (same measurement), then TCP SYN / UDP DNS against
    # both targets -- same IPs, same path, no echo needed.
    hosts = [host]
    if fallback and fallback != host:
        hosts.append(fallback)
        r = _icmp_ping(fallback, v6)
        if r["ms"] is not None:
            return r
    for port in TCP_PROBE_PORTS:
        for h in hosts:
            r = tcp_probe(h, v6, port)
            if r is not None:
                return r
    for probe in (udp_dns_probe, udp_unreach_probe):
        for h in hosts:
            r = probe(h, v6)
            if r is not None:
                return r
    return {"ms": None, "loss": 100}


def nat64_embed(ip):
    """Well-known NAT64 prefix embedding of an IPv4 target."""
    return str(ipaddress.IPv6Address(
        0x0064FF9B000000000000000000000000 | int(ipaddress.IPv4Address(ip))))


def ping_jobs(has_v4, has_v6):
    """(carrier, slot, host, is6, fallback) jobs: Shanxi targets only.

    Every host -- dual, v4, or v6-only -- measures the same Shanxi
    carrier DNS IPs, reported in the v4 slot. A v6-only host uses its
    provider IPv4 egress when it has one; with no IPv4 egress at all
    it reaches the same target IPs through NAT64 embedding. Carrier
    v6 anycast is never a latency target (nearest-node latency).
    """
    jobs = []
    for key, targets in PING_TARGETS.items():
        if has_v4:
            jobs.append((key, "v4", targets["v4"], False,
                         PING_FALLBACK_V4.get(key)))
        elif has_v6:
            fb = PING_FALLBACK_V4.get(key)
            jobs.append((key, "v4", nat64_embed(targets["v4"]), True,
                         nat64_embed(fb) if fb else None))
    return jobs


def ping_loop():
    while True:
        if not _probe.get("ping", True):
            with _ping_lock:
                _ping_cache.clear()
            time.sleep(10)
            continue
        try:
            result = {"at": int(time.time())}
            jobs = ping_jobs(_has_v4(), _has_v6())
            for key in PING_TARGETS:
                result[key] = {}
            def run(job):
                key, ver, host, is6, fb = job
                result[key][ver] = ping_one(host, is6, fb)
            threads = [threading.Thread(target=run, args=(j,)) for j in jobs]
            for t in threads: t.start()
            for t in threads: t.join(80)  # silent carrier: icmp x2 + tcp ports + udp fallbacks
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


def _parse_icmp_reply(packet, ident=None, seq=None):
    """Return (src_ip, icmp_type) from a raw IPv4 packet, or (None, None).

    When ident/seq are given, only replies to our own probe count: the raw
    socket also sees the ping loop's echo replies to the same targets, and
    accepting one would truncate the trace before the backbone hops.
    """
    if len(packet) < 28 or packet[0] >> 4 != 4:
        return None, None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl + 8 or packet[9] != 1:
        return None, None
    src = socket.inet_ntoa(packet[12:16])
    itype = packet[ihl]
    if ident is not None and itype in (0, 11):
        if itype == 0:  # echo reply carries our id/seq directly
            rid, rseq = struct.unpack("!HH", packet[ihl + 4:ihl + 8])
        else:  # time exceeded embeds the original IP header + ICMP header
            inner = ihl + 8
            if len(packet) < inner + 28:
                return None, None
            inner_ihl = (packet[inner] & 0x0F) * 4
            if inner_ihl < 20 or len(packet) < inner + inner_ihl + 8:
                return None, None
            rid, rseq = struct.unpack(
                "!HH", packet[inner + inner_ihl + 4:inner + inner_ihl + 8])
        if rid != ident or (seq is not None and rseq != seq):
            return None, None
    return src, itype


def trace_hops_icmp(target, max_hops=30, wait=1.0):
    """ICMP traceroute without external tools (agent runs as root)."""
    hops = []
    ident = os.getpid() & 0xFFFF
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
        for ttl in range(1, max_hops + 1):
            found = None
            # Two probes per TTL: one lost reply must not hide a backbone hop.
            for attempt in range(2):
                seq = ttl * 2 + attempt
                payload = b"mxprobe-route" + struct.pack("!I", seq)
                header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
                checksum = _icmp_checksum(header + payload)
                packet = struct.pack("!BBHHH", 8, 0, checksum, ident, seq) + payload
                s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                s.settimeout(wait)
                try:
                    s.sendto(packet, (target, 0))
                    deadline = time.time() + wait
                    while time.time() < deadline:
                        s.settimeout(max(0.05, deadline - time.time()))
                        src, itype = _parse_icmp_reply(s.recv(2048), ident, seq)
                        if src and itype in (0, 11):
                            found = (src, itype)
                            break
                except (OSError, socket.timeout):
                    pass  # hidden hop; retry, then keep going
                if found:
                    break
            if found:
                hops.append(found[0])
                if found[1] == 0 or found[0] == target:
                    return hops
    return hops


def parse_traceroute(out):
    hops = []
    for line in out.splitlines():
        m = re.match(r"\s*\d+\s+.*?(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            hops.append(m.group(1))
    return hops


def trace_hops(target):
    """ICMP first; TCP traceroute fallback when ICMP goes unanswered.

    Some paths rate-limit or drop ICMP echo / time-exceeded, hiding the
    backbone hops; a TCP SYN trace to port 443 usually still answers.
    Keep whichever trace reaches the target, else the longer one.
    """
    hops = []
    try:
        hops = trace_hops_icmp(target)
    except OSError:
        pass  # no raw socket (not root / blocked); try the binary
    if hops and hops[-1] == target:
        return hops
    exe = shutil.which("traceroute")
    if not exe:
        return hops
    # -T = TCP SYN (busybox: -P TCP); then ICMP binary, then UDP default.
    for extra in (["-T", "-p", "443"], ["-P", "TCP", "-p", "443"],
                  ["-I"], []):
        try:
            out = subprocess.run(
                [exe, "-n", "-q", "1", "-w", "1", "-m", "30"] + extra + [target],
                capture_output=True, text=True, timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        cand = parse_traceroute(out)
        if cand and cand[-1] == target:
            return cand
        if len(cand) > len(hops):
            hops = cand
    return hops


def _parse_icmp6_reply(data, ident=None, seq=None):
    """Return ICMPv6 type from a raw ICMPv6 packet, or None.

    Echo reply (129) carries id/seq directly; time exceeded (3) embeds
    the original IPv6 header (40 bytes) + ICMPv6 header.
    """
    if len(data) < 8:
        return None
    itype = data[0]
    if ident is not None and itype in (129, 3):
        if itype == 129:
            rid, rseq = struct.unpack("!HH", data[4:8])
        else:
            inner = 8 + 40
            if len(data) < inner + 8:
                return None
            rid, rseq = struct.unpack("!HH", data[inner + 4:inner + 8])
        if rid != ident or (seq is not None and rseq != seq):
            return None
    return itype


def trace_hops_icmp6(target, max_hops=30, wait=0.7):
    """ICMPv6 traceroute (agent runs as root; kernel fills checksum)."""
    hops = []
    ident = os.getpid() & 0xFFFF
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                       socket.IPPROTO_ICMPV6) as s:
        for ttl in range(1, max_hops + 1):
            if ttl > 6 and not hops:
                break  # ICMPv6 replies filtered; let the UDP trace try
            found = None
            for attempt in range(2):
                seq = ttl * 2 + attempt
                payload = b"mxprobe-route" + struct.pack("!I", seq)
                packet = struct.pack("!BBHHH", 128, 0, 0, ident, seq) + payload
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
                try:
                    s.sendto(packet, (target, 0, 0, 0))
                    deadline = time.time() + wait
                    while time.time() < deadline:
                        s.settimeout(max(0.05, deadline - time.time()))
                        data, addr = s.recvfrom(2048)
                        itype = _parse_icmp6_reply(data, ident, seq)
                        if itype in (129, 3):
                            found = (addr[0], itype)
                            break
                except (OSError, socket.timeout):
                    pass
                if found:
                    break
            if found:
                hops.append(found[0])
                if found[1] == 129 or found[0] == target:
                    return hops
    return hops


def _parse_errqueue6(ancdata):
    """(offender_ip, icmp6_type, code) from an IPV6_RECVERR cmsg, or None.

    struct sock_extended_err { u32 errno; u8 origin, type, code, pad;
    u32 info, data; sockaddr_in6 offender; } -- origin 3 = ICMPv6.
    """
    for level, typ, data in ancdata:
        if level != socket.IPPROTO_IPV6 or typ != 25 or len(data) < 44:
            continue
        if data[4] != 3:  # SO_EE_ORIGIN_ICMP6
            continue
        offender = socket.inet_ntop(socket.AF_INET6, data[24:40])
        return offender, data[5], data[6]
    return None


def trace_hops_udp6(target, max_hops=30, wait=0.7):
    """UDP traceroute via the socket error queue; needs no raw socket.

    Cheap IPv6-only VPS are often LXC/OpenVZ containers where CAP_NET_RAW
    is dropped, so the raw ICMPv6 trace gets nothing and every carrier
    reads unknown. A connected UDP socket with IPV6_RECVERR receives the
    ICMPv6 time-exceeded / port-unreachable errors (with the hop address)
    through MSG_ERRQUEUE without any privilege.
    """
    hops = []
    for ttl in range(1, max_hops + 1):
        if ttl > 6 and not hops:
            break
        found = None
        for attempt in range(2):
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
                    s.setsockopt(socket.IPPROTO_IPV6, 25, 1)  # IPV6_RECVERR
                    s.setsockopt(socket.IPPROTO_IPV6,
                                 socket.IPV6_UNICAST_HOPS, ttl)
                    s.connect((target, 33434 + ttl, 0, 0))
                    s.send(b"mxprobe-route")
                    s.settimeout(wait)
                    _data, anc, _flags, _addr = s.recvmsg(
                        2048, 1024, socket.MSG_ERRQUEUE)
                parsed = _parse_errqueue6(anc)
                if parsed and parsed[1] in (1, 3):
                    found = parsed
                    break
            except (OSError, socket.timeout):
                pass
        if found:
            hops.append(found[0])
            if found[1] == 1 or found[0] == target:
                return hops
    return hops


def parse_traceroute6(out):
    hops = []
    for line in out.splitlines():
        m = re.match(r"\s*\d+\s+.*?([0-9a-fA-F:]*:[0-9a-fA-F:]+)", line)
        if m and ":" in m.group(1):
            hops.append(m.group(1))
    return hops


def trace_hops6(target):
    """IPv6 trace: raw ICMPv6, then unprivileged UDP, then the binary.

    Keep whichever trace reaches the target, else the longest one. The
    UDP error-queue trace matters on container VPS without CAP_NET_RAW,
    where the raw trace silently returns nothing.
    """
    hops = []
    for fn in (trace_hops_icmp6, trace_hops_udp6):
        try:
            cand = fn(target)
        except OSError:
            cand = []
        if cand and cand[-1] == target:
            return cand
        if len(cand) > len(hops):
            hops = cand
    exe = shutil.which("traceroute")
    if not exe:
        return hops
    for extra in (["-6", "-I"], ["-6"]):
        try:
            out = subprocess.run(
                [exe, "-n", "-q", "1", "-w", "1", "-m", "30"] + extra + [target],
                capture_output=True, text=True, timeout=40).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        cand = parse_traceroute6(out)
        if cand and cand[-1] == target:
            return cand
        if len(cand) > len(hops):
            hops = cand
    return hops


def _dns_txt_query(name, server, timeout=1.2):
    """Minimal DNS TXT lookup (stdlib has no TXT resolver)."""
    txid = struct.unpack("!H", os.urandom(2))[0]
    qname = b"".join(struct.pack("B", len(p)) + p.encode()
                     for p in name.split(".")) + b"\0"
    query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 16, 1)
    v6 = ":" in server
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(query, (server, 53, 0, 0) if v6 else (server, 53))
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
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1])
    except OSError:
        pass
    return servers + ["223.5.5.5", "1.1.1.1",
                      "2400:3200::1", "2606:4700:4700::1111"]


def asn_of(ip):
    """Origin ASN of a hop IP via Team Cymru DNS (no API key, monthly only)."""
    if ip in _asn_cache:
        return _asn_cache[ip]
    asn = None
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_global:
            if addr.version == 6:
                # Team Cymru IPv6 origin: reversed nibbles + origin6 zone.
                nib = addr.exploded.replace(":", "")
                name = ".".join(reversed(nib)) + ".origin6.asn.cymru.com"
            else:
                name = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
            servers = list(dict.fromkeys(_nameservers()))
            if addr.version == 6:  # v6-only hosts: query over IPv6 first
                servers.sort(key=lambda x: ":" not in x)
            for server in servers[:4]:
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
    if asn is None:
        asn = _asn_ripestat(ip)
    if asn is not None:  # never cache a failed lookup for the process life
        _asn_cache[ip] = asn
    return asn


def _asn_ripestat(ip):
    """Origin ASN via RIPEstat HTTPS when the Cymru DNS lookup fails.

    IPv6-only hosts often may only query the provider's resolver, so
    direct UDP/53 to Cymru's servers times out for every hop and the
    route reads unknown even though the trace itself worked. HTTPS
    (which the panel report already proves) is the fallback.
    """
    try:
        if not ipaddress.ip_address(ip).is_global:
            return None
        req = urllib.request.Request(
            "https://stat.ripe.net/data/prefix-overview/data.json?resource=" + ip,
            headers={"user-agent": "mxprobe-agent"})
        with urllib.request.urlopen(req, timeout=4) as r:
            data = json.loads(r.read() or b"{}")
        asns = (data.get("data") or {}).get("asns") or []
        if asns and str(asns[0].get("asn", "")).isdigit():
            return int(asns[0]["asn"])
    except Exception:
        pass
    return None


def hop_asns(hops):
    """ASNs for hops in order, looked up in parallel (unique hops only).

    Serial lookups made a full three-carrier check take minutes when
    DNS was slow, so the panel sat on unknown long after a reinstall.
    """
    uniq = list(dict.fromkeys(hops))
    found = {}
    if uniq:
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(8, len(uniq))) as pool:
            for ip, asn in zip(uniq, pool.map(hop_asn, uniq)):
                found[ip] = asn
    return [found.get(h) for h in hops]


# IPv6 carrier space, used only when the origin-ASN lookup fails: a hop
# inside 240e/2408:8/2409:8 is that carrier's backbone even if Cymru and
# RIPEstat both miss it (the usual reason IPv6 ct/cu read unknown while
# cm measured fine). Ordinary ASN on purpose: premium needs real ASN
# evidence, except the known 9929 core block.
ROUTE_PREFIXES_V6 = [
    ("2408:8120::/32", 9929),
    ("240e::/20", 4134),
    ("2408:8000::/20", 4837),
    ("2409:8000::/20", 58453),
]


def hop_asn(ip):
    """ASN for a hop: origin lookup, else known backbone prefix."""
    asn = asn_of(ip)
    if asn:
        return asn
    for prefix, pasn in ROUTE_PREFIXES:
        if ip.startswith(prefix):
            return pasn
    if ":" in ip:
        try:
            addr = ipaddress.ip_address(ip)
            for net, pasn in ROUTE_PREFIXES_V6:
                if addr in ipaddress.ip_network(net):
                    return pasn
        except ValueError:
            pass
    return None


def _route(label, kind, asn):
    return {"label": label, "kind": kind, "asn": asn}


def classify_ct(asns):
    """Telecom by the actual return route: 163 or GIA, never unknown.

    GIA only when the return path really rides CN2: at least two AS4809
    hops and at most one AS4134 delivery hop after them, with no AS4134
    before the CN2 segment. GT/mixed/CTGNet-only paths read 163.
    """
    seq = [a for a in asns if a]
    if 4809 in seq:
        first = seq.index(4809)
        if 4134 not in seq[:first] and seq.count(4809) >= 2 \
                and seq[first:].count(4134) <= 1:
            return _route("电信 CN2 GIA", "gia", 4809)
    return _route("电信 163", "normal", 4134)


def classify_cu(asns):
    """Unicom by the actual return route: 4837 or 9929, never unknown.

    Any AS9929 hop on the return path is 9929 (even with 4837 hops);
    AS10099 alone is only the international segment, reads 4837.
    """
    seq = [a for a in asns if a]
    if 9929 in seq:
        return _route("联通 9929", "cu9929", 9929)
    return _route("联通 4837", "normal", 4837)


def classify_cm(asns):
    """Mobile by the actual return route: CMI or CMIN2, never unknown."""
    seq = [a for a in asns if a]
    if 58807 in seq:
        return _route("移动 CMIN2", "cmin2", 58807)
    return _route("移动 CMI", "cmi", 58453)


# Backbone ASNs that count as real evidence for a carrier; without any,
# route_check tries the extra target before settling for the default.
ROUTE_EVIDENCE = {
    "ct": {4809, 4847, 4134, 23764},
    "cu": {9929, 4837, 10099, 17621},
    "cm": {58807, 58453, 9808},
}
ROUTE_PREMIUM = {"gia", "cu9929", "cmin2"}


CLASSIFIERS = {"ct": classify_ct, "cu": classify_cu, "cm": classify_cm}


def classify_route(carrier, asns):
    return CLASSIFIERS[carrier](asns)


def route_check(publish=None):
    """Traceroute to each carrier's China targets; classify per carrier.

    The Shanxi target is primary (that is where the user is); the extra
    target only fills in when the primary path shows no backbone ASN, so
    a premium hop toward another city cannot relabel the Shanxi path.
    No cross-carrier "best" badge. Carriers run in parallel and each
    result is published as soon as it lands: serial traces plus serial
    ASN lookups took minutes, leaving the panel on unknown.
    """
    at = int(time.time())
    # Forced classification: no unknown badge, default is the ordinary
    # backbone (163 / 4837 / CMI) until premium evidence shows.
    default = {k: classify_route(k, []) for k in PING_TARGETS}
    v6only = ip_stack(load_conf()) == "v6only" or not _has_v4()
    if v6only and not _has_v6():
        return {**default, "at": at}

    def one(key, targets):
        result = default[key]
        # Pure-IPv6 host (shared IPv4 egress): trace over IPv6 to the
        # carrier v6 targets; a v4 trace would classify the NAT exit.
        # Second v6 DNS per carrier: one anycast target often shows no
        # ct/cu backbone hops at all (cm measured, ct/cu unknown).
        cand = (targets["v6"], ROUTE_EXTRA_TARGETS_V6.get(key)) if v6only else (
            targets["v4"], ROUTE_EXTRA_TARGETS.get(key))
        for target in cand:
            if not target:
                continue
            hops = trace_hops6(target) if v6only else trace_hops(target)
            asns = hop_asns(hops)
            got = classify_route(key, asns)
            if got["kind"] in ROUTE_PREMIUM:
                result = got
                break
            if ROUTE_EVIDENCE[key] & {a for a in asns if a}:
                result = got
                break
            # No backbone evidence on this target: try the extra one,
            # keep the ordinary default if neither shows anything.
        if publish:
            publish(key, result, at)
        return key, result

    per = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        for key, result in pool.map(lambda kv: one(*kv), PING_TARGETS.items()):
            per[key] = result
    per["at"] = at
    return per


def route_loop():
    while True:
        if not _probe.get("route", True):
            with _route_lock:
                _route_cache.clear()
            time.sleep(10)
            continue
        def publish(key, result, at):
            with _route_lock:
                _route_cache[key] = result
                _route_cache["at"] = at
        try:
            result = route_check(publish)
            with _route_lock:
                _route_cache.clear()
                _route_cache.update(result)
        except Exception as e:
            print("route error:", e, flush=True)
        # Monthly, but wake early if toggled off/on from the panel
        # (toggling back on re-checks immediately).
        for _ in range(ROUTE_INTERVAL // 30):
            if not _probe.get("route", True):
                break
            time.sleep(30)


def route_snapshot():
    with _route_lock:
        return dict(_route_cache)


# --- Live rate stream (watch mode) -------------------------------------
# One outbound WebSocket to the panel. The Durable Object tells agents
# watch:on only while at least one panel page is open; only then does
# the agent send a rate frame every LIVE_SAMPLE seconds. Frames on an
# open socket do not count as Workers requests and the DO broadcasts
# them from memory without storage writes, so realtime speed costs
# ~no quota. Idle: a text "ping" every WS_PING seconds, answered by
# the DO's auto-response without waking it. Stdlib only: minimal
# RFC6455 client (masked sends, fragmentation, ping/pong, close).
_live = {"ws": None, "watch": False}
_live_lock = threading.Lock()
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_frame(opcode, payload, mask_key=None):
    """One client frame: FIN set, masked (required client -> server)."""
    if isinstance(payload, str):
        payload = payload.encode()
    mask_key = mask_key or os.urandom(4)
    n = len(payload)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack("!H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack("!Q", n)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return head + mask_key + masked


class LiveWS:
    def __init__(self, sock, buf=b""):
        self.sock = sock
        self.buf = buf
        self.send_lock = threading.Lock()

    def send_text(self, text):
        with self.send_lock:
            self.sock.sendall(ws_frame(1, text))

    def _send_frame(self, opcode, payload):
        with self.send_lock:
            self.sock.sendall(ws_frame(opcode, payload))

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("live socket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv_msg(self):
        """Next text message, or None on close. Answers pings."""
        parts = []
        while True:
            h = self._read_exact(2)
            fin, opcode = h[0] & 0x80, h[0] & 0x0F
            masked, n = h[1] & 0x80, h[1] & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(n) if n else b""
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 8:  # close
                return None
            if opcode == 9:  # ping -> pong, same payload
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # pong
                continue
            parts.append(payload)
            if fin:
                return b"".join(parts).decode("utf-8", "replace")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def ws_connect(panel, token, aid):
    u = urllib.parse.urlsplit(panel)
    secure = u.scheme != "http"
    host = u.hostname or ""
    port = u.port or (443 if secure else 80)
    key = base64.b64encode(os.urandom(16)).decode()
    sock = socket.create_connection((host, port), timeout=10)
    try:
        if secure:
            sock = ssl.create_default_context().wrap_socket(
                sock, server_hostname=host)
        sock.settimeout(15)
        req = (
            "GET /api/agent-live HTTP/1.1\r\n"
            "Host: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n"
            "Authorization: Bearer %s\r\nx-agent-id: %s\r\n"
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0 Safari/537.36\r\n\r\n"
            % (host, key, token, aid))
        sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("live handshake closed")
            buf += chunk
            if len(buf) > 65536:
                raise ConnectionError("live handshake too large")
        head, buf = buf.split(b"\r\n\r\n", 1)
        if b" 101" not in head.split(b"\r\n", 1)[0]:
            raise ConnectionError("live handshake: " +
                                  head.split(b"\r\n", 1)[0].decode("latin1"))
        accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
        if accept.encode() not in head:
            raise ConnectionError("live handshake: bad accept")
        sock.settimeout(None)
        return LiveWS(sock, buf)
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def live_watching():
    with _live_lock:
        return bool(_live["watch"] and _live["ws"])


def live_send(obj):
    with _live_lock:
        ws = _live["ws"] if _live["watch"] else None
    if not ws:
        return False
    try:
        ws.send_text(json.dumps(obj))
        return True
    except OSError:
        ws.close()  # recv loop reconnects
        return False


def live_loop(panel, token, aid):
    backoff = 5
    while True:
        ws = None
        try:
            ws = ws_connect(panel, token, aid)
            with _live_lock:
                _live["ws"], _live["watch"] = ws, False
            backoff = 5

            def pinger(sock=ws):
                while True:
                    time.sleep(WS_PING)
                    with _live_lock:
                        if _live["ws"] is not sock:
                            return
                    try:
                        sock.send_text("ping")
                    except OSError:
                        sock.close()
                        return
            threading.Thread(target=pinger, daemon=True).start()
            while True:
                msg = ws.recv_msg()
                if msg is None:
                    break
                if msg == "pong":
                    continue
                try:
                    d = json.loads(msg)
                except ValueError:
                    continue
                if isinstance(d, dict) and d.get("type") == "watch":
                    with _live_lock:
                        if _live["ws"] is ws:
                            _live["watch"] = bool(d.get("on"))
        except Exception as e:
            print("live error:", e, flush=True)
        finally:
            with _live_lock:
                if _live["ws"] is ws:
                    _live["ws"], _live["watch"] = None, False
            if ws:
                ws.close()
        time.sleep(backoff)
        backoff = min(60, backoff * 2)


def main():
    conf = load_conf()
    panel, token = conf["PANEL"].rstrip("/"), conf["TOKEN"]
    if not panel or not token:
        raise SystemExit("missing PANEL/TOKEN in " + CONF)
    aid = agent_id()
    state = load_state()
    apply_probe_directive(conf, state.get("probeCfg"))
    if state.get("month") != month_key():
        state.update({"month": month_key(), "rx": 0, "tx": 0})
    # Loops always run; panel toggles gate them dynamically.
    threading.Thread(target=ping_loop, daemon=True).start()
    threading.Thread(target=route_loop, daemon=True).start()
    threading.Thread(target=live_loop, args=(panel, token, aid),
                     daemon=True).start()
    prev_cpu = cpu_times()
    prev_net = net_bytes()
    prev_t = time.time()
    pending_rx = pending_tx = 0
    rx_rate = tx_rate = 0
    cpu = 0.0
    next_report = time.time()  # first full report right away
    while True:
        # Sample the NIC every LIVE_SAMPLE locally. The rate frame
        # only goes out in watch mode (panel open); the full HTTP
        # report stays on the 60s interval either way.
        time.sleep(LIVE_SAMPLE)
        now = time.time()
        dt = max(0.1, now - prev_t)
        cur_net = net_bytes()
        srx = max(0, cur_net[0] - prev_net[0])
        stx = max(0, cur_net[1] - prev_net[1])
        prev_net = cur_net
        prev_t = now
        pending_rx += srx
        pending_tx += stx
        rx_rate = int(srx / dt)
        tx_rate = int(stx / dt)
        cur_cpu = cpu_times()
        total_d = cur_cpu[0] - prev_cpu[0]
        idle_d = cur_cpu[1] - prev_cpu[1]
        cpu = round(100.0 * (1 - idle_d / total_d), 1) if total_d > 0 else 0.0
        prev_cpu = cur_cpu
        if live_watching():
            _mt, mem_used_now = mem_info()
            live_send({
                "type": "rate", "id": aid,
                "rxRate": rx_rate if _probe.get("traffic", True) else 0,
                "txRate": tx_rate if _probe.get("traffic", True) else 0,
                "cpu": max(0.0, min(100.0, cpu)),
                "memUsed": mem_used_now,
            })
        if now < next_report:
            continue
        next_report = now + _probe.get("interval", INTERVAL)
        drx, dtx = pending_rx, pending_tx
        pending_rx = pending_tx = 0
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
            "rxRate": rx_rate,
            "txRate": tx_rate,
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
            "agentVer": AGENT_VER,
            "reportInterval": _probe.get("interval", INTERVAL),
            "ipStack": ip_stack(conf),
            "threeNet": bool(_probe.get("ping") or _probe.get("route")),
            "pingEnabled": bool(_probe.get("ping")),
            "routeEnabled": bool(_probe.get("route")),
            "trafficStats": bool(_probe.get("traffic", True)),
            "ping": ping_snapshot() if _probe.get("ping") else {},
            "route": route_snapshot() if _probe.get("route") else {},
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
            if isinstance(resp.get("probe"), dict):
                state["probeCfg"] = resp["probe"]
                apply_probe_directive(conf, resp["probe"])
                save_state(state)
            enforce_limit(state, resp.get("limit"))
        except Exception as e:  # keep reporting; enforce locally meanwhile
            print("report error:", e, flush=True)
            enforce_limit(state, None)


if __name__ == "__main__":
    main()
