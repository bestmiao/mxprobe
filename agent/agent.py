#!/usr/bin/env python3
"""MX probe agent: report CPU / memory / disk / traffic every 5 seconds."""
import hashlib
import json
import os
import platform
import socket
import time
import urllib.request

CONF = "/etc/mxprobe.conf"
STATE = "/var/lib/mxprobe/state.json"
INTERVAL = 5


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


def main():
    conf = load_conf()
    panel, token = conf["PANEL"].rstrip("/"), conf["TOKEN"]
    if not panel or not token:
        raise SystemExit("missing PANEL/TOKEN in " + CONF)
    aid = agent_id()
    state = load_state()
    if state.get("month") != month_key():
        state = {"month": month_key(), "rx": 0, "tx": 0}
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
            state = {"month": month_key(), "rx": 0, "tx": 0}
        state["rx"] = int(state.get("rx", 0)) + drx
        state["tx"] = int(state.get("tx", 0)) + dtx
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
            "uptime": uptime,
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
                r.read()
        except Exception as e:  # keep reporting; panel shows offline meanwhile
            print("report error:", e, flush=True)


if __name__ == "__main__":
    main()
