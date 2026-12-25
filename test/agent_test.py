import importlib.util
import os

os.environ["MXPROBE_DRY_RUN"] = "1"
spec = importlib.util.spec_from_file_location(
    "agent", os.path.join(os.path.dirname(__file__), "..", "agent", "agent.py"))
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

# Period start (Asia/Shanghai): 2026-12-20 12:00 CST = 04:00 UTC.
import calendar
ts = calendar.timegm((2026, 12, 20, 4, 0, 0, 0, 0, 0))
assert agent.period_start(1, ts) == "2026-12-01"
assert agent.period_start(15, ts) == "2026-12-15"
assert agent.period_start(25, ts) == "2026-11-25"
assert agent.period_start(99, ts) == "2026-11-28"

assert agent.limit_used(100, 30, "both") == 130
assert agent.limit_used(100, 30, "max") == 100
assert agent.limit_used(100, 30, "tx") == 30

cmds = agent.throttle_cmds("eth0", 10)
assert cmds[0][:6] == ["tc", "qdisc", "replace", "dev", "eth0", "root"]
assert "10mbit" in cmds[0] and "police" in cmds[2]

# enforce: throttle over limit (dry-run), then remind removes it.
agent.save_state = lambda s: None
state = {"periodStart": "2026-12-01", "periodRx": 0, "periodTx": 0}
agent.enforce_limit(state, {"enabled": True, "gb": 180, "mode": "both", "resetDay": 1,
                            "action": "throttle", "throttleMbps": 10, "over": True})
assert state["throttled"] is True and state["limitError"] == ""
agent.enforce_limit(state, {"enabled": True, "gb": 180, "mode": "both", "resetDay": 1,
                            "action": "remind", "throttleMbps": 10, "over": True})
assert state["throttled"] is False

# shutdown needs two consecutive over checks, once per period (dry-run).
state = {"periodStart": "2026-12-01", "periodRx": 0, "periodTx": 0}
d = {"enabled": True, "gb": 1, "mode": "both", "resetDay": 1,
     "action": "shutdown", "throttleMbps": 10, "over": True}
agent.enforce_limit(state, d)
assert state["overStreak"] == 1 and not state.get("shutdownDone")
agent.enforce_limit(state, d)
assert state["shutdownDone"] == "2026-12-01"

# local enforcement without panel: used >= limit.
state = {"periodStart": "2026-12-01", "periodRx": 2 * 1024 ** 3, "periodTx": 0,
         "limit": {"enabled": True, "gb": 1, "mode": "max", "resetDay": 1,
                   "action": "throttle", "throttleMbps": 5}}
agent.enforce_limit(state, None)
assert state["throttled"] is True

# tcp_probe: local listener = 0% loss; closed port = 100% loss.
import socket as _s, threading as _t
srv = _s.socket(); srv.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0)); srv.listen(50)
port = srv.getsockname()[1]
def _accept():
    while True:
        try:
            c, _ = srv.accept(); c.close()
        except OSError:
            return
_t.Thread(target=_accept, daemon=True).start()
r = agent.tcp_probe("127.0.0.1", False, tries=5, timeout=1, port=port)
assert r["loss"] == 0 and r["ms"] is not None, r
srv.close()
r = agent.tcp_probe("10.255.255.1", False, tries=3, timeout=0.3, port=port)
assert r == {"ms": None, "loss": 100}, r

print("agent tests passed")
