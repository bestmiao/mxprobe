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

# parse_ping: iputils summary, partial loss, unreachable.
r = agent.parse_ping("20 packets transmitted, 18 received, 10% packet loss\n"
                     "rtt min/avg/max/mdev = 160.1/164.5/170.2/1.0 ms")
assert r == {"ms": 164, "loss": 10}, r
r = agent.parse_ping("20 packets transmitted, 0 received, 100% packet loss")
assert r == {"ms": None, "loss": 100}, r
assert agent.PING_TARGETS["ct"]["v4"] == "219.149.135.188"
assert agent.PING_TARGETS["cu"]["v4"] == "202.99.192.66"
assert agent.PING_TARGETS["cm"]["v4"] == "211.138.106.2"

# Route classification: premium ASNs win over ordinary, unknown otherwise.
assert agent.classify_route([4837, 9929])["label"] == "联通 9929"
assert agent.classify_route([9929, 4809]) == {"label": "电信 CN2 GIA", "kind": "gia", "asn": 4809}
assert agent.classify_route([58453])["kind"] == "cmi"
assert agent.classify_route([4837])["label"] == "普通 4837"
assert agent.classify_route([4134])["label"] == "电信 163"
assert agent.classify_route([12345, None])["label"] == "线路未知"
assert agent.ROUTE_INTERVAL == 3600
# 9929 premium often shows only AS10099 (CUG) overseas + ordinary hops in
# China; it must still win over 4837/163 seen on other carriers' paths.
assert agent.classify_route([10099, 4837, 4134])["label"] == "联通 9929"
assert agent.classify_route([4134, 9929])["label"] == "联通 9929"
# Backbone prefix fallback when origin-ASN lookup fails.
assert agent.hop_asn("218.105.1.1") == 9929
assert agent.hop_asn("210.51.1.1") == 9929
assert agent.hop_asn("59.43.1.1") == 4809
assert agent.hop_asn("219.158.1.1") == 4837

# Traceroute output parsing (busybox / iputils style, hidden hops skipped).
out = ("traceroute to 219.149.135.188, 30 hops max\n"
       " 1  10.0.0.1  0.5 ms\n 2  * * *\n 3  59.43.1.1  30.1 ms\n"
       " 4  219.149.135.188  38.0 ms\n")
assert agent.parse_traceroute(out) == ["10.0.0.1", "59.43.1.1", "219.149.135.188"]

# Raw ICMP reply parsing: time-exceeded from a hop.
import socket as _s, struct as _st
pkt = bytes([0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0]) + _s.inet_aton("59.43.1.1") \
    + _s.inet_aton("203.0.113.7") + bytes([11, 0, 0, 0, 0, 0, 0, 0])
assert agent._parse_icmp_reply(pkt) == ("59.43.1.1", 11)
assert agent._parse_icmp_reply(b"short") == (None, None)
# Replies to other probes (e.g. the ping loop) must not count as our hop.
_inner = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 5, 1, 0, 0]) \
    + _s.inet_aton("203.0.113.7") + _s.inet_aton("202.99.192.66") \
    + _st.pack("!BBHHH", 8, 0, 0, 4242, 7)
_te = bytes([0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0]) \
    + _s.inet_aton("218.105.1.1") + _s.inet_aton("203.0.113.7") \
    + bytes([11, 0, 0, 0, 0, 0, 0, 0]) + _inner
assert agent._parse_icmp_reply(_te, 4242, 7) == ("218.105.1.1", 11)
assert agent._parse_icmp_reply(_te, 4242, 8) == (None, None)
assert agent._parse_icmp_reply(_te, 9999, 7) == (None, None)

# Private hops never hit the ASN lookup.
assert agent.asn_of("10.0.0.1") is None
assert agent.asn_of("192.168.1.1") is None

# DNS TXT parser (Team Cymru origin reply) with a fake socket.
import struct as _st2
_txt = b"4809 | 59.43.0.0/16 | CN | apnic | 2010-01-01"
_qname = b"".join(bytes([len(p)]) + p.encode()
                  for p in "1.1.43.59.origin.asn.cymru.com".split(".")) + b"\0"
_resp = (_st2.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + _qname
         + _st2.pack("!HH", 16, 1)
         + b"\xc0\x0c" + _st2.pack("!HHIH", 16, 1, 3600, len(_txt) + 1)
         + bytes([len(_txt)]) + _txt)


class _FakeSock:
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def settimeout(self, t): pass
    def sendto(self, data, addr):
        self.txid = data[:2]
    def recv(self, n):
        return self.txid + _resp[2:]


_orig_socket = agent.socket.socket
agent.socket.socket = lambda *a, **k: _FakeSock()
try:
    texts = agent._dns_txt_query("1.1.43.59.origin.asn.cymru.com", "223.5.5.5")
finally:
    agent.socket.socket = _orig_socket
assert texts == [_txt.decode()], texts

print("agent tests passed")
