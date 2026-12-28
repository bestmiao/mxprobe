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
# Median, not avg: one jitter spike must not drag the reported latency.
r = agent.parse_ping(
    "64 bytes from 202.99.192.66: icmp_seq=1 ttl=50 time=10.0 ms\n"
    "64 bytes from 202.99.192.66: icmp_seq=2 ttl=50 time=11.0 ms\n"
    "64 bytes from 202.99.192.66: icmp_seq=3 ttl=50 time=12.0 ms\n"
    "64 bytes from 202.99.192.66: icmp_seq=4 ttl=50 time=900.0 ms\n"
    "20 packets transmitted, 4 received, 80% packet loss\n"
    "rtt min/avg/max/mdev = 10.0/233.2/900.0/380.0 ms")
assert r == {"ms": 12, "loss": 80}, r
# v4 ping fallback stays in Shanxi (secondary provincial DNS).
assert agent.PING_FALLBACK_V4 == {
    "ct": "59.49.49.49", "cu": "202.99.192.68", "cm": "211.138.106.3"}
assert agent.PING_TARGETS["ct"]["v4"] == "219.149.135.188"
assert agent.PING_TARGETS["cu"]["v4"] == "202.99.192.66"
assert agent.PING_TARGETS["cm"]["v4"] == "211.138.106.2"

# ping_one: silent primary falls back to carrier second DNS.
_calls = []
class _PingOut:
    def __init__(self, stdout): self.stdout = stdout
def _fake_run(cmd, **kw):
    _calls.append(cmd[-1])
    if cmd[-1] == "240e:4c:4008::1":
        return _PingOut("20 packets transmitted, 0 received, 100% packet loss")
    return _PingOut("20 packets transmitted, 20 received, 0% packet loss\n"
                    "rtt min/avg/max/mdev = 14.0/15.0/16.0/0.5 ms")
_orig_run = agent.subprocess.run
agent.subprocess.run = _fake_run
try:
    r = agent.ping_one("240e:4c:4008::1", True, agent.ROUTE_EXTRA_TARGETS_V6["ct"])
finally:
    agent.subprocess.run = _orig_run
assert r == {"ms": 15, "loss": 0, "via": "icmp"}, r
assert _calls == ["240e:4c:4008::1", "240e:4c:4808::1"], _calls

# 禁ping (ICMP silent on both targets): fall back to TCP SYN against
# the same target IPs, then UDP DNS; only all-silent is 不通.
def _silent_run(cmd, **kw):
    return _PingOut("20 packets transmitted, 0 received, 100% packet loss")
agent.subprocess.run = _silent_run
_orig_tcp, _orig_udp, _orig_unreach = agent.tcp_probe, agent.udp_dns_probe, agent.udp_unreach_probe
agent.udp_unreach_probe = lambda h, v6: None
try:
    agent.tcp_probe = lambda h, v6, port=None: {"ms": 18, "loss": 0, "via": "tcp"} \
        if h == "240e:4c:4008::1" else None
    agent.udp_dns_probe = lambda h, v6: (_ for _ in ()).throw(
        AssertionError("udp must not run when tcp answered"))
    r = agent.ping_one("240e:4c:4008::1", True, "240e:4c:4808::1")
    assert r == {"ms": 18, "loss": 0, "via": "tcp"}, r
    agent.tcp_probe = lambda h, v6, port=None: None
    agent.udp_dns_probe = lambda h, v6: {"ms": 21, "loss": 20, "via": "dns"} \
        if h == "240e:4c:4808::1" else None
    r = agent.ping_one("240e:4c:4008::1", True, "240e:4c:4808::1")
    assert r == {"ms": 21, "loss": 20, "via": "dns"}, r
    agent.udp_dns_probe = lambda h, v6: None
    r = agent.ping_one("240e:4c:4008::1", True, "240e:4c:4808::1")
    assert r == {"ms": None, "loss": 100}, r
finally:
    agent.subprocess.run = _orig_run
    agent.tcp_probe, agent.udp_dns_probe, agent.udp_unreach_probe = _orig_tcp, _orig_udp, _orig_unreach

# TCP sample: SYN-ACK (open) and RST (refused) both measure; UDP DNS
# sample: any reply with matching id measures.
import socket as _socket, threading as _threading
_srv = _socket.socket(); _srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
_srv.bind(("127.0.0.1", 0)); _srv.listen(5)
_port = _srv.getsockname()[1]
_orig_port = agent.TCP_PROBE_PORT
agent.TCP_PROBE_PORT = _port
try:
    assert agent._tcp_sample("127.0.0.1", False) is not None
    _srv.close()
    assert agent._tcp_sample("127.0.0.1", False) is not None  # RST = reply
finally:
    agent.TCP_PROBE_PORT = _orig_port
assert agent._udp_unreach_sample("127.0.0.1", False) is not None  # ICMP port unreachable
# UDP DNS query packet shape (sandbox blocks UDP send; live reply
# path is _udp_dns_sample matching id + source host).
_q = agent._dns_query(0x1234, True)
assert _q[:2] == b"\x12\x34" and _q[-4:-2] == b"\x00\x1c", _q.hex()
assert agent._dns_query(1, False)[-4:-2] == b"\x00\x01"

# Route classification: forced binary per carrier, never unknown.
# Telecom 163/GIA: any CN2/CTGNet evidence is GIA, else 163.
assert agent.classify_route("ct", [23764, 4809, 4809, 4134]) == {"label": "电信 CN2 GIA", "kind": "gia", "asn": 4809}
assert agent.classify_route("ct", [4134, 4809, 4809])["label"] == "电信 163"  # GT: 163 before CN2
assert agent.classify_route("ct", [4809])["label"] == "电信 163"  # one CN2 hop is not GIA
assert agent.classify_route("ct", [4809, 4134, 4134])["label"] == "电信 163"  # mixed
assert agent.classify_route("ct", [23764])["label"] == "电信 163"  # CTGNet intl only
assert agent.classify_route("ct", [4134])["label"] == "电信 163"
assert agent.classify_route("ct", [9929])["label"] == "电信 163"  # other carrier ignored
assert agent.classify_route("ct", [])["label"] == "电信 163"
# Unicom 4837/9929: any 9929 (or 10099 CUP intl) wins, else 4837.
assert agent.classify_route("cu", [10099, 9929])["label"] == "联通 9929"
assert agent.classify_route("cu", [9929, 4837]) == {"label": "联通 9929", "kind": "cu9929", "asn": 9929}
assert agent.classify_route("cu", [4837, 9929])["label"] == "联通 9929"
assert agent.classify_route("cu", [10099])["label"] == "联通 4837"  # intl segment alone
assert agent.classify_route("cu", [10099, 4837])["label"] == "联通 4837"
assert agent.classify_route("cu", [4837])["label"] == "联通 4837"
assert agent.classify_route("cu", [12345, None])["label"] == "联通 4837"
assert agent.classify_route("cu", [])["label"] == "联通 4837"
# Mobile CMI/CMIN2.
assert agent.classify_route("cm", [58807, 9808]) == {"label": "移动 CMIN2", "kind": "cmin2", "asn": 58807}
assert agent.classify_route("cm", [58453])["label"] == "移动 CMI"
assert agent.classify_route("cm", [9808])["label"] == "移动 CMI"
assert agent.classify_route("cm", [])["label"] == "移动 CMI"
# IPv6 carrier-space prefix fallback when ASN lookup fails.
_orig_asn_of = agent.asn_of
agent.asn_of = lambda ip: None
assert agent.hop_asn("240e:4c::1") == 4134
assert agent.hop_asn("2408:8120::1") == 9929
assert agent.hop_asn("2408:8899::1") == 4837
assert agent.hop_asn("2409:8088::1") == 58453
agent.asn_of = _orig_asn_of
assert agent.ROUTE_INTERVAL == 30 * 24 * 3600  # install once, then monthly
# Backbone prefix fallback when origin-ASN lookup fails.
assert agent.hop_asn("218.105.1.1") == 9929
assert agent.hop_asn("210.51.1.1") == 9929
assert agent.hop_asn("59.43.1.1") == 4809
assert agent.hop_asn("219.158.1.1") == 4837
assert agent.hop_asn("202.97.1.1") == 4134
# TCP traceroute fallback when ICMP goes unanswered.
_calls = []
class _Out: stdout = " 1  10.0.0.1  0.5 ms\n 2  218.105.1.1  30 ms\n 3  202.99.192.66  38 ms\n"
_orig_icmp, _orig_which, _orig_run = agent.trace_hops_icmp, agent.shutil.which, agent.subprocess.run
agent.trace_hops_icmp = lambda t: []
agent.shutil.which = lambda x: "/usr/bin/traceroute"
agent.subprocess.run = lambda cmd, **k: (_calls.append(cmd), _Out())[1]
try:
    assert agent.trace_hops("202.99.192.66") == ["10.0.0.1", "218.105.1.1", "202.99.192.66"]
    assert "-T" in _calls[0]  # TCP first
finally:
    agent.trace_hops_icmp, agent.shutil.which, agent.subprocess.run = _orig_icmp, _orig_which, _orig_run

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

# Report interval / three-net: same defaults on every host (no GCP
# special case); explicit conf wins (clamped).
assert not hasattr(agent, "is_gcp") and not hasattr(agent, "GCP_INTERVAL")
assert agent.report_interval({}) == 60
assert agent.report_interval({"INTERVAL": "60"}) == 60
assert agent.report_interval({"INTERVAL": "1"}) == 5
assert agent.report_interval({"INTERVAL": "x"}) == 60
assert agent.three_net_enabled({}) is True
assert agent.three_net_enabled({"THREE_NET": "off"}) is False
assert agent.three_net_enabled({"THREE_NET": "on"}) is True

# IP stack: IPv6-only + shared IPv4 egress must not read as IPv4 host.
assert agent.classify_ip_stack([("8.8.8.8", 24)], True) == "dual"
assert agent.classify_ip_stack([("8.8.8.8", 24)], False) == "v4"
assert agent.classify_ip_stack([("100.125.0.143", 32)], True) == "v6only"   # CGNAT shared egress
assert agent.classify_ip_stack([("10.0.0.2", 24)], True) == "v6only"        # shared NAT egress
assert agent.classify_ip_stack([("172.16.0.2", 32)], True) == "v6only"      # /32 egress
assert agent.classify_ip_stack([("198.18.0.2", 30)], True) == "v6only"      # fake-ip/benchmarking
assert agent.classify_ip_stack([], True) == "v6only"
assert agent.classify_ip_stack([("172.31.0.5", 20)], True, cloud_nat=True) == "dual"  # AWS 1:1
assert agent.classify_ip_stack([("10.128.0.5", 20)], False, cloud_nat=True) == "v4"   # GCP no v6
assert agent.classify_ip_stack([("10.0.0.2", 24)], False) == "v4"           # NAT-only, v4 is all there is
assert agent.ip_stack({"IP_STACK": "dual"}) == "dual"
assert agent.ip_stack({"IP_STACK": "ipv6only"}) == "v6only"


# Panel toggles: auto defaults on + 60s for all hosts, panel override,
# hard conf off.
assert agent.apply_probe_directive({}, None) == {
    "ping": True, "route": True, "traffic": True, "interval": 60}
assert agent.apply_probe_directive(
    {}, {"ping": False, "route": False, "traffic": False, "interval": 60}) == {
    "ping": False, "route": False, "traffic": False, "interval": 60}
assert agent.apply_probe_directive({"THREE_NET": "off"}, {"ping": True})["ping"] is False
assert agent.apply_probe_directive({"INTERVAL": "30"}, {"interval": 20})["interval"] == 30

# IPv6 route: traceroute6 parsing + ICMPv6 reply id/seq matching.
out6 = ("traceroute to 2408:8899::8, 30 hops max\n"
        " 1  2408:8000::1  1.0 ms\n 2  * * *\n 3  2408:8899::8  40 ms\n")
assert agent.parse_traceroute6(out6) == ["2408:8000::1", "2408:8899::8"]
import struct as _st6
_echo6 = _st6.pack("!BBHHH", 129, 0, 0, 4242, 7)
assert agent._parse_icmp6_reply(_echo6, 4242, 7) == 129
assert agent._parse_icmp6_reply(_echo6, 4242, 8) is None
_te6 = bytes([3, 0, 0, 0, 0, 0, 0, 0]) + bytes(40) + _st6.pack("!BBHHH", 128, 0, 0, 4242, 7)
assert agent._parse_icmp6_reply(_te6, 4242, 7) == 3
assert agent.asn_of("fe80::1") is None  # link-local never hits ASN lookup

# UDP error-queue trace (no CAP_NET_RAW on container VPS): cmsg parsing.
import socket as _sock6
_err = _st6.pack("I", 111) + bytes([3, 1, 4, 0]) + bytes(8) \
    + _st6.pack("!H", 0) + bytes(6) + _sock6.inet_pton(
        _sock6.AF_INET6, "2408:8899::8") + bytes(4)
assert agent._parse_errqueue6(
    [(_sock6.IPPROTO_IPV6, 25, _err)]) == ("2408:8899::8", 1, 4)
assert agent._parse_errqueue6([(_sock6.IPPROTO_IPV6, 25, bytes(44))]) is None
assert agent.trace_hops_udp6("::1", max_hops=3) == ["::1"]  # loopback, no raw

# Route check: carriers in parallel, each published as it lands, ASN
# lookups parallel -- serial made the panel sit on unknown for minutes.
_orig = (agent.ip_stack, agent._has_v4, agent._has_v6,
         agent.trace_hops6, agent.hop_asn)
agent.ip_stack = lambda conf=None: "v6only"
agent._has_v4 = lambda: False
agent._has_v6 = lambda: True
agent.trace_hops6 = lambda target: ["2408:8000::1", target]
agent.hop_asn = lambda ip: {"2408:8000::1": 4837}.get(ip)
_published = {}
_result = agent.route_check(lambda k, r, at: _published.update({k: r}))
assert _result["cu"]["label"] == "联通 4837", _result
assert set(_published) == {"ct", "cu", "cm"}
assert agent.hop_asns(["2408:8000::1", "2408:8000::1", "x"]) == [4837, 4837, None]
(agent.ip_stack, agent._has_v4, agent._has_v6,
 agent.trace_hops6, agent.hop_asn) = _orig

# Latency jobs: every host measures the same three-carrier targets in
# the v4 slot; v6-only without IPv4 egress uses NAT64 embedding of the
# same target IPs, never carrier v6 anycast (nearest-node latency).
assert agent.nat64_embed("219.149.135.188") == "64:ff9b::db95:87bc"
_jobs = agent.ping_jobs(True, True)
assert [(k, slot, is6) for k, slot, h, is6, fb in _jobs] == [
    ("ct", "v4", False), ("cu", "v4", False), ("cm", "v4", False)]
assert [h for k, slot, h, is6, fb in _jobs] == [
    "219.149.135.188", "202.99.192.66", "211.138.106.2"]
_jobs = agent.ping_jobs(False, True)
assert all(slot == "v4" and is6 for k, slot, h, is6, fb in _jobs)
assert [h for k, slot, h, is6, fb in _jobs] == [
    agent.nat64_embed("219.149.135.188"),
    agent.nat64_embed("202.99.192.66"),
    agent.nat64_embed("211.138.106.2")]
assert agent.ping_jobs(False, False) == []


# Live watch socket: masked client frames, fragmented server text,
# ping answered with pong, rate frames only while watching.
import json as _json
f = agent.ws_frame(1, "hi", mask_key=b"\x01\x02\x03\x04")
assert f[0] == 0x81 and f[1] == 0x80 | 2
assert bytes(b ^ f[2 + i % 4] for i, b in enumerate(f[6:])) == b"hi"
big = agent.ws_frame(1, "x" * 200, mask_key=b"abcd")
assert big[1] == 0x80 | 126 and int.from_bytes(big[2:4], "big") == 200


class _FakeSock:
    def __init__(self, data):
        self.data, self.sent = data, b""
    def recv(self, n):
        out, self.data = self.data[:n], self.data[n:]
        return out
    def sendall(self, b):
        self.sent += b
    def close(self):
        pass


def _srv_frame(opcode, payload, fin=True):
    if isinstance(payload, str):
        payload = payload.encode()
    return bytes([(0x80 if fin else 0) | opcode, len(payload)]) + payload


sock = _FakeSock(_srv_frame(9, b"zz") +
                 _srv_frame(1, '{"type":"watch",', fin=False) +
                 _srv_frame(0, '"on":true}'))
ws = agent.LiveWS(sock)
assert ws.recv_msg() == '{"type":"watch","on":true}'
assert sock.sent[0] == 0x8A  # pong reply to ping
assert agent.LiveWS(_FakeSock(_srv_frame(8, b""))).recv_msg() is None

sent = []
agent._live["ws"] = type("W", (), {"send_text": lambda self, t: sent.append(t),
                                   "close": lambda self: None})()
agent._live["watch"] = False
assert agent.live_send({"type": "rate"}) is False and not sent
agent._live["watch"] = True
assert agent.live_send({"type": "rate", "rxRate": 1}) is True
assert _json.loads(sent[0])["rxRate"] == 1
agent._live["ws"], agent._live["watch"] = None, False
print("live ws tests passed")
