"""Suivi des flux réseau et extraction des caractéristiques (style CICFlowMeter simplifié)."""
import math
from collections import namedtuple

# Paquet normalisé, indépendant de scapy
Packet = namedtuple("Packet", "ts src dst sport dport proto length flags")

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


class RunningStat:
    """Moyenne / écart-type / min / max sans stocker toutes les valeurs (algorithme de Welford)."""

    __slots__ = ("n", "mean", "m2", "min", "max", "total")

    def __init__(self):
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min = 0.0
        self.max = 0.0
        self.total = 0.0

    def add(self, x):
        self.n += 1
        self.total += x
        if self.n == 1:
            self.min = self.max = x
        else:
            self.min = min(self.min, x)
            self.max = max(self.max, x)
        delta = x - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (x - self.mean)

    @property
    def std(self):
        return math.sqrt(self.m2 / (self.n - 1)) if self.n > 1 else 0.0


class Flow:
    """Un flux bidirectionnel : la direction « forward » est celle du premier paquet vu."""

    def __init__(self, pkt):
        self.src, self.dst = pkt.src, pkt.dst
        self.sport, self.dport = pkt.sport, pkt.dport
        self.proto = pkt.proto
        self.start = self.last = pkt.ts
        self.len_all, self.len_fwd, self.len_bwd = RunningStat(), RunningStat(), RunningStat()
        self.iat_all = RunningStat()
        self.flags = {"FIN": 0, "SYN": 0, "RST": 0, "PSH": 0, "ACK": 0, "URG": 0}
        self.fin_fwd = self.fin_bwd = False
        self.rst = False
        self.post_fin_ack = False
        self._first = True

    def is_forward(self, pkt):
        return pkt.src == self.src and pkt.sport == self.sport

    def add(self, pkt):
        fwd = self.is_forward(pkt)
        if not self._first:
            self.iat_all.add(max(pkt.ts - self.last, 0.0))
        self._first = False
        self.last = pkt.ts
        self.len_all.add(pkt.length)
        (self.len_fwd if fwd else self.len_bwd).add(pkt.length)
        f = pkt.flags
        if f:
            for name, bit in (("FIN", FIN), ("SYN", SYN), ("RST", RST),
                              ("PSH", PSH), ("ACK", ACK), ("URG", URG)):
                if f & bit:
                    self.flags[name] += 1
            if f & FIN:
                if fwd:
                    self.fin_fwd = True
                else:
                    self.fin_bwd = True
            if f & RST:
                self.rst = True
            if self.fin_fwd and self.fin_bwd and (f & ACK) and not (f & FIN):
                self.post_fin_ack = True  # dernier ACK de la fermeture TCP

    @property
    def finished(self):
        return self.rst or self.post_fin_ack

    def features(self):
        duration = self.last - self.start
        d = duration if duration > 0 else None
        total_bytes = self.len_all.total
        return {
            "src_ip": self.src, "dst_ip": self.dst,
            "src_port": self.sport, "dst_port": self.dport,
            "protocol": self.proto,
            "start_time": round(self.start, 6),
            "duration": round(duration, 6),
            "fwd_packets": self.len_fwd.n, "bwd_packets": self.len_bwd.n,
            "fwd_bytes": int(self.len_fwd.total), "bwd_bytes": int(self.len_bwd.total),
            "bytes_per_sec": round(total_bytes / d, 3) if d else 0.0,
            "packets_per_sec": round(self.len_all.n / d, 3) if d else 0.0,
            "pkt_len_mean": round(self.len_all.mean, 3),
            "pkt_len_std": round(self.len_all.std, 3),
            "pkt_len_min": self.len_all.min, "pkt_len_max": self.len_all.max,
            "fwd_pkt_len_mean": round(self.len_fwd.mean, 3),
            "bwd_pkt_len_mean": round(self.len_bwd.mean, 3),
            "iat_mean": round(self.iat_all.mean, 6),
            "iat_std": round(self.iat_all.std, 6),
            "iat_max": round(self.iat_all.max, 6),
            "fin_count": self.flags["FIN"], "syn_count": self.flags["SYN"],
            "rst_count": self.flags["RST"], "psh_count": self.flags["PSH"],
            "ack_count": self.flags["ACK"], "urg_count": self.flags["URG"],
        }


def flow_key(pkt):
    a, b = (pkt.src, pkt.sport), (pkt.dst, pkt.dport)
    return (pkt.proto,) + ((a, b) if a <= b else (b, a))


class FlowTable:
    """Regroupe les paquets en flux et émet un flux terminé via `on_flow(features_dict)`."""

    def __init__(self, on_flow, idle_timeout=15.0, active_timeout=120.0):
        self.on_flow = on_flow
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.flows = {}
        self._last_check = 0.0

    def process(self, pkt):
        key = flow_key(pkt)
        flow = self.flows.get(key)
        if flow is not None and (pkt.ts - flow.last > self.idle_timeout
                                 or pkt.ts - flow.start > self.active_timeout):
            self._emit(key)
            flow = None
        if flow is None:
            flow = self.flows[key] = Flow(pkt)
        flow.add(pkt)
        if flow.finished:
            self._emit(key)
        if pkt.ts - self._last_check >= 1.0:
            self._last_check = pkt.ts
            self.expire(pkt.ts)

    def expire(self, now):
        for key in [k for k, f in self.flows.items()
                    if now - f.last > self.idle_timeout or now - f.start > self.active_timeout]:
            self._emit(key)

    def flush(self):
        for key in list(self.flows):
            self._emit(key)

    def _emit(self, key):
        flow = self.flows.pop(key, None)
        if flow is not None:
            self.on_flow(flow.features())
