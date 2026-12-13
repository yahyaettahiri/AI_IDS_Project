import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collector.flow import ACK, FIN, PSH, SYN, FlowTable, Packet  # noqa: E402
from collector.transport import FileSender  # noqa: E402


def P(ts, src, dst, sp, dp, flags=0, length=60, proto=6):
    return Packet(ts, src, dst, sp, dp, proto, length, flags)


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.out = []
        self.table = FlowTable(self.out.append, idle_timeout=5, active_timeout=60)

    def test_tcp_flow_closed_by_fin(self):
        a, b = "1.1.1.1", "2.2.2.2"
        for pkt in [P(0.0, a, b, 1000, 80, SYN), P(0.1, b, a, 80, 1000, SYN | ACK),
                    P(0.2, a, b, 1000, 80, ACK), P(0.3, a, b, 1000, 80, PSH | ACK, 200),
                    P(0.4, b, a, 80, 1000, PSH | ACK, 500),
                    P(0.5, a, b, 1000, 80, FIN | ACK), P(0.6, b, a, 80, 1000, FIN | ACK),
                    P(0.7, a, b, 1000, 80, ACK)]:
            self.table.process(pkt)
        self.assertEqual(len(self.out), 1)
        f = self.out[0]
        self.assertEqual((f["src_ip"], f["dst_ip"], f["dst_port"]), (a, b, 80))
        self.assertEqual((f["fwd_packets"], f["bwd_packets"]), (5, 3))
        self.assertEqual(f["fwd_bytes"], 60 + 60 + 200 + 60 + 60)
        self.assertEqual(f["syn_count"], 2)
        self.assertEqual(f["fin_count"], 2)
        self.assertAlmostEqual(f["duration"], 0.7)
        self.assertGreater(f["packets_per_sec"], 0)
        self.assertEqual(self.table.flows, {})

    def test_idle_timeout_and_flush(self):
        self.table.process(P(0.0, "1.1.1.1", "8.8.8.8", 5000, 53, proto=17))
        self.table.expire(10.0)
        self.assertEqual(len(self.out), 1)
        self.table.process(P(11.0, "1.1.1.1", "8.8.8.8", 5001, 53, proto=17))
        self.table.flush()
        self.assertEqual(len(self.out), 2)

    def test_reverse_direction_same_flow(self):
        self.table.process(P(0.0, "1.1.1.1", "2.2.2.2", 1, 2, SYN))
        self.table.process(P(0.1, "2.2.2.2", "1.1.1.1", 2, 1, SYN | ACK))
        self.assertEqual(len(self.table.flows), 1)


class TransportTests(unittest.TestCase):
    def test_file_sender(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.jsonl")
            s = FileSender(path)
            s.send({"a": 1})
            s.close()
            with open(path) as f:
                self.assertEqual(json.loads(f.readline()), {"a": 1})


@unittest.skipUnless(os.environ.get("RUN_PCAP_TEST", "1") == "1", "pcap test désactivé")
class PcapTests(unittest.TestCase):
    def test_pcap_end_to_end(self):
        from scapy.all import IP, TCP, wrpcap
        from collector_agent import CollectorAgent, DEFAULTS
        with tempfile.TemporaryDirectory() as d:
            pcap, out = os.path.join(d, "t.pcap"), os.path.join(d, "o.jsonl")
            pkts = []
            for i, fl in enumerate(["S", "SA", "A", "FA", "FA", "A"]):
                fwd = i in (0, 2, 3, 5)
                p = (IP(src="1.1.1.1", dst="2.2.2.2") if fwd else IP(src="2.2.2.2", dst="1.1.1.1")) / \
                    (TCP(sport=1000, dport=80, flags=fl) if fwd else TCP(sport=80, dport=1000, flags=fl))
                p.time = 100.0 + i * 0.1
                pkts.append(p)
            wrpcap(pcap, pkts)
            cfg = dict(DEFAULTS, pcap=pcap, output="file", target=out)
            CollectorAgent(cfg).run()
            with open(out) as f:
                msgs = [json.loads(line) for line in f]
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0]["type"], "flow_features")
            self.assertEqual(msgs[0]["features"]["dst_port"], 80)


if __name__ == "__main__":
    unittest.main()
