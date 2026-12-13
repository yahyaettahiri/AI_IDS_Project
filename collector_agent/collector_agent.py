#!/usr/bin/env python3
"""Agent de surveillance et de collecte.

Exemples :
  python collector_agent.py --pcap data/sample.pcap --output file --target flows.jsonl
  sudo python collector_agent.py --iface eth0 --output http --target http://localhost:8000/ingest
"""
import argparse
import json
import logging
import signal
import threading
import time

from collector import __version__
from collector.flow import FlowTable
from collector.sources import live_capture, read_pcap
from collector.transport import make_sender

log = logging.getLogger("collector")

DEFAULTS = {"iface": None, "pcap": None, "filter": "", "output": "stdout", "target": None,
            "token": None, "redis_key": "flows", "idle_timeout": 15.0, "active_timeout": 120.0}


class CollectorAgent:
    def __init__(self, cfg):
        self.cfg = cfg
        self.sender = make_sender(cfg["output"], cfg["target"], cfg["token"], cfg["redis_key"])
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.sent = 0
        self.table = FlowTable(self._emit, cfg["idle_timeout"], cfg["active_timeout"])

    def _emit(self, features):
        message = {"type": "flow_features", "agent": "collector", "agent_version": __version__,
                   "sent_at": time.time(), "features": features}
        self.sender.send(message)
        self.sent += 1

    def _on_packet(self, pkt):
        with self.lock:
            self.table.process(pkt)

    def _expirer(self):
        # En direct, expire aussi les flux quand le réseau est silencieux
        while not self.stop.wait(1.0):
            with self.lock:
                self.table.expire(time.time())

    def run(self):
        try:
            if self.cfg["pcap"]:
                log.info("Lecture du fichier %s", self.cfg["pcap"])
                for pkt in read_pcap(self.cfg["pcap"]):
                    self._on_packet(pkt)
                    if self.stop.is_set():
                        break
            else:
                threading.Thread(target=self._expirer, daemon=True).start()
                live_capture(self.cfg["iface"], self.cfg["filter"], self._on_packet, self.stop)
        finally:
            with self.lock:
                self.table.flush()
            self.sender.close()
            log.info("Terminé : %d flux envoyés", self.sent)


def load_config(argv=None):
    ap = argparse.ArgumentParser(description="Agent de collecte réseau")
    ap.add_argument("--config", help="fichier JSON de configuration (les options CLI ont priorité)")
    ap.add_argument("--iface", help="interface réseau pour la capture en direct")
    ap.add_argument("--pcap", help="fichier .pcap à rejouer (au lieu de la capture en direct)")
    ap.add_argument("--filter", help="filtre BPF, ex. 'tcp or udp'")
    ap.add_argument("--output", choices=["stdout", "file", "http", "tcp", "redis"])
    ap.add_argument("--target", help="fichier / URL / host:port / URL Redis selon la sortie")
    ap.add_argument("--token", help="jeton Bearer pour la sortie http")
    ap.add_argument("--redis-key", dest="redis_key")
    ap.add_argument("--idle-timeout", dest="idle_timeout", type=float)
    ap.add_argument("--active-timeout", dest="active_timeout", type=float)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    cfg = dict(DEFAULTS)
    if args.config:
        with open(args.config, encoding="utf-8") as f:
            cfg.update(json.load(f))
    cfg.update({k: v for k, v in vars(args).items()
                if v is not None and k not in ("config", "verbose")})
    if not cfg["pcap"] and not cfg["iface"] and not args.config:
        log.info("Aucune source indiquée : capture sur l'interface par défaut")
    return cfg, args.verbose


def main(argv=None):
    cfg, verbose = load_config(argv)
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    agent = CollectorAgent(cfg)
    signal.signal(signal.SIGINT, lambda *_: agent.stop.set())
    signal.signal(signal.SIGTERM, lambda *_: agent.stop.set())
    agent.run()


if __name__ == "__main__":
    main()
