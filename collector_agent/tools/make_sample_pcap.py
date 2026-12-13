#!/usr/bin/env python3
"""Génère data/sample.pcap : trafic normal + scan de ports SYN (pour tester sans réseau réel)."""
import os
import random

from scapy.all import IP, TCP, UDP, Raw, wrpcap

random.seed(42)
pkts, t = [], 1_700_000_000.0


def add(p):
    global t
    t += random.uniform(0.001, 0.05)
    p.time = t
    pkts.append(p)


def tcp(src, dst, sp, dp, flags, payload=b""):
    p = IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags)
    return p / Raw(payload) if payload else p


# 1) Sessions web normales (handshake, données, fermeture)
for i in range(20):
    c, s, sp = f"192.168.1.{10 + i % 5}", "10.0.0.5", 40000 + i
    add(tcp(c, s, sp, 80, "S"))
    add(tcp(s, c, 80, sp, "SA"))
    add(tcp(c, s, sp, 80, "A"))
    add(tcp(c, s, sp, 80, "PA", b"GET / HTTP/1.1\r\n\r\n"))
    add(tcp(s, c, 80, sp, "PA", b"x" * random.randint(200, 1400)))
    add(tcp(c, s, sp, 80, "FA"))
    add(tcp(s, c, 80, sp, "FA"))
    add(tcp(c, s, sp, 80, "A"))

# 2) Requêtes DNS (UDP)
for i in range(10):
    add(IP(src="192.168.1.20", dst="8.8.8.8") / UDP(sport=50000 + i, dport=53) / Raw(b"q" * 30))
    add(IP(src="8.8.8.8", dst="192.168.1.20") / UDP(sport=53, dport=50000 + i) / Raw(b"r" * 60))

# 3) Scan de ports SYN depuis un attaquant (beaucoup de flux d'1 paquet, puis RST)
for port in range(1, 101):
    add(tcp("203.0.113.66", "10.0.0.5", 55555, port, "S"))
    add(tcp("10.0.0.5", "203.0.113.66", port, 55555, "RA"))

os.makedirs("data", exist_ok=True)
wrpcap("data/sample.pcap", pkts)
print(f"data/sample.pcap créé ({len(pkts)} paquets)")
