"""Sources de paquets : capture en direct ou fichier pcap."""
import logging

from scapy.all import IP, IPv6, TCP, UDP, PcapReader, sniff

from .flow import Packet

log = logging.getLogger("collector.sources")


def parse_packet(p):
    """Convertit un paquet scapy en Packet ; renvoie None si ce n'est pas de l'IP."""
    if IP in p:
        ip = p[IP]
        src, dst, proto = ip.src, ip.dst, int(ip.proto)
    elif IPv6 in p:
        ip = p[IPv6]
        src, dst, proto = ip.src, ip.dst, int(ip.nh)
    else:
        return None
    sport = dport = 0
    flags = 0
    if TCP in p:
        sport, dport, flags = int(p[TCP].sport), int(p[TCP].dport), int(p[TCP].flags)
    elif UDP in p:
        sport, dport = int(p[UDP].sport), int(p[UDP].dport)
    return Packet(float(p.time), src, dst, sport, dport, proto, len(p), flags)


def read_pcap(path):
    """Générateur de Packet depuis un fichier .pcap / .pcapng (lecture en flux)."""
    with PcapReader(path) as reader:
        for p in reader:
            pkt = parse_packet(p)
            if pkt is not None:
                yield pkt


def live_capture(iface, bpf_filter, callback, stop_event):
    """Capture en direct (nécessite les droits root/administrateur)."""
    log.info("Capture sur l'interface %s (filtre: %s)", iface or "par défaut", bpf_filter or "aucun")

    def handler(p):
        pkt = parse_packet(p)
        if pkt is not None:
            callback(pkt)

    sniff(iface=iface, filter=bpf_filter or None, prn=handler, store=False,
          stop_filter=lambda _p: stop_event.is_set())
