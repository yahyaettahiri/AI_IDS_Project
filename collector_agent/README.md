# Agent de surveillance et de collecte (Membre 3)

Surveille le trafic réseau (capture en direct ou fichier `.pcap`), regroupe les paquets en **flux bidirectionnels**,
extrait des caractéristiques statistiques et les **transmet à l'agent de détection** au format JSON.

```
Réseau / .pcap ──► sources.py ──► flow.py (flux + caractéristiques) ──► transport.py ──► Agent de détection
```

## Installation

```bash
pip install -r requirements.txt      # scapy (capture : libpcap/Npcap recommandé)
```

## Utilisation

```bash
# 1. Démo sans réseau : générer puis rejouer un pcap (trafic normal + scan de ports)
python tools/make_sample_pcap.py
python collector_agent.py --pcap data/sample.pcap --output file --target flows.jsonl

# 2. Capture en direct (root / administrateur) et envoi HTTP à l'agent de détection
sudo python collector_agent.py --iface eth0 --filter "tcp or udp" \
     --output http --target http://localhost:8000/ingest

# 3. Avec un fichier de configuration
python collector_agent.py --config config.example.json
```

| Option | Rôle |
|---|---|
| `--iface` / `--pcap` | source : interface réseau ou fichier pcap |
| `--filter` | filtre BPF (ex. `tcp port 80`) |
| `--output` | `stdout`, `file` (JSON Lines), `http` (POST), `tcp` (1 JSON par ligne), `redis` (liste) |
| `--target` | fichier, URL, `host:port` ou URL Redis selon la sortie |
| `--idle-timeout` / `--active-timeout` | fin d'un flux après N s d'inactivité (15) / durée max (120) |

## Format du message envoyé à l'agent de détection

```json
{
  "type": "flow_features",
  "agent": "collector",
  "agent_version": "1.0.0",
  "sent_at": 1797004102.9,
  "features": {
    "src_ip": "192.168.1.10", "dst_ip": "10.0.0.5", "src_port": 40000, "dst_port": 80, "protocol": 6,
    "start_time": 1700000000.03, "duration": 0.11,
    "fwd_packets": 5, "bwd_packets": 3, "fwd_bytes": 380, "bwd_bytes": 560,
    "bytes_per_sec": 8300.0, "packets_per_sec": 70.9,
    "pkt_len_mean": 117.5, "pkt_len_std": 130.2, "pkt_len_min": 54, "pkt_len_max": 354,
    "fwd_pkt_len_mean": 76.0, "bwd_pkt_len_mean": 186.7,
    "iat_mean": 0.016, "iat_std": 0.01, "iat_max": 0.04,
    "fin_count": 2, "syn_count": 2, "rst_count": 0, "psh_count": 2, "ack_count": 7, "urg_count": 0
  }
}
```

Un flux est émis quand il se termine (RST, fermeture FIN/ACK), après inactivité ou à l'arrêt de l'agent.
La direction *forward* est celle du premier paquet du flux.

## Brancher l'agent de détection

- **HTTP** : l'agent de détection expose une route `POST /ingest` qui reçoit le JSON ci-dessus.
- **Redis / TCP** : il lit la file `flows` (Redis) ou écoute sur un port (une ligne JSON par flux).
- Pour adapter le format (noms de champs, colonnes CICIDS2017…), il suffit de modifier
  `Flow.features()` dans `collector/flow.py` ou `CollectorAgent._emit()` dans `collector_agent.py`.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Limites connues

- La capture en direct demande les droits root/administrateur ; les filtres BPF demandent libpcap.
- Sur l'interface `lo` (loopback), scapy peut voir chaque paquet en double.
- Le trafic chiffré n'est pas inspecté : seules les statistiques de flux sont extraites.
