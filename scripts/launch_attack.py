#!/usr/bin/env python3
"""
Terminal Attack Launcher for AI IDS Dashboard
Simulates network attacks from the terminal and sends them to the FastAPI backend
so the XGBoost model detects them and streams alerts to the live dashboard.

Usage examples:
  python scripts/launch_attack.py --type DDoS --count 5
  python scripts/launch_attack.py --type PortScan --count 3 --delay 1.0
  python scripts/launch_attack.py --continuous --delay 2.0
"""
import argparse
import json
import sys
import time
import urllib.request
import urllib.error


API_BASE = "http://localhost:8000/api/v1"

ATTACK_TYPES = [
    "DDoS",
    "PortScan",
    "DoS Hulk",
    "Bot",
    "Web Attack - Sql Injection",
    "BENIGN",
]


def send_attack(attack_type: str, n_samples: int = 1, api_base: str = API_BASE) -> dict:
    """Request the backend to generate & classify traffic, triggering live WebSocket alerts."""
    url = f"{api_base}/simulate"
    payload = {
        "n_samples": n_samples,
        "attack_types": None if attack_type == "random" else [attack_type],
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="Launch simulated network attacks to the AI IDS Dashboard")
    parser.add_argument(
        "--type",
        default="DDoS",
        choices=ATTACK_TYPES + ["random"],
        help="Attack type to launch (default: DDoS)",
    )
    parser.add_argument("--count", type=int, default=3, help="Number of attack waves to send (default: 3)")
    parser.add_argument("--samples", type=int, default=1, help="Samples per wave (default: 1)")
    parser.add_argument("--delay", type=float, default=1.0, help="Seconds between waves (default: 1.0)")
    parser.add_argument("--continuous", action="store_true", help="Run continuously until Ctrl+C")
    parser.add_argument("--api", default=API_BASE, help=f"Backend API base URL (default: {API_BASE})")
    args = parser.parse_args()

    print(f"[*] Target IDS API: {args.api}")
    print(f"[*] Launching '{args.type}' traffic ({'continuous' if args.continuous else f'{args.count} waves'})...")

    wave = 0
    try:
        while args.continuous or wave < args.count:
            wave += 1
            try:
                res = send_attack(args.type, n_samples=args.samples, api_base=args.api)
                preds = res.get("predictions", [])
                for p in preds:
                    label = p.get("predicted_class_name", "Unknown")
                    conf = p.get("confidence", 0) * 100
                    sev = p.get("severity", "info").upper()
                    status = "ATTACK DETECTED" if p.get("is_attack") else "BENIGN"
                    print(f"[Wave {wave}] {status} | Class: {label} | Confidence: {conf:.1f}% | Severity: {sev}")
            except urllib.error.URLError as e:
                print(f"[!] Connection error: {e}. Is the FastAPI backend running on {args.api}?")
                sys.exit(1)

            if args.continuous or wave < args.count:
                time.sleep(args.delay)
    except KeyboardInterrupt:
        print("\n[*] Attack simulation stopped by user.")


if __name__ == "__main__":
    main()
