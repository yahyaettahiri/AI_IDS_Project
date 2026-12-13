#!/usr/bin/env python3
"""
Send synthetic test samples to Cybershield IDS for model testing.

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
    """Generate synthetic samples, classify them, and update dashboard alerts."""
    generate_url = f"{api_base}/attack-simulator/generate"
    generate_payload = {
        "n_samples": n_samples,
        "attack_types": None if attack_type == "random" else [attack_type],
    }
    generate_request = urllib.request.Request(
        generate_url,
        data=json.dumps(generate_payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(generate_request, timeout=10) as resp:
        generated = json.loads(resp.read().decode("utf-8"))

    predict_request = urllib.request.Request(
        f"{api_base}/predict",
        data=json.dumps({"features": generated["samples"], "top_k": 3}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(predict_request, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="Send synthetic attack samples to Cybershield IDS")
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
    print(f"[*] Sending synthetic '{args.type}' samples ({'continuous' if args.continuous else f'{args.count} waves'})...")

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
