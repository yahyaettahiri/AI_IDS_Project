#!/usr/bin/env python3
"""Capture Kali-to-Windows TCP/UDP traffic and submit it to Cybershield IDS.

The script aggregates bidirectional packets by the complete 5-tuple (protocol,
attacker IP/port, target IP/port), matching the flow unit used by CICFlowMeter.
It calculates the 63 features used by this project and sends raw values to the
FastAPI API. The Windows backend applies the project's scaler and runs
models/xgboost.json.

Feature calculations follow CICFlowMeter conventions for the selected fields.
They are calculated from live packets and are therefore an approximation of
the original CICFlowMeter implementation. Validate live predictions against
the target services and traffic you use in your lab.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from scapy.all import IP, TCP, UDP, conf, sniff
except ImportError as exc:  # pragma: no cover - depends on Kali's environment
    raise SystemExit(
        "Scapy is required. On Kali install it with: sudo apt install python3-scapy"
    ) from exc


DEFAULT_TARGET = "172.20.10.6"
DEFAULT_ATTACKER = "172.20.10.2"
DEFAULT_API = "http://172.20.10.6:8000/api/v1"
DEFAULT_WINDOWS_IFACE_INDEX = 3
EXPECTED_FEATURE_COUNT = 63
INCOMPLETE_FLOW_TIMEOUT_SECONDS = 1.0
CAPTURE_LABELS = (
    "BENIGN",
    "Bot",
    "DDoS",
    "DoS GoldenEye",
    "DoS Hulk",
    "DoS Slowhttptest",
    "DoS slowloris",
    "FTP-Patator",
    "Heartbleed",
    "Infiltration",
    "PortScan",
    "SSH-Patator",
    "Web Attack - Brute Force",
    "Web Attack - Sql Injection",
    "Web Attack - XSS",
)
FEATURE_NAMES = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Fwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
)

Endpoint = Tuple[str, int]
FlowKey = Tuple[int, str, int, str, int]


def _stats(values: Sequence[float]) -> Tuple[float, float, float, float, float]:
    """Return min, max, mean, sample stddev, and sample variance, with zeros."""
    if not values:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    numbers = [float(value) for value in values]
    count = len(numbers)
    minimum = min(numbers)
    maximum = max(numbers)
    mean = math.fsum(numbers) / count
    if count == 1:
        return minimum, maximum, mean, 0.0, 0.0
    variance = math.fsum((value - mean) ** 2 for value in numbers) / (count - 1)
    return (
        minimum,
        maximum,
        mean,
        math.sqrt(max(variance, 0.0)),
        variance,
    )


def _rate(amount: float, duration_us: float) -> float:
    if duration_us <= 0:
        return 0.0
    value = amount * 1_000_000.0 / duration_us
    return value if math.isfinite(value) else 0.0


@dataclass
class FlowStats:
    key: FlowKey
    forward_src: Endpoint
    forward_dst: Endpoint
    protocol_name: str
    first_ts: float
    last_ts: float
    forward_lengths: List[float] = field(default_factory=list)
    backward_lengths: List[float] = field(default_factory=list)
    packet_lengths: List[float] = field(default_factory=list)
    flow_iats: List[float] = field(default_factory=list)
    forward_iats: List[float] = field(default_factory=list)
    backward_iats: List[float] = field(default_factory=list)
    active_durations: List[float] = field(default_factory=list)
    idle_durations: List[float] = field(default_factory=list)
    forward_header_bytes: int = 0
    backward_header_bytes: int = 0
    forward_psh: int = 0
    forward_urg: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    ack_count: int = 0
    urg_count: int = 0
    init_window_forward: int = 0
    init_window_backward: int = 0
    active_data_forward: int = 0
    min_segment_forward: Optional[int] = None
    _last_forward_ts: Optional[float] = None
    _last_backward_ts: Optional[float] = None
    _active_start_ts: float = 0.0
    _closed_ts: Optional[float] = None

    def __post_init__(self) -> None:
        self._active_start_ts = self.first_ts

    @property
    def duration_us(self) -> float:
        return max(0.0, (self.last_ts - self.first_ts) * 1_000_000.0)

    @property
    def packet_count(self) -> int:
        return len(self.packet_lengths)

    def add_packet(
        self,
        timestamp: float,
        is_forward: bool,
        payload_bytes: int,
        header_bytes: int,
        tcp_flags: int = 0,
        tcp_window: int = 0,
    ) -> None:
        previous_ts = self.last_ts
        gap_us = max(0.0, (timestamp - previous_ts) * 1_000_000.0)

        if self.packet_count and timestamp >= previous_ts:
            self.flow_iats.append(gap_us)
            if gap_us > 5_000_000.0:
                active_us = max(0.0, (previous_ts - self._active_start_ts) * 1_000_000.0)
                if active_us > 0:
                    self.active_durations.append(active_us)
                self.idle_durations.append(gap_us)
                self._active_start_ts = timestamp

        length = float(max(0, payload_bytes))
        self.packet_lengths.append(length)
        if is_forward:
            self.forward_lengths.append(length)
            self.forward_header_bytes += header_bytes
            if self._last_forward_ts is not None and timestamp >= self._last_forward_ts:
                self.forward_iats.append((timestamp - self._last_forward_ts) * 1_000_000.0)
            self._last_forward_ts = timestamp
            if self.packet_count == 1:
                self.init_window_forward = tcp_window
                self.min_segment_forward = header_bytes
            else:
                self.min_segment_forward = min(self.min_segment_forward or header_bytes, header_bytes)
            if payload_bytes > 0:
                self.active_data_forward += 1
            if tcp_flags & 0x08:
                self.forward_psh += 1
            if tcp_flags & 0x20:
                self.forward_urg += 1
        else:
            self.backward_lengths.append(length)
            self.backward_header_bytes += header_bytes
            if self._last_backward_ts is not None and timestamp >= self._last_backward_ts:
                self.backward_iats.append((timestamp - self._last_backward_ts) * 1_000_000.0)
            self._last_backward_ts = timestamp
            if not self.backward_lengths[:-1]:
                self.init_window_backward = tcp_window

        self.fin_count += int(bool(tcp_flags & 0x01))
        self.rst_count += int(bool(tcp_flags & 0x04))
        self.psh_count += int(bool(tcp_flags & 0x08))
        self.ack_count += int(bool(tcp_flags & 0x10))
        self.urg_count += int(bool(tcp_flags & 0x20))
        self.last_ts = max(self.last_ts, timestamp)
        if tcp_flags & (0x01 | 0x04):
            self._closed_ts = timestamp

    def feature_values(self) -> Dict[str, float]:
        f_min, f_max, f_mean, f_std, _ = _stats(self.forward_lengths)
        b_min, b_max, b_mean, b_std, _ = _stats(self.backward_lengths)
        p_min, p_max, p_mean, p_std, p_var = _stats(self.packet_lengths)
        _, _, flow_iat_mean, flow_iat_std, _ = _stats(self.flow_iats)
        flow_iat_min = min(self.flow_iats, default=0.0)
        flow_iat_max = max(self.flow_iats, default=0.0)
        _, _, f_iat_mean, f_iat_std, _ = _stats(self.forward_iats)
        f_iat_min = min(self.forward_iats, default=0.0)
        f_iat_max = max(self.forward_iats, default=0.0)
        _, _, b_iat_mean, b_iat_std, _ = _stats(self.backward_iats)
        b_iat_min = min(self.backward_iats, default=0.0)
        b_iat_max = max(self.backward_iats, default=0.0)

        duration_us = self.duration_us
        forward_packets = len(self.forward_lengths)
        backward_packets = len(self.backward_lengths)
        total_forward = sum(self.forward_lengths)
        total_backward = sum(self.backward_lengths)
        total_bytes = total_forward + total_backward
        if self.packet_count > 1:
            active_durations = self.active_durations + [
                max(0.0, (self.last_ts - self._active_start_ts) * 1_000_000.0)
            ]
        else:
            active_durations = []
        _, _, active_mean, active_std, _ = _stats(active_durations)
        active_min = min(active_durations, default=0.0)
        active_max = max(active_durations, default=0.0)
        _, _, idle_mean, idle_std, _ = _stats(self.idle_durations)
        idle_min = min(self.idle_durations, default=0.0)
        idle_max = max(self.idle_durations, default=0.0)

        values = {
            "Destination Port": float(self.forward_dst[1]),
            "Flow Duration": duration_us,
            "Total Fwd Packets": float(forward_packets),
            "Total Backward Packets": float(backward_packets),
            "Total Length of Fwd Packets": total_forward,
            "Total Length of Bwd Packets": total_backward,
            "Fwd Packet Length Max": f_max,
            "Fwd Packet Length Min": f_min,
            "Fwd Packet Length Mean": f_mean,
            "Fwd Packet Length Std": f_std,
            "Bwd Packet Length Max": b_max,
            "Bwd Packet Length Min": b_min,
            "Bwd Packet Length Mean": b_mean,
            "Bwd Packet Length Std": b_std,
            "Flow Bytes/s": _rate(total_bytes, duration_us),
            "Flow Packets/s": _rate(self.packet_count, duration_us),
            "Flow IAT Mean": flow_iat_mean,
            "Flow IAT Std": flow_iat_std,
            "Flow IAT Max": flow_iat_max,
            "Flow IAT Min": flow_iat_min,
            "Fwd IAT Total": sum(self.forward_iats),
            "Fwd IAT Mean": f_iat_mean,
            "Fwd IAT Std": f_iat_std,
            "Fwd IAT Max": f_iat_max,
            "Fwd IAT Min": f_iat_min,
            "Bwd IAT Total": sum(self.backward_iats),
            "Bwd IAT Mean": b_iat_mean,
            "Bwd IAT Std": b_iat_std,
            "Bwd IAT Max": b_iat_max,
            "Bwd IAT Min": b_iat_min,
            "Fwd PSH Flags": float(self.forward_psh),
            "Fwd URG Flags": float(self.forward_urg),
            "Fwd Header Length": float(self.forward_header_bytes),
            "Bwd Header Length": float(self.backward_header_bytes),
            "Fwd Packets/s": _rate(forward_packets, duration_us),
            "Bwd Packets/s": _rate(backward_packets, duration_us),
            "Min Packet Length": p_min,
            "Max Packet Length": p_max,
            "Packet Length Mean": p_mean,
            "Packet Length Std": p_std,
            "Packet Length Variance": p_var,
            "FIN Flag Count": float(self.fin_count),
            "RST Flag Count": float(self.rst_count),
            "PSH Flag Count": float(self.psh_count),
            "ACK Flag Count": float(self.ack_count),
            "URG Flag Count": float(self.urg_count),
            "Down/Up Ratio": (backward_packets / forward_packets) if forward_packets else 0.0,
            "Average Packet Size": (total_bytes / self.packet_count) if self.packet_count else 0.0,
            "Avg Fwd Segment Size": (total_forward / forward_packets) if forward_packets else 0.0,
            "Avg Bwd Segment Size": (total_backward / backward_packets) if backward_packets else 0.0,
            "Subflow Bwd Bytes": total_backward,
            "Init_Win_bytes_forward": float(self.init_window_forward),
            "Init_Win_bytes_backward": float(self.init_window_backward),
            "act_data_pkt_fwd": float(self.active_data_forward),
            "min_seg_size_forward": float(self.min_segment_forward or 0),
            "Active Mean": active_mean,
            "Active Std": active_std,
            "Active Max": active_max,
            "Active Min": active_min,
            "Idle Mean": idle_mean,
            "Idle Std": idle_std,
            "Idle Max": idle_max,
            "Idle Min": idle_min,
        }
        return {name: _finite(values.get(name, 0.0)) for name in FEATURE_NAMES}


def _finite(value: float) -> float:
    return float(value) if math.isfinite(float(value)) else 0.0


def _endpoint_key(
    src: Endpoint,
    dst: Endpoint,
    protocol: int,
    attacker_ip: str,
    target_ip: str,
) -> Optional[FlowKey]:
    """Return a bidirectional key for one protocol/IP/port 5-tuple."""
    if src[0] == attacker_ip and dst[0] == target_ip:
        return protocol, attacker_ip, src[1], target_ip, dst[1]
    if src[0] == target_ip and dst[0] == attacker_ip:
        return protocol, attacker_ip, dst[1], target_ip, src[1]
    return None


class Sniffer:
    def __init__(self, args: argparse.Namespace, feature_columns: Sequence[str]) -> None:
        self.args = args
        self.feature_columns = list(feature_columns)
        self.flows: Dict[FlowKey, FlowStats] = {}
        self.pending_features: List[List[float]] = []
        self.pending_metadata: List[dict] = []
        self.warned_zero_tcp_port = False
        self.last_send = time.monotonic()
        self.sent_flows = 0
        self.capture_stream = None
        self.capture_writer = None
        if args.save_csv:
            if not args.capture_label:
                raise ValueError("--save-csv requires --capture-label so saved flows have ground-truth labels")
            output_path = Path(args.save_csv).expanduser()
            output_path.parent.mkdir(parents=True, exist_ok=True)
            header = [*self.feature_columns, "Label"]
            if output_path.exists() and output_path.stat().st_size:
                with output_path.open("r", newline="", encoding="utf-8-sig") as existing:
                    existing_header = next(csv.reader(existing), [])
                if existing_header != header:
                    raise ValueError(f"Existing capture CSV has an incompatible header: {output_path}")
            self.capture_stream = output_path.open("a", newline="", encoding="utf-8")
            self.capture_writer = csv.writer(self.capture_stream)
            if output_path.stat().st_size == 0:
                self.capture_writer.writerow(header)
                self.capture_stream.flush()

    def handle_packet(self, packet: Any) -> None:
        if IP not in packet:
            return
        ip = packet[IP]
        if self.args.target not in (ip.src, ip.dst):
            return

        if TCP in packet:
            transport = packet[TCP]
            protocol_name = "TCP"
            protocol_number = 6
            src_port, dst_port = int(transport.sport), int(transport.dport)
            flags = int(transport.flags)
            window = int(transport.window)
            transport_header_bytes = int(transport.dataofs or 5) * 4
            payload_bytes = len(bytes(transport.payload))
        elif UDP in packet:
            transport = packet[UDP]
            protocol_name = "UDP"
            protocol_number = 17
            src_port, dst_port = int(transport.sport), int(transport.dport)
            flags = 0
            window = 0
            transport_header_bytes = 8
            payload_bytes = len(bytes(transport.payload))
        else:
            return

        if (
            protocol_name == "TCP"
            and str(ip.src) == self.args.attacker_ip
            and dst_port == 0
        ):
            if not self.warned_zero_tcp_port:
                print(
                    "Ignoring malformed TCP traffic with destination port 0. "
                    "For hping3 -p 80, captured flows should show destination port 80; "
                    "check the Kali command and selected capture interface.",
                    file=sys.stderr,
                    flush=True,
                )
                self.warned_zero_tcp_port = True
            return

        src = (str(ip.src), src_port)
        dst = (str(ip.dst), dst_port)
        key = _endpoint_key(
            src,
            dst,
            protocol_number,
            self.args.attacker_ip,
            self.args.target,
        )
        if key is None:
            return
        timestamp = float(packet.time)
        is_forward = str(ip.src) == self.args.attacker_ip
        flow = self.flows.get(key)

        if flow and timestamp - flow.first_ts >= self.args.window_seconds:
            self._queue_flow(key, flow)
            flow = None

        if flow is None:
            attacker_port = key[2]
            service_port = key[4]
            flow = FlowStats(
                key=key,
                forward_src=(self.args.attacker_ip, attacker_port),
                forward_dst=(self.args.target, service_port),
                protocol_name=protocol_name,
                first_ts=timestamp,
                last_ts=timestamp,
            )
            self.flows[key] = flow

        # CICFlowMeter's BasicPacketInfo.headerBytes stores the TCP/UDP
        # transport header length, not the IP header plus transport header.
        header_bytes = transport_header_bytes
        flow.add_packet(
            timestamp=timestamp,
            is_forward=is_forward,
            payload_bytes=payload_bytes,
            header_bytes=header_bytes,
            tcp_flags=flags,
            tcp_window=window,
        )

    def expire_flows(self, now: float) -> None:
        for key, flow in list(self.flows.items()):
            is_idle = now - flow.last_ts >= self.args.idle_timeout
            is_window_end = now - flow.first_ts >= self.args.window_seconds
            is_incomplete = (
                flow.packet_count == 1
                and now - flow.last_ts >= INCOMPLETE_FLOW_TIMEOUT_SECONDS
            )
            is_closed = flow._closed_ts is not None and now - flow._closed_ts >= 0.5
            if is_idle or is_window_end or is_incomplete or is_closed:
                self._queue_flow(key, flow)

    def _queue_flow(self, key: FlowKey, flow: FlowStats) -> None:
        self.flows.pop(key, None)
        if flow.packet_count == 0:
            return
        if flow.packet_count < 2 or flow.duration_us <= 0:
            print(
                f"Flow skipped (outside CICFlowMeter training data): "
                f"{flow.packet_count} packet(s), duration={flow.duration_us:g} us",
                flush=True,
            )
            return
        feature_map = flow.feature_values()
        vector = [feature_map[name] for name in self.feature_columns]
        if self.capture_writer is not None:
            self.capture_writer.writerow([*vector, self.args.capture_label])
            self.capture_stream.flush()
        self.pending_features.append(vector)
        self.pending_metadata.append(
            {
                "source_ip": flow.forward_src[0],
                "destination_ip": flow.forward_dst[0],
                "protocol": flow.protocol_name,
            }
        )
        print(
            f"Flow ready: {flow.forward_src[0]}:{flow.forward_src[1]} -> "
            f"{flow.forward_dst[0]}:{flow.forward_dst[1]} ({flow.protocol_name}, "
            f"{flow.packet_count} packets)",
            flush=True,
        )

    def close(self) -> None:
        if self.capture_stream is not None:
            self.capture_stream.close()
            self.capture_stream = None
            self.capture_writer = None

    def send_pending(self, force: bool = False) -> None:
        while len(self.pending_features) >= self.args.batch_size or (
            force and self.pending_features
        ) or (
            self.pending_features
            and time.monotonic() - self.last_send >= self.args.flush_seconds
        ):
            count = min(self.args.batch_size, len(self.pending_features))
            features = self.pending_features[:count]
            metadata = self.pending_metadata[:count]
            payload = {
                "features": features,
                "flow_metadata": metadata,
                "already_scaled": False,
                "top_k": 3,
            }
            try:
                result = request_json(endpoint(self.args.api, "/predict"), payload, self.args.timeout)
            except Exception as exc:
                print(f"API send failed; retaining {count} flow(s) to retry: {exc}", file=sys.stderr)
                return

            predictions = result.get("predictions", [])
            for prediction in predictions:
                status = "ATTACK" if prediction.get("is_attack") else "BENIGN"
                name = prediction.get("predicted_class_name", "Unknown")
                confidence = 100.0 * float(prediction.get("confidence", 0.0))
                severity = str(prediction.get("severity", "info")).upper()
                print(f"{status} | {name} | {confidence:.1f}% | {severity}", flush=True)
            del self.pending_features[:count]
            del self.pending_metadata[:count]
            self.sent_flows += len(predictions)
            self.last_send = time.monotonic()


def endpoint(api_base: str, path: str) -> str:
    return f"{api_base.rstrip('/')}/{path.lstrip('/')}"


def request_json(url: str, payload: Optional[dict] = None, timeout: float = 15.0) -> Any:
    data = None if payload is None else json.dumps(payload, allow_nan=False).encode("utf-8")
    headers = {} if payload is None else {"Content-Type": "application/json"}
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"API returned HTTP {exc.code}: {details}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Cannot reach IDS API at {url}: {exc.reason}") from exc


def parse_args(default_service_port: int = 0) -> argparse.Namespace:
    # On Windows the sniffer and the API run on the same host, so use loopback.
    # On Kali, the API is hosted on the Windows machine's LAN address.
    default_api = (
        "http://127.0.0.1:8000/api/v1"
        if sys.platform == "win32"
        else DEFAULT_API
    )
    parser = argparse.ArgumentParser(
        description="Capture live TCP/UDP flows from Kali and send them to Cybershield IDS."
    )
    parser.add_argument("--iface", help="Capture interface (auto-selected from the defaults if omitted)")
    parser.add_argument("--target", default=DEFAULT_TARGET, help=f"Windows IDS host to observe (default: {DEFAULT_TARGET})")
    parser.add_argument(
        "--attacker-ip",
        default=DEFAULT_ATTACKER,
        help=f"Kali address to monitor (default: {DEFAULT_ATTACKER})",
    )
    parser.add_argument("--api", default=default_api, help=f"FastAPI base URL (default: {default_api})")
    parser.add_argument("--api-port", type=int, default=8000, help="Exclude this API port from packet capture")
    parser.add_argument(
        "--service-port",
        type=int,
        default=default_service_port,
        help="Optional service port filter; 0 captures every port between Kali and Windows",
    )
    parser.add_argument(
        "--save-csv",
        help="Append captured raw flow features to a CSV for retraining",
    )
    parser.add_argument(
        "--capture-label",
        choices=CAPTURE_LABELS,
        help="Ground-truth class for this capture session; required with --save-csv",
    )
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=120.0,
        help="Maximum flow lifetime before inference (CICFlowMeter default: 120 seconds)",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=120.0,
        help="Close a flow after this many idle seconds (CICFlowMeter default: 120 seconds)",
    )
    parser.add_argument("--batch-size", type=int, default=16, help="Flows per API request")
    parser.add_argument("--flush-seconds", type=float, default=1.0, help="Send partial batches after this delay")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP API timeout")
    args = parser.parse_args()
    if args.window_seconds <= 0 or args.idle_timeout <= 0 or args.flush_seconds <= 0:
        parser.error("flow window, idle timeout, and flush seconds must be positive")
    if args.batch_size < 1:
        parser.error("batch size must be positive")
    if not 1 <= args.api_port <= 65535 or not 0 <= args.service_port <= 65535:
        parser.error("API port must be 1-65535 and service port must be 0-65535")
    if args.service_port == args.api_port:
        parser.error("service port must differ from the dashboard API port")
    if bool(args.save_csv) != bool(args.capture_label):
        parser.error("use --save-csv and --capture-label together")
    return args


def main(default_service_port: int = 0) -> None:
    args = parse_args(default_service_port)
    iface: Any = args.iface or conf.iface
    if sys.platform == "win32" and not args.iface:
        try:
            iface = conf.ifaces.dev_from_index(DEFAULT_WINDOWS_IFACE_INDEX)
        except Exception as exc:
            raise SystemExit(
                f"Could not select default Windows interface index {DEFAULT_WINDOWS_IFACE_INDEX}: {exc}"
            ) from exc
    elif sys.platform == "win32" and args.iface and args.iface.isdecimal():
        try:
            iface = conf.ifaces.dev_from_index(int(args.iface))
        except Exception as exc:
            raise SystemExit(f"Could not select Scapy interface index {args.iface}: {exc}") from exc
    api_base = args.api

    try:
        columns = request_json(endpoint(api_base, "/model/features"), timeout=args.timeout)
        if not isinstance(columns, list) or len(columns) != EXPECTED_FEATURE_COUNT:
            raise RuntimeError(f"Backend must expose exactly {EXPECTED_FEATURE_COUNT} XGBoost features")
        if set(columns) != set(FEATURE_NAMES):
            missing = sorted(set(columns) - set(FEATURE_NAMES))
            extra = sorted(set(FEATURE_NAMES) - set(columns))
            raise RuntimeError(f"Feature list differs from sniffer implementation; missing={missing}, extra={extra}")
    except Exception as exc:
        raise SystemExit(f"Backend/model unavailable: {exc}") from exc

    app = Sniffer(args, columns)
    capture_filter = (
        f"host {args.target} and host {args.attacker_ip} and (tcp or udp) "
        f"and not port {args.api_port}"
    )
    if args.service_port:
        capture_filter += f" and port {args.service_port}"
    iface_label = getattr(iface, "name", str(iface))
    print(
        f"Cybershield live sniffer | interface={iface_label} | attacker={args.attacker_ip} "
        f"| target={args.target} "
        f"| service_port={args.service_port}"
    )
    print(f"API={api_base} | filter={capture_filter}")
    print("Capturing now. Press Ctrl+C to stop and submit remaining flows.")

    try:
        while True:
            sniff(
                iface=iface,
                filter=capture_filter,
                prn=app.handle_packet,
                store=False,
                timeout=1.0,
            )
            app.expire_flows(time.time())
            app.send_pending()
    except KeyboardInterrupt:
        print("\nStopping capture and submitting pending flows...")
    except PermissionError as exc:
        raise SystemExit("Packet capture needs root privileges. Run with sudo.") from exc
    except RuntimeError as exc:
        if sys.platform == "win32" and "winpcap is not installed" in str(exc).lower():
            raise SystemExit(
                "Scapy cannot capture packets: install Npcap from https://npcap.com/#download, "
                "reopen PowerShell as Administrator, then run this command again."
            ) from None
        raise
    finally:
        for key, flow in list(app.flows.items()):
            app._queue_flow(key, flow)
        app.send_pending(force=True)
        app.close()
        print(f"Stopped. {app.sent_flows} flow(s) submitted.")


if __name__ == "__main__":
    main()
