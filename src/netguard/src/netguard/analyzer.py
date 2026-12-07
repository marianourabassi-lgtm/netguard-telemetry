from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, Iterable, List, Set


@dataclass
class TelemetryEvent:
    timestamp: float
    src_ip: str
    dst_port: int
    bytes_sent: int
    protocol: str = "TCP"


@dataclass
class AnomalyAlert:
    alert_type: str
    src_ip: str
    severity: str
    details: str


class TrafficAnalyzer:
    """Detects horizontal port scans and outbound traffic volume anomalies."""

    def __init__(self, port_scan_threshold: int = 15, byte_spike_threshold: int = 5_000_000) -> None:
        self.port_scan_threshold = port_scan_threshold
        self.byte_spike_threshold = byte_spike_threshold

    def analyze(self, events: Iterable[TelemetryEvent]) -> List[AnomalyAlert]:
        ports_by_ip: Dict[str, Set[int]] = defaultdict(set)
        bytes_by_ip: Dict[str, int] = defaultdict(int)

        for ev in events:
            ports_by_ip[ev.src_ip].add(ev.dst_port)
            bytes_by_ip[ev.src_ip] += max(ev.bytes_sent, 0)

        alerts: List[AnomalyAlert] = []
        for ip, ports in ports_by_ip.items():
            if len(ports) >= self.port_scan_threshold:
                alerts.append(
                    AnomalyAlert(
                        alert_type="PORT_SCAN_SUSPECTED",
                        src_ip=ip,
                        severity="HIGH",
                        details=f"Observed connections across {len(ports)} distinct destination ports.",
                    )
                )

        for ip, total_bytes in bytes_by_ip.items():
            if total_bytes >= self.byte_spike_threshold:
                alerts.append(
                    AnomalyAlert(
                        alert_type="OUTBOUND_VOLUME_SPIKE",
                        src_ip=ip,
                        severity="MEDIUM",
                        details=f"Cumulative outbound traffic reached {total_bytes} bytes.",
                    )
                )

        return alerts
