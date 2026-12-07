import json
from netguard import TrafficAnalyzer, TelemetryEvent, AuditReporter


def test_detects_port_scan_and_volume_spike():
    events = [
        TelemetryEvent(timestamp=1.0, src_ip="10.0.0.42", dst_port=20 + i, bytes_sent=128)
        for i in range(20)
    ] + [
        TelemetryEvent(timestamp=2.0, src_ip="10.0.0.99", dst_port=443, bytes_sent=6_000_000)
    ]

    analyzer = TrafficAnalyzer(port_scan_threshold=15, byte_spike_threshold=5_000_000)
    alerts = analyzer.analyze(events)

    types = {a.alert_type for a in alerts}
    assert "PORT_SCAN_SUSPECTED" in types
    assert "OUTBOUND_VOLUME_SPIKE" in types

    report = json.loads(AuditReporter.to_json(alerts))
    assert report["alert_count"] == 2
