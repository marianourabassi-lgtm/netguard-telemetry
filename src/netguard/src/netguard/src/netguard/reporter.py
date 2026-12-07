from dataclasses import asdict
import json
from typing import List
from .analyzer import AnomalyAlert


class AuditReporter:
    """Exports structured security telemetry findings for compliance and incident review."""

    @staticmethod
    def to_json(alerts: List[AnomalyAlert], framework: str = "EU-CRA-BASELINE") -> str:
        payload = {
            "compliance_framework": framework,
            "alert_count": len(alerts),
            "alerts": [asdict(a) for a in alerts],
        }
        return json.dumps(payload, indent=2)
