"""
AIOps Anomaly Detection Engine — DistroKid SRE Platform POC.

Statistical baseline modelling, anomaly detection, intelligent alert
suppression, and AI-assisted incident triage for AWS EKS workloads.
"""
from __future__ import annotations
import math
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta
from typing import Optional


class AnomalyType(Enum):
    SPIKE    = "spike"
    DROP     = "drop"
    TREND    = "trend"
    SEASONAL = "seasonal"
    MISSING  = "missing_data"


class AlertState(Enum):
    FIRING      = "firing"
    SUPPRESSED  = "suppressed"
    RESOLVED    = "resolved"
    FLAPPING    = "flapping"


class Severity(Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    WARNING  = "warning"
    INFO     = "info"


@dataclass
class MetricDataPoint:
    timestamp: datetime
    value: float
    labels: dict[str, str] = field(default_factory=dict)


@dataclass
class Baseline:
    metric_name: str
    mean: float
    std_dev: float
    p50: float
    p95: float
    p99: float
    sample_count: int
    window_hours: int = 24


@dataclass
class AnomalyEvent:
    metric_name: str
    anomaly_type: AnomalyType
    severity: Severity
    detected_at: datetime
    current_value: float
    baseline_mean: float
    deviation_sigma: float
    description: str
    suggested_runbook: str = ""
    suppressed: bool = False


@dataclass
class AlertContext:
    alert_name: str
    service: str
    state: AlertState
    first_fired: datetime
    last_fired: datetime
    fire_count: int = 1
    suppression_reason: str = ""


class BaselineModeller:
    """
    Builds statistical baselines from historical metric time-series data.
    Uses rolling mean + standard deviation for anomaly threshold calculation.
    """

    def compute_baseline(
        self,
        metric_name: str,
        data_points: list[MetricDataPoint],
        window_hours: int = 24,
    ) -> Baseline:
        """Compute baseline statistics for a metric over the given window."""
        if not data_points:
            return Baseline(
                metric_name=metric_name, mean=0.0, std_dev=0.0,
                p50=0.0, p95=0.0, p99=0.0, sample_count=0,
                window_hours=window_hours,
            )

        values = sorted(dp.value for dp in data_points)
        n = len(values)
        mean = sum(values) / n

        variance = sum((v - mean) ** 2 for v in values) / n
        std_dev = math.sqrt(variance)

        def percentile(sorted_vals: list[float], p: float) -> float:
            idx = (p / 100) * (len(sorted_vals) - 1)
            lo = int(idx)
            hi = min(lo + 1, len(sorted_vals) - 1)
            frac = idx - lo
            return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac

        return Baseline(
            metric_name=metric_name,
            mean=mean,
            std_dev=std_dev,
            p50=percentile(values, 50),
            p95=percentile(values, 95),
            p99=percentile(values, 99),
            sample_count=n,
            window_hours=window_hours,
        )

    def z_score(self, value: float, baseline: Baseline) -> float:
        """Compute the z-score (number of standard deviations from mean)."""
        if baseline.std_dev == 0:
            return 0.0
        return (value - baseline.mean) / baseline.std_dev

    def is_anomalous(self, value: float, baseline: Baseline, sigma_threshold: float = 3.0) -> bool:
        """Return True if value deviates more than sigma_threshold from baseline mean."""
        return abs(self.z_score(value, baseline)) > sigma_threshold

    def detect_trend(
        self,
        data_points: list[MetricDataPoint],
        window_size: int = 5,
    ) -> Optional[float]:
        """
        Detect linear trend using least-squares regression over last `window_size` points.
        Returns slope (positive = rising, negative = falling, None if insufficient data).
        """
        if len(data_points) < window_size:
            return None

        recent = data_points[-window_size:]
        n = len(recent)
        x = list(range(n))
        y = [dp.value for dp in recent]

        x_mean = sum(x) / n
        y_mean = sum(y) / n

        numerator = sum((x[i] - x_mean) * (y[i] - y_mean) for i in range(n))
        denominator = sum((x[i] - x_mean) ** 2 for i in range(n))

        if denominator == 0:
            return 0.0
        return numerator / denominator


class AnomalyDetector:
    """
    Real-time anomaly detection engine using statistical baselines.
    Classifies anomalies, assigns severity, and maps to runbooks.
    """

    RUNBOOK_MAP: dict[str, str] = {
        "cpu_usage_percent":           "runbooks/high-cpu-investigation.md",
        "memory_usage_percent":        "runbooks/memory-pressure.md",
        "http_error_rate":             "runbooks/api-high-error-rate.md",
        "request_latency_p99_seconds": "runbooks/latency-investigation.md",
        "db_connection_count":         "runbooks/database-connection-exhaustion.md",
        "disk_usage_percent":          "runbooks/disk-space-remediation.md",
    }

    def __init__(self):
        self._modeller = BaselineModeller()

    def detect(
        self,
        metric_name: str,
        current_value: float,
        baseline: Baseline,
        sigma_threshold: float = 3.0,
    ) -> Optional[AnomalyEvent]:
        """Detect an anomaly for the current metric value against its baseline."""
        z = self._modeller.z_score(current_value, baseline)

        if abs(z) <= sigma_threshold:
            return None

        anomaly_type = AnomalyType.SPIKE if z > 0 else AnomalyType.DROP

        if abs(z) >= 5:
            severity = Severity.CRITICAL
        elif abs(z) >= 4:
            severity = Severity.HIGH
        else:
            severity = Severity.WARNING

        description = (
            f"{metric_name} is {'above' if z > 0 else 'below'} baseline by "
            f"{abs(z):.1f} standard deviations. "
            f"Current: {current_value:.2f}, Baseline mean: {baseline.mean:.2f} "
            f"(±{baseline.std_dev:.2f})."
        )

        return AnomalyEvent(
            metric_name=metric_name,
            anomaly_type=anomaly_type,
            severity=severity,
            detected_at=datetime.utcnow(),
            current_value=current_value,
            baseline_mean=baseline.mean,
            deviation_sigma=abs(z),
            description=description,
            suggested_runbook=self.RUNBOOK_MAP.get(metric_name, "runbooks/generic-investigation.md"),
        )

    def detect_missing_data(
        self,
        metric_name: str,
        last_data_point: datetime,
        expected_interval_seconds: int = 60,
        gap_multiplier: float = 3.0,
    ) -> Optional[AnomalyEvent]:
        """Detect if a metric has stopped reporting (missing data anomaly)."""
        expected_gap = timedelta(seconds=expected_interval_seconds * gap_multiplier)
        actual_gap = datetime.utcnow() - last_data_point

        if actual_gap < expected_gap:
            return None

        return AnomalyEvent(
            metric_name=metric_name,
            anomaly_type=AnomalyType.MISSING,
            severity=Severity.HIGH,
            detected_at=datetime.utcnow(),
            current_value=0.0,
            baseline_mean=0.0,
            deviation_sigma=0.0,
            description=(
                f"{metric_name} has not reported data for "
                f"{int(actual_gap.total_seconds())}s "
                f"(expected every {expected_interval_seconds}s)."
            ),
            suggested_runbook="runbooks/missing-metrics-investigation.md",
        )


class AlertSuppressor:
    """
    Intelligent alert suppression to reduce noise from known conditions:
    - Flapping detection (alert fires and resolves rapidly)
    - Maintenance window suppression
    - Correlated alert de-duplication
    """

    def __init__(self):
        self._alert_history: dict[str, AlertContext] = {}
        self._maintenance_windows: list[tuple[datetime, datetime]] = []

    def add_maintenance_window(self, start: datetime, end: datetime) -> None:
        self._maintenance_windows.append((start, end))

    def is_in_maintenance(self, at: Optional[datetime] = None) -> bool:
        """Check if the given timestamp falls within a maintenance window."""
        check_time = at or datetime.utcnow()
        return any(start <= check_time <= end for start, end in self._maintenance_windows)

    def record_firing(self, alert_name: str, service: str) -> AlertContext:
        """Record that an alert has fired and return its updated context."""
        now = datetime.utcnow()
        if alert_name in self._alert_history:
            ctx = self._alert_history[alert_name]
            ctx.fire_count += 1
            ctx.last_fired = now
        else:
            ctx = AlertContext(
                alert_name=alert_name,
                service=service,
                state=AlertState.FIRING,
                first_fired=now,
                last_fired=now,
            )
        self._alert_history[alert_name] = ctx
        return ctx

    def should_suppress(
        self,
        alert_name: str,
        service: str,
        flap_threshold: int = 5,
        flap_window_minutes: int = 10,
    ) -> tuple[bool, str]:
        """
        Return (suppress: bool, reason: str).
        Suppresses if: in maintenance, or alert is flapping.
        """
        if self.is_in_maintenance():
            return True, "Active maintenance window"

        ctx = self._alert_history.get(alert_name)
        if ctx is None:
            return False, ""

        # Flapping: too many fires in a short window
        window = timedelta(minutes=flap_window_minutes)
        if (ctx.fire_count >= flap_threshold and
                datetime.utcnow() - ctx.first_fired < window):
            return True, f"Flapping: fired {ctx.fire_count}x in {flap_window_minutes}m"

        return False, ""

    def get_correlated_alerts(
        self, anomaly: AnomalyEvent, known_correlations: dict[str, list[str]]
    ) -> list[str]:
        """
        Return a list of other alert names that commonly fire alongside this anomaly.
        Used to identify root cause vs symptoms.
        """
        return known_correlations.get(anomaly.metric_name, [])


class AITriageEngine:
    """
    AI-assisted incident triage: classifies incidents, predicts likely
    root causes, and recommends runbooks based on symptom patterns.
    """

    # Known symptom → root cause patterns
    SYMPTOM_PATTERNS: list[dict] = [
        {
            "symptoms": ["cpu_usage_percent", "request_latency_p99_seconds"],
            "likely_cause": "CPU saturation — workload spike or runaway process",
            "recommended_actions": [
                "Check kubectl top pods for CPU hogs",
                "Review HPA status and scaling events",
                "Consider emergency horizontal scaling",
            ],
            "severity": Severity.HIGH,
        },
        {
            "symptoms": ["http_error_rate", "request_latency_p99_seconds"],
            "likely_cause": "Upstream dependency failure or application regression",
            "recommended_actions": [
                "Check recent deployments for correlation",
                "Inspect application logs for 5xx error patterns",
                "Verify upstream service health checks",
            ],
            "severity": Severity.CRITICAL,
        },
        {
            "symptoms": ["memory_usage_percent"],
            "likely_cause": "Memory leak or under-provisioned container limits",
            "recommended_actions": [
                "Check for OOMKilled events in kubectl describe pod",
                "Review memory limits vs actual usage over 24h",
                "Consider emergency pod restart if memory > 95%",
            ],
            "severity": Severity.HIGH,
        },
        {
            "symptoms": ["db_connection_count"],
            "likely_cause": "Connection pool exhaustion — too many app instances or leaked connections",
            "recommended_actions": [
                "Check RDS max_connections parameter",
                "Review application connection pool settings",
                "Look for unclosed connections in pg_stat_activity",
            ],
            "severity": Severity.CRITICAL,
        },
    ]

    def triage(self, active_anomalies: list[AnomalyEvent]) -> dict:
        """
        Perform AI-assisted triage: identify root cause and recommend actions.
        Returns a structured triage report.
        """
        active_metrics = {a.metric_name for a in active_anomalies}
        matches = []

        for pattern in self.SYMPTOM_PATTERNS:
            pattern_symptoms = set(pattern["symptoms"])
            overlap = active_metrics & pattern_symptoms
            if overlap:
                confidence = len(overlap) / len(pattern_symptoms)
                matches.append({
                    "confidence": round(confidence, 2),
                    "likely_cause": pattern["likely_cause"],
                    "recommended_actions": pattern["recommended_actions"],
                    "severity": pattern["severity"].value,
                    "matched_symptoms": list(overlap),
                })

        matches.sort(key=lambda m: m["confidence"], reverse=True)

        return {
            "triage_timestamp": datetime.utcnow().isoformat() + "Z",
            "active_anomaly_count": len(active_anomalies),
            "active_metrics": list(active_metrics),
            "root_cause_candidates": matches,
            "top_recommendation": matches[0] if matches else None,
            "auto_runbook": matches[0]["recommended_actions"][0] if matches else None,
        }

    def generate_incident_summary(
        self,
        anomalies: list[AnomalyEvent],
        service: str,
    ) -> str:
        """Generate a human-readable incident summary for the on-call engineer."""
        if not anomalies:
            return f"No active anomalies detected for {service}."

        most_severe = max(anomalies, key=lambda a: (
            {"critical": 4, "high": 3, "warning": 2, "info": 1}[a.severity.value]
        ))

        triage = self.triage(anomalies)
        top = triage["top_recommendation"]

        lines = [
            f"INCIDENT SUMMARY — {service}",
            f"Detected: {len(anomalies)} anomalies",
            f"Highest severity: {most_severe.severity.value.upper()}",
            f"Most critical metric: {most_severe.metric_name} "
            f"({most_severe.deviation_sigma:.1f}σ from baseline)",
            "",
        ]

        if top:
            lines += [
                f"Likely cause: {top['likely_cause']}",
                f"Confidence: {top['confidence'] * 100:.0f}%",
                "",
                "Recommended actions:",
            ]
            for i, action in enumerate(top["recommended_actions"], 1):
                lines.append(f"  {i}. {action}")

        return "\n".join(lines)
