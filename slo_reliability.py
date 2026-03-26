"""
SLO Reliability Engineering — DistroKid SRE Platform POC.

SLO definition, error budget tracking, multi-window burn-rate alerts,
chaos engineering runner, and automated postmortem generation.
"""
from __future__ import annotations
import math
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta
from typing import Optional


class SLOType(Enum):
    AVAILABILITY = "availability"
    LATENCY      = "latency"
    ERROR_RATE   = "error_rate"
    THROUGHPUT   = "throughput"


class ChaosExperimentType(Enum):
    POD_FAILURE         = "pod_failure"
    AZ_FAILOVER         = "az_failover"
    NETWORK_LATENCY     = "network_latency"
    CPU_STRESS          = "cpu_stress"
    MEMORY_STRESS       = "memory_stress"
    DB_CONNECTION_DROP  = "db_connection_drop"


class ExperimentResult(Enum):
    PASSED = "passed"   # SLO maintained during experiment
    FAILED = "failed"   # SLO breached during experiment
    ABORTED = "aborted" # Experiment terminated early (blast radius too large)


@dataclass
class SLO:
    name: str
    service: str
    slo_type: SLOType
    target: float       # e.g. 0.999 for 99.9%
    window_days: int = 30

    @property
    def error_budget_seconds(self) -> float:
        """Total allowed downtime/error seconds in the window."""
        return (1.0 - self.target) * self.window_days * 24 * 3600

    @property
    def error_budget_minutes(self) -> float:
        return self.error_budget_seconds / 60


@dataclass
class ErrorBudgetStatus:
    slo: SLO
    consumed_seconds: float
    window_start: datetime
    window_end: datetime

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self.slo.error_budget_seconds - self.consumed_seconds)

    @property
    def remaining_fraction(self) -> float:
        if self.slo.error_budget_seconds == 0:
            return 0.0
        return self.remaining_seconds / self.slo.error_budget_seconds

    @property
    def is_exhausted(self) -> bool:
        return self.remaining_seconds <= 0

    @property
    def burn_rate(self) -> float:
        """
        Current burn rate as a multiple of the ideal rate.
        1.0 = burning exactly at the rate that exhausts the budget at window end.
        > 1.0 = burning faster than ideal.
        """
        window_elapsed = (datetime.utcnow() - self.window_start).total_seconds()
        window_total = (self.window_end - self.window_start).total_seconds()
        if window_total == 0 or self.slo.error_budget_seconds == 0:
            return 0.0
        ideal_consumed = (window_elapsed / window_total) * self.slo.error_budget_seconds
        if ideal_consumed == 0:
            return 0.0
        return self.consumed_seconds / ideal_consumed


@dataclass
class BurnRateAlert:
    slo_name: str
    short_window: str   # e.g. "1h"
    long_window: str    # e.g. "6h"
    burn_rate_threshold: float
    severity: str
    prometheus_expr: str


@dataclass
class ChaosExperiment:
    name: str
    experiment_type: ChaosExperimentType
    target_service: str
    target_namespace: str
    duration_seconds: int
    slo_to_monitor: str
    parameters: dict = field(default_factory=dict)


@dataclass
class ExperimentReport:
    experiment: ChaosExperiment
    result: ExperimentResult
    start_time: datetime
    end_time: datetime
    slo_before: float
    slo_during: float
    max_error_rate: float
    observations: list[str]
    remediation_triggered: bool = False


class SLOManager:
    """Manages SLO definitions, error budget calculations, and burn-rate alerts."""

    def __init__(self, slos: list[SLO]):
        self.slos: dict[str, SLO] = {s.name: s for s in slos}

    def get_error_budget_status(
        self,
        slo_name: str,
        consumed_seconds: float,
        window_start: Optional[datetime] = None,
    ) -> ErrorBudgetStatus:
        """Return error budget status for an SLO given consumed seconds."""
        slo = self.slos[slo_name]
        now = datetime.utcnow()
        start = window_start or (now - timedelta(days=slo.window_days))
        end = start + timedelta(days=slo.window_days)
        return ErrorBudgetStatus(
            slo=slo,
            consumed_seconds=consumed_seconds,
            window_start=start,
            window_end=end,
        )

    def generate_burn_rate_alerts(self, slo: SLO) -> list[BurnRateAlert]:
        """
        Generate Google SRE-style multi-window burn-rate alerts.
        See https://sre.google/workbook/alerting-on-slos/
        """
        budget_fraction = 1.0 - slo.target
        alerts = []

        windows = [
            ("1h", "6h",  14.4, "critical"),
            ("6h", "3d",  6.0,  "high"),
            ("1d", "3d",  3.0,  "warning"),
        ]

        for short_w, long_w, burn, sev in windows:
            expr = (
                f"("
                f"  sum(rate(slo_errors_total{{slo='{slo.name}'}}[{short_w}])) / "
                f"  sum(rate(slo_requests_total{{slo='{slo.name}'}}[{short_w}]))"
                f") > ({burn} * {budget_fraction:.6f})"
                f" and "
                f"("
                f"  sum(rate(slo_errors_total{{slo='{slo.name}'}}[{long_w}])) / "
                f"  sum(rate(slo_requests_total{{slo='{slo.name}'}}[{long_w}]))"
                f") > ({burn} * {budget_fraction:.6f})"
            )
            alerts.append(BurnRateAlert(
                slo_name=slo.name,
                short_window=short_w,
                long_window=long_w,
                burn_rate_threshold=burn,
                severity=sev,
                prometheus_expr=expr,
            ))

        return alerts

    def dashboard_summary(self) -> list[dict]:
        """Return a structured summary suitable for a Grafana variable or report."""
        return [
            {
                "name": slo.name,
                "service": slo.service,
                "type": slo.slo_type.value,
                "target_pct": round(slo.target * 100, 3),
                "budget_minutes": round(slo.error_budget_minutes, 1),
                "window_days": slo.window_days,
            }
            for slo in self.slos.values()
        ]


class ChaosEngineer:
    """
    Generates and evaluates chaos engineering experiments.
    Validates that SLOs are maintained during fault injection.
    """

    def plan_experiment(
        self,
        service: str,
        namespace: str,
        experiment_type: ChaosExperimentType,
        slo_name: str,
        duration_seconds: int = 300,
    ) -> ChaosExperiment:
        """Plan a chaos experiment for a service."""
        type_params: dict[ChaosExperimentType, dict] = {
            ChaosExperimentType.POD_FAILURE: {
                "percentage_of_pods_to_kill": 50,
                "grace_period_seconds": 0,
            },
            ChaosExperimentType.AZ_FAILOVER: {
                "az_to_drain": "eu-west-2a",
                "drain_timeout_seconds": 60,
            },
            ChaosExperimentType.NETWORK_LATENCY: {
                "latency_ms": 200,
                "jitter_ms": 50,
                "correlation_pct": 10,
            },
            ChaosExperimentType.CPU_STRESS: {
                "cpu_workers": 2,
                "cpu_load_pct": 80,
            },
            ChaosExperimentType.MEMORY_STRESS: {
                "memory_mib": 512,
            },
            ChaosExperimentType.DB_CONNECTION_DROP: {
                "drop_pct": 30,
                "duration_seconds": duration_seconds,
            },
        }

        return ChaosExperiment(
            name=f"{service}-{experiment_type.value}-{datetime.utcnow().strftime('%Y%m%d-%H%M')}",
            experiment_type=experiment_type,
            target_service=service,
            target_namespace=namespace,
            duration_seconds=duration_seconds,
            slo_to_monitor=slo_name,
            parameters=type_params.get(experiment_type, {}),
        )

    def evaluate_result(
        self,
        experiment: ChaosExperiment,
        slo: SLO,
        slo_during: float,
        max_error_rate: float,
        observations: list[str],
    ) -> ExperimentReport:
        """
        Evaluate whether the SLO was maintained during the experiment.
        slo_during: measured availability/error-rate fraction during experiment.
        """
        start = datetime.utcnow() - timedelta(seconds=experiment.duration_seconds)
        end = datetime.utcnow()

        # SLO passes if measured value meets or exceeds target
        passed = slo_during >= slo.target
        result = ExperimentResult.PASSED if passed else ExperimentResult.FAILED

        return ExperimentReport(
            experiment=experiment,
            result=result,
            start_time=start,
            end_time=end,
            slo_before=slo.target,
            slo_during=slo_during,
            max_error_rate=max_error_rate,
            observations=observations,
            remediation_triggered=not passed,
        )

    def generate_litmus_manifest(self, experiment: ChaosExperiment) -> dict:
        """Generate a LitmusChaos ChaosEngine manifest for the experiment."""
        if experiment.experiment_type == ChaosExperimentType.POD_FAILURE:
            chaos_kind = "pod-delete"
            env = [
                {"name": "TOTAL_CHAOS_DURATION", "value": str(experiment.duration_seconds)},
                {"name": "CHAOS_INTERVAL", "value": "10"},
                {"name": "FORCE", "value": "false"},
                {"name": "PODS_AFFECTED_PERC",
                 "value": str(experiment.parameters.get("percentage_of_pods_to_kill", 50))},
            ]
        elif experiment.experiment_type == ChaosExperimentType.NETWORK_LATENCY:
            chaos_kind = "pod-network-latency"
            env = [
                {"name": "TOTAL_CHAOS_DURATION", "value": str(experiment.duration_seconds)},
                {"name": "NETWORK_LATENCY", "value": str(experiment.parameters.get("latency_ms", 200))},
                {"name": "JITTER", "value": str(experiment.parameters.get("jitter_ms", 50))},
            ]
        else:
            chaos_kind = experiment.experiment_type.value
            env = [{"name": "TOTAL_CHAOS_DURATION", "value": str(experiment.duration_seconds)}]

        return {
            "apiVersion": "litmuschaos.io/v1alpha1",
            "kind": "ChaosEngine",
            "metadata": {
                "name": experiment.name,
                "namespace": experiment.target_namespace,
            },
            "spec": {
                "appinfo": {
                    "appns": experiment.target_namespace,
                    "applabel": f"app={experiment.target_service}",
                    "appkind": "deployment",
                },
                "chaosServiceAccount": "litmus-admin",
                "experiments": [
                    {
                        "name": chaos_kind,
                        "spec": {
                            "components": {
                                "env": env,
                            }
                        },
                    }
                ],
            },
        }


class PostmortemGenerator:
    """Generates structured post-incident review (PIR) documents."""

    def generate(
        self,
        incident_id: str,
        title: str,
        severity: str,
        detected_at: datetime,
        resolved_at: datetime,
        service: str,
        impact: str,
        root_cause: str,
        timeline: list[dict],
        commander: str,
        slo_impact: Optional[dict] = None,
    ) -> dict:
        """Generate a structured postmortem dict."""
        duration_mins = (resolved_at - detected_at).total_seconds() / 60

        return {
            "incident": {
                "id": incident_id,
                "title": title,
                "severity": severity,
                "detected_at": detected_at.isoformat() + "Z",
                "resolved_at": resolved_at.isoformat() + "Z",
                "duration_minutes": round(duration_mins, 1),
                "service": service,
                "commander": commander,
            },
            "impact": impact,
            "root_cause": root_cause,
            "slo_impact": slo_impact or {"error_budget_consumed_minutes": round(duration_mins, 1)},
            "timeline": timeline,
            "contributing_factors": [],
            "action_items": [
                {
                    "id": "AI-001",
                    "title": "Improve detection — reduce time-to-detect",
                    "owner": commander,
                    "due_days": 7,
                    "priority": "high",
                },
                {
                    "id": "AI-002",
                    "title": "Automate runbook for this failure mode",
                    "owner": "platform-engineering",
                    "due_days": 14,
                    "priority": "medium",
                },
                {
                    "id": "AI-003",
                    "title": "Add chaos experiment to validate fix",
                    "owner": "platform-engineering",
                    "due_days": 21,
                    "priority": "low",
                },
            ],
            "lessons_learned": {
                "what_went_well": [],
                "what_could_improve": [],
            },
        }

    def severity_response_matrix(self) -> dict:
        """Return severity-to-response-SLA mapping."""
        return {
            "sev1": {
                "ack_sla_minutes": 5,
                "update_interval_minutes": 15,
                "requires_postmortem": True,
                "escalation_path": ["on-call", "team-lead", "vp-eng"],
            },
            "sev2": {
                "ack_sla_minutes": 15,
                "update_interval_minutes": 30,
                "requires_postmortem": True,
                "escalation_path": ["on-call", "team-lead"],
            },
            "sev3": {
                "ack_sla_minutes": 60,
                "update_interval_minutes": None,
                "requires_postmortem": False,
                "escalation_path": ["on-call"],
            },
        }


def create_distrokid_slos() -> list[SLO]:
    """Define production SLOs for DistroKid platform services."""
    return [
        SLO("distrokid-api-availability",  "distrokid-api",    SLOType.AVAILABILITY, 0.999,  30),
        SLO("distrokid-api-latency",        "distrokid-api",    SLOType.LATENCY,      0.995,  30),
        SLO("distrokid-ingest-error-rate",  "music-ingest",     SLOType.ERROR_RATE,   0.9999, 30),
        SLO("distrokid-delivery-success",   "music-delivery",   SLOType.AVAILABILITY, 0.9995, 30),
        SLO("distrokid-payments-avail",     "payments-service", SLOType.AVAILABILITY, 0.9999, 30),
    ]
