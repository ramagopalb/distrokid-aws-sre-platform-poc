"""
AWS Cost Optimisation Engine — DistroKid SRE Platform POC.

EC2 rightsizing analysis, Spot Instance strategy, reserved instance
recommendations, tagging enforcement, and cost anomaly detection.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta
from typing import Optional


class RightsizeAction(Enum):
    DOWNSIZE   = "downsize"
    UPSIZE     = "upsize"
    NO_CHANGE  = "no_change"
    TERMINATE  = "terminate"   # chronically idle


class PurchasingModel(Enum):
    ON_DEMAND        = "on_demand"
    SPOT             = "spot"
    RESERVED_1Y      = "reserved_1y"
    RESERVED_3Y      = "reserved_3y"
    SAVINGS_PLAN_1Y  = "savings_plan_1y"
    SAVINGS_PLAN_3Y  = "savings_plan_3y"


@dataclass
class EC2Instance:
    instance_id: str
    instance_type: str
    vcpus: int
    memory_gib: float
    avg_cpu_pct: float
    avg_mem_pct: float
    on_demand_hourly_usd: float
    region: str = "eu-west-2"
    tags: dict[str, str] = field(default_factory=dict)
    running_hours_per_month: float = 730.0


@dataclass
class RightsizeRecommendation:
    instance_id: str
    current_type: str
    recommended_type: str
    action: RightsizeAction
    current_monthly_cost_usd: float
    recommended_monthly_cost_usd: float
    monthly_saving_usd: float
    utilisation_avg_cpu_pct: float
    utilisation_avg_mem_pct: float
    confidence: str   # "high", "medium", "low"
    reasoning: str


@dataclass
class SpotRecommendation:
    instance_id: str
    current_type: str
    on_demand_hourly_usd: float
    spot_hourly_usd: float
    monthly_saving_usd: float
    interruption_frequency: str   # "low", "medium", "high"
    suitable_workload_types: list[str]
    risk_note: str = ""


@dataclass
class TaggingViolation:
    resource_id: str
    resource_type: str
    missing_tags: list[str]
    severity: str   # "critical", "warning"


@dataclass
class CostAnomaly:
    service: str
    detected_at: datetime
    baseline_daily_usd: float
    actual_daily_usd: float
    overage_usd: float
    overage_pct: float
    likely_cause: str
    recommended_action: str


# Instance family sizing tiers (ordered from smallest to largest within each family)
INSTANCE_TIERS: dict[str, list[str]] = {
    "m5":  ["m5.large", "m5.xlarge", "m5.2xlarge", "m5.4xlarge", "m5.8xlarge"],
    "m6i": ["m6i.large", "m6i.xlarge", "m6i.2xlarge", "m6i.4xlarge"],
    "c5":  ["c5.large", "c5.xlarge", "c5.2xlarge", "c5.4xlarge"],
    "r5":  ["r5.large", "r5.xlarge", "r5.2xlarge", "r5.4xlarge"],
}

# Approximate on-demand hourly prices (USD, eu-west-2)
INSTANCE_PRICES: dict[str, float] = {
    "m5.large": 0.107, "m5.xlarge": 0.214, "m5.2xlarge": 0.428, "m5.4xlarge": 0.856,
    "m6i.large": 0.107, "m6i.xlarge": 0.214, "m6i.2xlarge": 0.428,
    "c5.large": 0.096, "c5.xlarge": 0.192, "c5.2xlarge": 0.384,
    "r5.large": 0.140, "r5.xlarge": 0.280, "r5.2xlarge": 0.560,
}

# Approximate Spot discount rates (fraction of on-demand price)
SPOT_DISCOUNT: dict[str, float] = {
    "m5.large": 0.35, "m5.xlarge": 0.32, "m5.2xlarge": 0.30,
    "c5.large": 0.37, "c5.xlarge": 0.35,
    "r5.large": 0.38, "r5.xlarge": 0.36,
}


class EC2RightsizingAnalyser:
    """Analyses EC2 utilisation and recommends rightsizing actions."""

    LOW_CPU_THRESHOLD  = 20.0   # avg CPU < 20% → underutilised
    HIGH_CPU_THRESHOLD = 80.0   # avg CPU > 80% → overutilised
    IDLE_THRESHOLD     = 5.0    # avg CPU < 5%  → potentially terminate
    LOW_MEM_THRESHOLD  = 30.0
    HIGH_MEM_THRESHOLD = 85.0

    def _family(self, instance_type: str) -> Optional[str]:
        for family in INSTANCE_TIERS:
            if instance_type.startswith(family):
                return family
        return None

    def _next_smaller(self, instance_type: str) -> Optional[str]:
        family = self._family(instance_type)
        if not family:
            return None
        tier = INSTANCE_TIERS[family]
        idx = tier.index(instance_type) if instance_type in tier else -1
        if idx > 0:
            return tier[idx - 1]
        return None

    def _next_larger(self, instance_type: str) -> Optional[str]:
        family = self._family(instance_type)
        if not family:
            return None
        tier = INSTANCE_TIERS[family]
        idx = tier.index(instance_type) if instance_type in tier else -1
        if idx >= 0 and idx < len(tier) - 1:
            return tier[idx + 1]
        return None

    def analyse(self, instance: EC2Instance) -> RightsizeRecommendation:
        current_monthly = instance.on_demand_hourly_usd * instance.running_hours_per_month
        recommended_type = instance.instance_type
        action = RightsizeAction.NO_CHANGE
        reasoning = "Utilisation within acceptable range."

        if instance.avg_cpu_pct < self.IDLE_THRESHOLD and instance.avg_mem_pct < self.LOW_MEM_THRESHOLD:
            action = RightsizeAction.TERMINATE
            recommended_type = instance.instance_type
            reasoning = (
                f"Instance is nearly idle (CPU: {instance.avg_cpu_pct:.1f}%, "
                f"Mem: {instance.avg_mem_pct:.1f}%). Candidate for termination."
            )
        elif instance.avg_cpu_pct < self.LOW_CPU_THRESHOLD and instance.avg_mem_pct < self.LOW_MEM_THRESHOLD:
            smaller = self._next_smaller(instance.instance_type)
            if smaller:
                recommended_type = smaller
                action = RightsizeAction.DOWNSIZE
                reasoning = (
                    f"Underutilised (CPU: {instance.avg_cpu_pct:.1f}%, "
                    f"Mem: {instance.avg_mem_pct:.1f}%). Downsize to {smaller}."
                )
        elif instance.avg_cpu_pct > self.HIGH_CPU_THRESHOLD or instance.avg_mem_pct > self.HIGH_MEM_THRESHOLD:
            larger = self._next_larger(instance.instance_type)
            if larger:
                recommended_type = larger
                action = RightsizeAction.UPSIZE
                reasoning = (
                    f"Overutilised (CPU: {instance.avg_cpu_pct:.1f}%, "
                    f"Mem: {instance.avg_mem_pct:.1f}%). Upsize to {larger}."
                )

        recommended_hourly = INSTANCE_PRICES.get(recommended_type, instance.on_demand_hourly_usd)
        recommended_monthly = recommended_hourly * instance.running_hours_per_month
        saving = current_monthly - recommended_monthly

        confidence = "high" if abs(instance.avg_cpu_pct - 50) > 30 else "medium"

        return RightsizeRecommendation(
            instance_id=instance.instance_id,
            current_type=instance.instance_type,
            recommended_type=recommended_type,
            action=action,
            current_monthly_cost_usd=round(current_monthly, 2),
            recommended_monthly_cost_usd=round(recommended_monthly, 2),
            monthly_saving_usd=round(saving, 2),
            utilisation_avg_cpu_pct=instance.avg_cpu_pct,
            utilisation_avg_mem_pct=instance.avg_mem_pct,
            confidence=confidence,
            reasoning=reasoning,
        )

    def analyse_fleet(self, instances: list[EC2Instance]) -> list[RightsizeRecommendation]:
        return [self.analyse(i) for i in instances]

    def total_savings(self, recommendations: list[RightsizeRecommendation]) -> float:
        return sum(r.monthly_saving_usd for r in recommendations if r.action != RightsizeAction.NO_CHANGE)


class SpotStrategyAdvisor:
    """Recommends Spot Instance conversion for eligible workloads."""

    SPOT_ELIGIBLE_WORKLOADS = [
        "batch-processing",
        "ci-cd-runners",
        "development-environments",
        "stateless-api-workers",
        "machine-learning-training",
    ]

    def is_spot_eligible(self, instance: EC2Instance, workload_type: str) -> bool:
        """Determine if a workload can tolerate Spot interruptions."""
        return (
            workload_type in self.SPOT_ELIGIBLE_WORKLOADS
            and instance.avg_cpu_pct < 70.0  # Spot works best for bursty not sustained
        )

    def recommend(self, instance: EC2Instance, workload_type: str) -> Optional[SpotRecommendation]:
        if not self.is_spot_eligible(instance, workload_type):
            return None

        spot_discount = SPOT_DISCOUNT.get(instance.instance_type, 0.35)
        spot_hourly = instance.on_demand_hourly_usd * spot_discount
        monthly_saving = (instance.on_demand_hourly_usd - spot_hourly) * instance.running_hours_per_month

        # Estimate interruption frequency (simplified heuristic)
        if spot_discount < 0.33:
            interruption_freq = "low"
        elif spot_discount < 0.38:
            interruption_freq = "medium"
        else:
            interruption_freq = "high"

        return SpotRecommendation(
            instance_id=instance.instance_id,
            current_type=instance.instance_type,
            on_demand_hourly_usd=instance.on_demand_hourly_usd,
            spot_hourly_usd=round(spot_hourly, 4),
            monthly_saving_usd=round(monthly_saving, 2),
            interruption_frequency=interruption_freq,
            suitable_workload_types=self.SPOT_ELIGIBLE_WORKLOADS,
            risk_note="Ensure workloads handle SIGTERM gracefully and can resume from checkpoints.",
        )


class TaggingEnforcer:
    """Detects AWS resources missing required cost allocation tags."""

    REQUIRED_TAGS = ["Environment", "Team", "CostCentre", "Project", "ManagedBy"]
    COST_CRITICAL_RESOURCES = ["ec2_instance", "rds_instance", "eks_node_group", "s3_bucket"]

    def check_resource(self, resource_id: str, resource_type: str, tags: dict[str, str]) -> Optional[TaggingViolation]:
        missing = [t for t in self.REQUIRED_TAGS if t not in tags]
        if not missing:
            return None

        severity = "critical" if resource_type in self.COST_CRITICAL_RESOURCES else "warning"
        return TaggingViolation(
            resource_id=resource_id,
            resource_type=resource_type,
            missing_tags=missing,
            severity=severity,
        )

    def check_fleet(self, resources: list[dict]) -> list[TaggingViolation]:
        violations = []
        for r in resources:
            v = self.check_resource(
                r.get("id", ""),
                r.get("type", ""),
                r.get("tags", {}),
            )
            if v:
                violations.append(v)
        return violations

    def compliance_rate(self, resources: list[dict]) -> float:
        """Return fraction of resources that are fully tagged (0.0 to 1.0)."""
        if not resources:
            return 1.0
        violations = self.check_fleet(resources)
        return (len(resources) - len(violations)) / len(resources)


class CostAnomalyDetector:
    """Detects unexpected cost spikes across AWS service categories."""

    # Anomaly threshold: alert if daily spend exceeds baseline by this fraction
    SPIKE_THRESHOLD = 0.30  # 30% above baseline

    def detect(
        self,
        service: str,
        baseline_daily_usd: float,
        actual_daily_usd: float,
    ) -> Optional[CostAnomaly]:
        """Return a CostAnomaly if actual spend exceeds baseline by SPIKE_THRESHOLD."""
        if baseline_daily_usd <= 0:
            return None

        overage_pct = (actual_daily_usd - baseline_daily_usd) / baseline_daily_usd

        if overage_pct <= self.SPIKE_THRESHOLD:
            return None

        likely_cause, action = self._classify(service, overage_pct)

        return CostAnomaly(
            service=service,
            detected_at=datetime.utcnow(),
            baseline_daily_usd=round(baseline_daily_usd, 2),
            actual_daily_usd=round(actual_daily_usd, 2),
            overage_usd=round(actual_daily_usd - baseline_daily_usd, 2),
            overage_pct=round(overage_pct * 100, 1),
            likely_cause=likely_cause,
            recommended_action=action,
        )

    def _classify(self, service: str, overage_pct: float) -> tuple[str, str]:
        causes = {
            "EC2": (
                "Autoscaling event or runaway instance",
                "Check ASG scaling activity and terminate idle instances",
            ),
            "RDS": (
                "Multi-AZ failover or storage growth spike",
                "Review storage utilisation and I/O patterns",
            ),
            "S3": (
                "Data transfer out spike or new large object uploads",
                "Check S3 access logs and lifecycle policies",
            ),
            "EKS": (
                "Node group scale-out or large workload deployed",
                "Review node count and recent HPA activity",
            ),
            "CloudWatch": (
                "Log ingestion spike — possible verbose logging regression",
                "Check log group sizes and update retention policies",
            ),
        }
        return causes.get(service, ("Unexpected spend spike", "Review AWS Cost Explorer for detailed breakdown"))

    def scan_account(self, service_spend: dict[str, dict[str, float]]) -> list[CostAnomaly]:
        """
        Scan multiple services for anomalies.
        service_spend: {"EC2": {"baseline": 100.0, "actual": 145.0}, ...}
        """
        anomalies = []
        for service, spend in service_spend.items():
            anomaly = self.detect(service, spend.get("baseline", 0), spend.get("actual", 0))
            if anomaly:
                anomalies.append(anomaly)
        return anomalies


class CostOptimisationReport:
    """Generates comprehensive cost optimisation reports."""

    def generate(
        self,
        rightsizing: list[RightsizeRecommendation],
        spot: list[SpotRecommendation],
        tagging_violations: list[TaggingViolation],
        anomalies: list[CostAnomaly],
    ) -> dict:
        total_rightsizing_saving = sum(
            r.monthly_saving_usd for r in rightsizing
            if r.action not in (RightsizeAction.NO_CHANGE,)
        )
        total_spot_saving = sum(s.monthly_saving_usd for s in spot)

        return {
            "report_date": datetime.utcnow().strftime("%Y-%m-%d"),
            "summary": {
                "total_monthly_savings_potential_usd": round(
                    total_rightsizing_saving + total_spot_saving, 2
                ),
                "rightsizing_savings_usd": round(total_rightsizing_saving, 2),
                "spot_conversion_savings_usd": round(total_spot_saving, 2),
                "tagging_violations": len(tagging_violations),
                "cost_anomalies": len(anomalies),
            },
            "rightsizing_recommendations": [
                {
                    "instance_id": r.instance_id,
                    "action": r.action.value,
                    "current_type": r.current_type,
                    "recommended_type": r.recommended_type,
                    "monthly_saving_usd": r.monthly_saving_usd,
                    "confidence": r.confidence,
                }
                for r in rightsizing if r.action != RightsizeAction.NO_CHANGE
            ],
            "spot_recommendations": [
                {
                    "instance_id": s.instance_id,
                    "monthly_saving_usd": s.monthly_saving_usd,
                    "interruption_risk": s.interruption_frequency,
                }
                for s in spot
            ],
            "tagging_violations": [
                {
                    "resource_id": v.resource_id,
                    "resource_type": v.resource_type,
                    "missing_tags": v.missing_tags,
                    "severity": v.severity,
                }
                for v in tagging_violations
            ],
            "cost_anomalies": [
                {
                    "service": a.service,
                    "overage_pct": a.overage_pct,
                    "overage_usd": a.overage_usd,
                    "likely_cause": a.likely_cause,
                }
                for a in anomalies
            ],
        }
