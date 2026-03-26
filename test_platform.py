"""
Test suite for DistroKid SRE Platform POC.

Covers: terraform_infrastructure, aiops_engine, slo_reliability,
        cost_optimizer, developer_portal.
All tests use pure Python — no external cloud API calls.
"""
from __future__ import annotations
import pytest
import math
from datetime import datetime, timedelta

from terraform_infrastructure import (
    TerraformModuleGenerator,
    CheckovPolicyValidator,
    RequiredTags,
    VPCConfig,
    EKSConfig,
    EKSNodeGroup,
    RDSConfig,
    S3BucketConfig,
    create_distrokid_infrastructure,
    Environment,
)
from aiops_engine import (
    BaselineModeller,
    AnomalyDetector,
    AlertSuppressor,
    AITriageEngine,
    MetricDataPoint,
    Baseline,
    AnomalyType,
    AlertState,
    Severity,
)
from slo_reliability import (
    SLOManager,
    ChaosEngineer,
    PostmortemGenerator,
    SLO,
    SLOType,
    ChaosExperimentType,
    ExperimentResult,
    create_distrokid_slos,
)
from cost_optimizer import (
    EC2RightsizingAnalyser,
    SpotStrategyAdvisor,
    TaggingEnforcer,
    CostAnomalyDetector,
    CostOptimisationReport,
    EC2Instance,
    RightsizeAction,
)
from developer_portal import (
    DeveloperPortalAPI,
    ServiceCatalogue,
    EnvironmentProvisioner,
    RunbookLibrary,
    EnvironmentRequest,
    EnvironmentType,
    ProvisioningStatus,
    ServiceTier,
)


# ══════════════════════════════════════════════════════════════════════════════
# Terraform Infrastructure Tests
# ══════════════════════════════════════════════════════════════════════════════

def _tags() -> RequiredTags:
    return RequiredTags(
        environment="production", team="platform", cost_centre="PL-001", project="distrokid"
    )


class TestTerraformModuleGenerator:

    def test_vpc_module_contains_cidr(self):
        gen = TerraformModuleGenerator()
        vpc = VPCConfig("dk-vpc", "10.0.0.0/16", ["eu-west-2a"], ["10.0.1.0/24"], ["10.0.101.0/24"])
        hcl = gen.generate_vpc_module(vpc, _tags())
        assert "10.0.0.0/16" in hcl

    def test_vpc_module_includes_eks_subnet_tags(self):
        gen = TerraformModuleGenerator()
        vpc = VPCConfig("dk-vpc", "10.0.0.0/16", ["eu-west-2a"], ["10.0.1.0/24"], ["10.0.101.0/24"])
        hcl = gen.generate_vpc_module(vpc, _tags())
        assert "kubernetes.io/role/internal-elb" in hcl

    def test_vpc_module_has_dns_support(self):
        gen = TerraformModuleGenerator()
        vpc = VPCConfig("dk-vpc", "10.0.0.0/16", ["eu-west-2a"], ["10.0.1.0/24"], ["10.0.101.0/24"])
        hcl = gen.generate_vpc_module(vpc, _tags())
        assert "enable_dns_support   = true" in hcl

    def test_eks_module_private_endpoint_enabled(self):
        gen = TerraformModuleGenerator()
        eks = EKSConfig("dk-eks", "1.29", [], private_endpoint=True, public_endpoint=False)
        hcl = gen.generate_eks_module(eks, _tags())
        assert "cluster_endpoint_private_access = true" in hcl
        assert "cluster_endpoint_public_access  = false" in hcl

    def test_eks_module_has_kms_encryption(self):
        gen = TerraformModuleGenerator()
        eks = EKSConfig("dk-eks", "1.29", [])
        hcl = gen.generate_eks_module(eks, _tags())
        assert "cluster_encryption_config" in hcl

    def test_eks_module_has_irsa_enabled(self):
        gen = TerraformModuleGenerator()
        eks = EKSConfig("dk-eks", "1.29", [])
        hcl = gen.generate_eks_module(eks, _tags())
        assert "enable_irsa = true" in hcl

    def test_eks_module_includes_node_group(self):
        gen = TerraformModuleGenerator()
        ng = EKSNodeGroup("general", ["m5.xlarge"], 2, 10, 3)
        eks = EKSConfig("dk-eks", "1.29", [ng])
        hcl = gen.generate_eks_module(eks, _tags())
        assert "general" in hcl
        assert "m5.xlarge" in hcl

    def test_rds_module_has_multi_az(self):
        gen = TerraformModuleGenerator()
        rds = RDSConfig("dk-db", "postgres", "15.4", "db.r6g.xlarge", 100, multi_az=True)
        hcl = gen.generate_rds_module(rds, _tags())
        assert "multi_az               = true" in hcl

    def test_rds_module_has_deletion_protection(self):
        gen = TerraformModuleGenerator()
        rds = RDSConfig("dk-db", "postgres", "15.4", "db.r6g.xlarge", 100)
        hcl = gen.generate_rds_module(rds, _tags())
        assert "deletion_protection    = true" in hcl

    def test_rds_module_has_encryption(self):
        gen = TerraformModuleGenerator()
        rds = RDSConfig("dk-db", "postgres", "15.4", "db.r6g.xlarge", 100)
        hcl = gen.generate_rds_module(rds, _tags())
        assert "storage_encrypted    = true" in hcl

    def test_s3_module_blocks_public_access(self):
        gen = TerraformModuleGenerator()
        s3 = S3BucketConfig("dk-artifacts")
        hcl = gen.generate_s3_module(s3, _tags())
        assert "block_public_acls       = true" in hcl

    def test_s3_module_has_versioning(self):
        gen = TerraformModuleGenerator()
        s3 = S3BucketConfig("dk-artifacts", versioning=True)
        hcl = gen.generate_s3_module(s3, _tags())
        assert "enabled = true" in hcl

    def test_opa_policy_denies_missing_tags(self):
        gen = TerraformModuleGenerator()
        policy = gen.generate_opa_policy()
        assert "required_tags" in policy
        assert "deny" in policy
        assert "CostCentre" in policy

    def test_opa_policy_denies_public_s3(self):
        gen = TerraformModuleGenerator()
        policy = gen.generate_opa_policy()
        assert "block_public_acls" in policy

    def test_create_distrokid_infrastructure_returns_all_files(self):
        files = create_distrokid_infrastructure()
        assert "vpc.tf" in files
        assert "eks.tf" in files
        assert "rds.tf" in files
        assert "s3.tf" in files


class TestCheckovPolicyValidator:

    def test_valid_eks_resource_no_violations(self):
        validator = CheckovPolicyValidator()
        violations = validator.validate_resource(
            "aws_eks_cluster",
            {"encryption_config": True, "endpoint_private_access": True},
        )
        assert len(violations) == 0

    def test_missing_encryption_config_fails(self):
        validator = CheckovPolicyValidator()
        violations = validator.validate_resource(
            "aws_eks_cluster",
            {"endpoint_private_access": True},
        )
        check_ids = {v["check_id"] for v in violations}
        assert "CKV_AWS_58" in check_ids

    def test_report_summary_counts_passed_and_failed(self):
        validator = CheckovPolicyValidator()
        resources = [
            {"type": "aws_eks_cluster", "config": {"encryption_config": True, "endpoint_private_access": True}},
            {"type": "aws_eks_cluster", "config": {}},
        ]
        report = validator.generate_report(resources)
        assert report["summary"]["passed"] == 1
        assert report["summary"]["failed"] > 0


# ══════════════════════════════════════════════════════════════════════════════
# AIOps Engine Tests
# ══════════════════════════════════════════════════════════════════════════════

def _make_data_points(values: list[float]) -> list[MetricDataPoint]:
    base = datetime(2025, 6, 1, 0, 0, 0)
    return [MetricDataPoint(base + timedelta(minutes=i), v) for i, v in enumerate(values)]


class TestBaselineModeller:

    def test_baseline_mean_correct(self):
        modeller = BaselineModeller()
        pts = _make_data_points([10.0, 20.0, 30.0])
        baseline = modeller.compute_baseline("cpu", pts)
        assert baseline.mean == pytest.approx(20.0)

    def test_baseline_std_dev_correct(self):
        modeller = BaselineModeller()
        pts = _make_data_points([10.0, 10.0, 10.0])
        baseline = modeller.compute_baseline("cpu", pts)
        assert baseline.std_dev == pytest.approx(0.0)

    def test_baseline_sample_count(self):
        modeller = BaselineModeller()
        pts = _make_data_points([1.0, 2.0, 3.0, 4.0, 5.0])
        baseline = modeller.compute_baseline("cpu", pts)
        assert baseline.sample_count == 5

    def test_baseline_p95_correct(self):
        modeller = BaselineModeller()
        pts = _make_data_points(list(range(1, 101)))  # 1..100
        baseline = modeller.compute_baseline("cpu", pts)
        assert 93 <= baseline.p95 <= 96

    def test_z_score_zero_for_mean(self):
        modeller = BaselineModeller()
        b = Baseline("cpu", mean=50.0, std_dev=10.0, p50=50.0, p95=70.0, p99=80.0, sample_count=100)
        assert modeller.z_score(50.0, b) == pytest.approx(0.0)

    def test_z_score_positive_for_spike(self):
        modeller = BaselineModeller()
        b = Baseline("cpu", mean=50.0, std_dev=10.0, p50=50.0, p95=70.0, p99=80.0, sample_count=100)
        assert modeller.z_score(80.0, b) == pytest.approx(3.0)

    def test_is_anomalous_true_when_above_threshold(self):
        modeller = BaselineModeller()
        b = Baseline("cpu", mean=50.0, std_dev=10.0, p50=50.0, p95=70.0, p99=80.0, sample_count=100)
        assert modeller.is_anomalous(85.0, b, sigma_threshold=3.0) is True

    def test_is_anomalous_false_when_within_threshold(self):
        modeller = BaselineModeller()
        b = Baseline("cpu", mean=50.0, std_dev=10.0, p50=50.0, p95=70.0, p99=80.0, sample_count=100)
        assert modeller.is_anomalous(52.0, b, sigma_threshold=3.0) is False

    def test_detect_trend_returns_positive_slope(self):
        modeller = BaselineModeller()
        pts = _make_data_points([10.0, 20.0, 30.0, 40.0, 50.0])
        slope = modeller.detect_trend(pts, window_size=5)
        assert slope > 0

    def test_detect_trend_returns_none_when_insufficient_data(self):
        modeller = BaselineModeller()
        pts = _make_data_points([10.0, 20.0])
        slope = modeller.detect_trend(pts, window_size=5)
        assert slope is None


class TestAnomalyDetector:

    def _baseline(self) -> Baseline:
        return Baseline("cpu", mean=50.0, std_dev=10.0, p50=50.0, p95=70.0, p99=80.0, sample_count=100)

    def test_no_anomaly_for_normal_value(self):
        detector = AnomalyDetector()
        result = detector.detect("cpu_usage_percent", 52.0, self._baseline())
        assert result is None

    def test_spike_anomaly_detected(self):
        detector = AnomalyDetector()
        result = detector.detect("cpu_usage_percent", 95.0, self._baseline())
        assert result is not None
        assert result.anomaly_type == AnomalyType.SPIKE

    def test_drop_anomaly_detected(self):
        detector = AnomalyDetector()
        result = detector.detect("cpu_usage_percent", 10.0, self._baseline())
        assert result is not None
        assert result.anomaly_type == AnomalyType.DROP

    def test_critical_severity_at_5sigma(self):
        detector = AnomalyDetector()
        result = detector.detect("cpu_usage_percent", 102.0, self._baseline())  # 5.2 sigma
        assert result is not None
        assert result.severity == Severity.CRITICAL

    def test_warning_severity_at_3sigma(self):
        detector = AnomalyDetector()
        result = detector.detect("cpu_usage_percent", 83.0, self._baseline())  # 3.3 sigma
        assert result is not None
        assert result.severity == Severity.WARNING

    def test_anomaly_has_runbook_suggestion(self):
        detector = AnomalyDetector()
        result = detector.detect("cpu_usage_percent", 95.0, self._baseline())
        assert result is not None
        assert "runbooks/" in result.suggested_runbook

    def test_missing_data_detected(self):
        detector = AnomalyDetector()
        old_ts = datetime.utcnow() - timedelta(minutes=10)
        result = detector.detect_missing_data("cpu_usage_percent", old_ts, expected_interval_seconds=60)
        assert result is not None
        assert result.anomaly_type == AnomalyType.MISSING

    def test_no_missing_data_for_recent_timestamp(self):
        detector = AnomalyDetector()
        recent_ts = datetime.utcnow() - timedelta(seconds=30)
        result = detector.detect_missing_data("cpu_usage_percent", recent_ts, expected_interval_seconds=60)
        assert result is None


class TestAlertSuppressor:

    def test_no_suppression_by_default(self):
        suppressor = AlertSuppressor()
        suppressed, reason = suppressor.should_suppress("cpu-high", "api")
        assert suppressed is False

    def test_suppressed_during_maintenance_window(self):
        suppressor = AlertSuppressor()
        now = datetime.utcnow()
        suppressor.add_maintenance_window(now - timedelta(minutes=30), now + timedelta(minutes=30))
        suppressed, reason = suppressor.should_suppress("cpu-high", "api")
        assert suppressed is True
        assert "maintenance" in reason.lower()

    def test_not_suppressed_outside_maintenance_window(self):
        suppressor = AlertSuppressor()
        past = datetime.utcnow() - timedelta(hours=2)
        suppressor.add_maintenance_window(past - timedelta(hours=1), past)
        suppressed, _ = suppressor.should_suppress("cpu-high", "api")
        assert suppressed is False

    def test_flapping_detection(self):
        suppressor = AlertSuppressor()
        for _ in range(6):
            suppressor.record_firing("cpu-high", "api")
        suppressed, reason = suppressor.should_suppress("cpu-high", "api", flap_threshold=5)
        assert suppressed is True
        assert "Flapping" in reason

    def test_fire_count_increments(self):
        suppressor = AlertSuppressor()
        suppressor.record_firing("cpu-high", "api")
        suppressor.record_firing("cpu-high", "api")
        ctx = suppressor._alert_history["cpu-high"]
        assert ctx.fire_count == 2

    def test_is_in_maintenance_false_when_no_windows(self):
        suppressor = AlertSuppressor()
        assert suppressor.is_in_maintenance() is False


class TestAITriageEngine:

    def _cpu_anomaly(self) -> object:
        from aiops_engine import AnomalyEvent
        return AnomalyEvent(
            metric_name="cpu_usage_percent",
            anomaly_type=AnomalyType.SPIKE,
            severity=Severity.HIGH,
            detected_at=datetime.utcnow(),
            current_value=90.0,
            baseline_mean=50.0,
            deviation_sigma=4.0,
            description="CPU spike",
        )

    def _latency_anomaly(self) -> object:
        from aiops_engine import AnomalyEvent
        return AnomalyEvent(
            metric_name="request_latency_p99_seconds",
            anomaly_type=AnomalyType.SPIKE,
            severity=Severity.WARNING,
            detected_at=datetime.utcnow(),
            current_value=5.0,
            baseline_mean=0.3,
            deviation_sigma=3.2,
            description="Latency spike",
        )

    def test_triage_returns_root_cause_candidates(self):
        engine = AITriageEngine()
        anomalies = [self._cpu_anomaly(), self._latency_anomaly()]
        result = engine.triage(anomalies)
        assert "root_cause_candidates" in result
        assert len(result["root_cause_candidates"]) > 0

    def test_triage_returns_top_recommendation(self):
        engine = AITriageEngine()
        anomalies = [self._cpu_anomaly(), self._latency_anomaly()]
        result = engine.triage(anomalies)
        assert result["top_recommendation"] is not None

    def test_triage_empty_anomalies(self):
        engine = AITriageEngine()
        result = engine.triage([])
        assert result["active_anomaly_count"] == 0
        assert result["top_recommendation"] is None

    def test_triage_candidates_sorted_by_confidence(self):
        engine = AITriageEngine()
        anomalies = [self._cpu_anomaly(), self._latency_anomaly()]
        result = engine.triage(anomalies)
        candidates = result["root_cause_candidates"]
        if len(candidates) > 1:
            assert candidates[0]["confidence"] >= candidates[1]["confidence"]

    def test_incident_summary_contains_service(self):
        engine = AITriageEngine()
        anomalies = [self._cpu_anomaly()]
        summary = engine.generate_incident_summary(anomalies, "distrokid-api")
        assert "distrokid-api" in summary

    def test_incident_summary_no_anomalies(self):
        engine = AITriageEngine()
        summary = engine.generate_incident_summary([], "distrokid-api")
        assert "No active anomalies" in summary


# ══════════════════════════════════════════════════════════════════════════════
# SLO Reliability Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestSLOManager:

    def test_error_budget_seconds_calculated_correctly(self):
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999, window_days=30)
        # 0.1% of 30 days = 43.2 minutes = 2592 seconds
        assert slo.error_budget_seconds == pytest.approx(2592.0, rel=0.01)

    def test_error_budget_minutes_calculated_correctly(self):
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999, window_days=30)
        assert slo.error_budget_minutes == pytest.approx(43.2, rel=0.01)

    def test_error_budget_status_remaining_full_when_zero_consumed(self):
        slos = create_distrokid_slos()
        mgr = SLOManager(slos)
        status = mgr.get_error_budget_status("distrokid-api-availability", consumed_seconds=0)
        assert status.remaining_fraction == pytest.approx(1.0)

    def test_error_budget_status_exhausted_when_over_budget(self):
        slos = create_distrokid_slos()
        mgr = SLOManager(slos)
        # Consume more than budget
        status = mgr.get_error_budget_status("distrokid-api-availability", consumed_seconds=9999)
        assert status.is_exhausted is True

    def test_error_budget_remaining_non_negative(self):
        slos = create_distrokid_slos()
        mgr = SLOManager(slos)
        status = mgr.get_error_budget_status("distrokid-api-availability", consumed_seconds=99999)
        assert status.remaining_seconds >= 0

    def test_burn_rate_alerts_returns_three_levels(self):
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999)
        mgr = SLOManager([slo])
        alerts = mgr.generate_burn_rate_alerts(slo)
        assert len(alerts) == 3

    def test_burn_rate_alerts_severities(self):
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999)
        mgr = SLOManager([slo])
        alerts = mgr.generate_burn_rate_alerts(slo)
        severities = {a.severity for a in alerts}
        assert "critical" in severities
        assert "warning" in severities

    def test_burn_rate_critical_has_highest_threshold(self):
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999)
        mgr = SLOManager([slo])
        alerts = mgr.generate_burn_rate_alerts(slo)
        critical = next(a for a in alerts if a.severity == "critical")
        assert critical.burn_rate_threshold == pytest.approx(14.4)

    def test_dashboard_summary_has_all_slos(self):
        slos = create_distrokid_slos()
        mgr = SLOManager(slos)
        summary = mgr.dashboard_summary()
        assert len(summary) == len(slos)

    def test_burn_rate_above_1_when_burning_fast(self):
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999, window_days=30)
        mgr = SLOManager([slo])
        # Consumed 90% of budget in first 10% of window
        window_start = datetime.utcnow() - timedelta(days=3)  # 10% of 30-day window
        status = mgr.get_error_budget_status(
            "api-avail",
            consumed_seconds=slo.error_budget_seconds * 0.9,
            window_start=window_start,
        )
        assert status.burn_rate > 1.0


class TestChaosEngineer:

    def test_plan_experiment_returns_experiment(self):
        engineer = ChaosEngineer()
        exp = engineer.plan_experiment("api", "default", ChaosExperimentType.POD_FAILURE, "api-avail")
        assert exp.target_service == "api"
        assert exp.experiment_type == ChaosExperimentType.POD_FAILURE

    def test_pod_failure_experiment_has_parameters(self):
        engineer = ChaosEngineer()
        exp = engineer.plan_experiment("api", "default", ChaosExperimentType.POD_FAILURE, "api-avail")
        assert "percentage_of_pods_to_kill" in exp.parameters

    def test_network_latency_experiment_has_latency_param(self):
        engineer = ChaosEngineer()
        exp = engineer.plan_experiment("api", "default", ChaosExperimentType.NETWORK_LATENCY, "api-avail")
        assert "latency_ms" in exp.parameters

    def test_evaluate_result_passed_when_slo_met(self):
        engineer = ChaosEngineer()
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999)
        exp = engineer.plan_experiment("api", "default", ChaosExperimentType.POD_FAILURE, "api-avail")
        report = engineer.evaluate_result(exp, slo, slo_during=0.9995, max_error_rate=0.001, observations=[])
        assert report.result == ExperimentResult.PASSED

    def test_evaluate_result_failed_when_slo_breached(self):
        engineer = ChaosEngineer()
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999)
        exp = engineer.plan_experiment("api", "default", ChaosExperimentType.POD_FAILURE, "api-avail")
        report = engineer.evaluate_result(exp, slo, slo_during=0.98, max_error_rate=0.05, observations=[])
        assert report.result == ExperimentResult.FAILED

    def test_evaluate_result_failed_triggers_remediation_flag(self):
        engineer = ChaosEngineer()
        slo = SLO("api-avail", "api", SLOType.AVAILABILITY, target=0.999)
        exp = engineer.plan_experiment("api", "default", ChaosExperimentType.POD_FAILURE, "api-avail")
        report = engineer.evaluate_result(exp, slo, slo_during=0.98, max_error_rate=0.05, observations=[])
        assert report.remediation_triggered is True

    def test_litmus_manifest_has_correct_kind(self):
        engineer = ChaosEngineer()
        exp = engineer.plan_experiment("api", "default", ChaosExperimentType.POD_FAILURE, "api-avail")
        manifest = engineer.generate_litmus_manifest(exp)
        assert manifest["kind"] == "ChaosEngine"
        assert manifest["apiVersion"] == "litmuschaos.io/v1alpha1"


class TestPostmortemGenerator:

    def test_postmortem_contains_incident_id(self):
        gen = PostmortemGenerator()
        base = datetime(2025, 6, 15, 10, 0, 0)
        pir = gen.generate(
            "INC-001", "Test incident", "sev2", base, base + timedelta(minutes=30),
            "api", "API errors", "Misconfiguration", [], "on-call-1"
        )
        assert pir["incident"]["id"] == "INC-001"

    def test_postmortem_calculates_duration(self):
        gen = PostmortemGenerator()
        base = datetime(2025, 6, 15, 10, 0, 0)
        pir = gen.generate(
            "INC-001", "Test", "sev2", base, base + timedelta(minutes=45),
            "api", "impact", "cause", [], "on-call-1"
        )
        assert pir["incident"]["duration_minutes"] == pytest.approx(45.0)

    def test_postmortem_has_action_items(self):
        gen = PostmortemGenerator()
        base = datetime(2025, 6, 15, 10, 0, 0)
        pir = gen.generate(
            "INC-001", "Test", "sev1", base, base + timedelta(minutes=60),
            "api", "impact", "cause", [], "on-call-1"
        )
        assert len(pir["action_items"]) >= 2

    def test_severity_matrix_has_three_levels(self):
        gen = PostmortemGenerator()
        matrix = gen.severity_response_matrix()
        assert len(matrix) == 3

    def test_sev1_requires_postmortem(self):
        gen = PostmortemGenerator()
        matrix = gen.severity_response_matrix()
        assert matrix["sev1"]["requires_postmortem"] is True

    def test_sev3_does_not_require_postmortem(self):
        gen = PostmortemGenerator()
        matrix = gen.severity_response_matrix()
        assert matrix["sev3"]["requires_postmortem"] is False

    def test_sev1_ack_sla_is_5_minutes(self):
        gen = PostmortemGenerator()
        matrix = gen.severity_response_matrix()
        assert matrix["sev1"]["ack_sla_minutes"] == 5


# ══════════════════════════════════════════════════════════════════════════════
# Cost Optimisation Tests
# ══════════════════════════════════════════════════════════════════════════════

def _underutilised() -> EC2Instance:
    return EC2Instance(
        instance_id="i-under", instance_type="m5.2xlarge",
        vcpus=8, memory_gib=32, avg_cpu_pct=8.0, avg_mem_pct=15.0,
        on_demand_hourly_usd=0.428,
    )

def _overutilised() -> EC2Instance:
    return EC2Instance(
        instance_id="i-over", instance_type="m5.xlarge",
        vcpus=4, memory_gib=16, avg_cpu_pct=92.0, avg_mem_pct=88.0,
        on_demand_hourly_usd=0.214,
    )

def _normal() -> EC2Instance:
    return EC2Instance(
        instance_id="i-normal", instance_type="m5.xlarge",
        vcpus=4, memory_gib=16, avg_cpu_pct=55.0, avg_mem_pct=60.0,
        on_demand_hourly_usd=0.214,
    )


class TestEC2RightsizingAnalyser:

    def test_underutilised_recommends_downsize(self):
        analyser = EC2RightsizingAnalyser()
        rec = analyser.analyse(_underutilised())
        assert rec.action == RightsizeAction.DOWNSIZE

    def test_overutilised_recommends_upsize(self):
        analyser = EC2RightsizingAnalyser()
        rec = analyser.analyse(_overutilised())
        assert rec.action == RightsizeAction.UPSIZE

    def test_normal_recommends_no_change(self):
        analyser = EC2RightsizingAnalyser()
        rec = analyser.analyse(_normal())
        assert rec.action == RightsizeAction.NO_CHANGE

    def test_downsize_generates_positive_saving(self):
        analyser = EC2RightsizingAnalyser()
        rec = analyser.analyse(_underutilised())
        assert rec.monthly_saving_usd > 0

    def test_idle_instance_recommends_terminate(self):
        idle = EC2Instance(
            instance_id="i-idle", instance_type="m5.xlarge",
            vcpus=4, memory_gib=16, avg_cpu_pct=2.0, avg_mem_pct=3.0,
            on_demand_hourly_usd=0.214,
        )
        analyser = EC2RightsizingAnalyser()
        rec = analyser.analyse(idle)
        assert rec.action == RightsizeAction.TERMINATE

    def test_analyse_fleet_returns_all_recommendations(self):
        analyser = EC2RightsizingAnalyser()
        fleet = [_underutilised(), _overutilised(), _normal()]
        recs = analyser.analyse_fleet(fleet)
        assert len(recs) == 3

    def test_total_savings_excludes_no_change(self):
        analyser = EC2RightsizingAnalyser()
        fleet = [_underutilised(), _normal()]
        recs = analyser.analyse_fleet(fleet)
        total = analyser.total_savings(recs)
        # Only underutilised contributes
        assert total > 0


class TestSpotStrategyAdvisor:

    def test_spot_eligible_for_batch_workload(self):
        advisor = SpotStrategyAdvisor()
        instance = EC2Instance(
            "i-batch", "m5.xlarge", 4, 16, 40.0, 30.0, 0.214
        )
        assert advisor.is_spot_eligible(instance, "batch-processing") is True

    def test_spot_not_eligible_for_non_batch(self):
        advisor = SpotStrategyAdvisor()
        instance = EC2Instance("i-prod", "m5.xlarge", 4, 16, 60.0, 50.0, 0.214)
        assert advisor.is_spot_eligible(instance, "payments-gateway") is False

    def test_spot_recommendation_has_positive_saving(self):
        advisor = SpotStrategyAdvisor()
        instance = EC2Instance("i-batch", "m5.xlarge", 4, 16, 40.0, 30.0, 0.214)
        rec = advisor.recommend(instance, "batch-processing")
        assert rec is not None
        assert rec.monthly_saving_usd > 0

    def test_spot_hourly_less_than_on_demand(self):
        advisor = SpotStrategyAdvisor()
        instance = EC2Instance("i-batch", "m5.xlarge", 4, 16, 40.0, 30.0, 0.214)
        rec = advisor.recommend(instance, "batch-processing")
        assert rec is not None
        assert rec.spot_hourly_usd < instance.on_demand_hourly_usd

    def test_no_recommendation_for_ineligible_workload(self):
        advisor = SpotStrategyAdvisor()
        instance = EC2Instance("i-prod", "m5.xlarge", 4, 16, 60.0, 50.0, 0.214)
        rec = advisor.recommend(instance, "stateful-database")
        assert rec is None


class TestTaggingEnforcer:

    def test_fully_tagged_resource_has_no_violation(self):
        enforcer = TaggingEnforcer()
        v = enforcer.check_resource(
            "i-12345", "ec2_instance",
            {"Environment": "prod", "Team": "platform", "CostCentre": "PL-001",
             "Project": "distrokid", "ManagedBy": "terraform"},
        )
        assert v is None

    def test_missing_tags_creates_violation(self):
        enforcer = TaggingEnforcer()
        v = enforcer.check_resource("i-12345", "ec2_instance", {"Environment": "prod"})
        assert v is not None
        assert len(v.missing_tags) > 0

    def test_critical_resource_type_gets_critical_severity(self):
        enforcer = TaggingEnforcer()
        v = enforcer.check_resource("i-12345", "ec2_instance", {})
        assert v is not None
        assert v.severity == "critical"

    def test_compliance_rate_100_for_fully_tagged_fleet(self):
        enforcer = TaggingEnforcer()
        tags = {"Environment": "prod", "Team": "platform", "CostCentre": "PL-001",
                "Project": "distrokid", "ManagedBy": "terraform"}
        resources = [{"id": f"i-{i}", "type": "ec2_instance", "tags": tags} for i in range(5)]
        assert enforcer.compliance_rate(resources) == pytest.approx(1.0)

    def test_compliance_rate_drops_with_violations(self):
        enforcer = TaggingEnforcer()
        resources = [
            {"id": "i-1", "type": "ec2_instance", "tags": {}},
            {"id": "i-2", "type": "ec2_instance", "tags": {}},
        ]
        assert enforcer.compliance_rate(resources) < 1.0


class TestCostAnomalyDetector:

    def test_no_anomaly_within_threshold(self):
        detector = CostAnomalyDetector()
        result = detector.detect("EC2", baseline_daily_usd=100.0, actual_daily_usd=120.0)
        assert result is None  # 20% increase < 30% threshold

    def test_anomaly_detected_above_threshold(self):
        detector = CostAnomalyDetector()
        result = detector.detect("EC2", baseline_daily_usd=100.0, actual_daily_usd=145.0)
        assert result is not None
        assert result.overage_pct == pytest.approx(45.0)

    def test_anomaly_has_likely_cause(self):
        detector = CostAnomalyDetector()
        result = detector.detect("EC2", baseline_daily_usd=100.0, actual_daily_usd=200.0)
        assert result is not None
        assert len(result.likely_cause) > 0

    def test_scan_account_detects_multiple_anomalies(self):
        detector = CostAnomalyDetector()
        spend = {
            "EC2": {"baseline": 100.0, "actual": 200.0},
            "RDS": {"baseline": 50.0, "actual": 51.0},
            "S3": {"baseline": 20.0, "actual": 40.0},
        }
        anomalies = detector.scan_account(spend)
        assert len(anomalies) == 2  # EC2 and S3

    def test_zero_baseline_returns_none(self):
        detector = CostAnomalyDetector()
        result = detector.detect("EC2", baseline_daily_usd=0.0, actual_daily_usd=100.0)
        assert result is None


class TestCostOptimisationReport:

    def test_report_has_summary(self):
        analyser = EC2RightsizingAnalyser()
        spot_advisor = SpotStrategyAdvisor()
        report_gen = CostOptimisationReport()

        recs = analyser.analyse_fleet([_underutilised()])
        spot_recs = [r for r in [spot_advisor.recommend(_underutilised(), "batch-processing")] if r]
        report = report_gen.generate(recs, spot_recs, [], [])
        assert "summary" in report

    def test_report_total_savings_positive(self):
        analyser = EC2RightsizingAnalyser()
        report_gen = CostOptimisationReport()
        recs = analyser.analyse_fleet([_underutilised()])
        report = report_gen.generate(recs, [], [], [])
        assert report["summary"]["total_monthly_savings_potential_usd"] > 0


# ══════════════════════════════════════════════════════════════════════════════
# Developer Portal Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestServiceCatalogue:

    def test_populate_defaults_loads_templates(self):
        cat = ServiceCatalogue()
        cat.populate_defaults()
        assert len(cat.list_services()) >= 3

    def test_get_returns_registered_template(self):
        cat = ServiceCatalogue()
        cat.populate_defaults()
        template = cat.get("api-service")
        assert template is not None
        assert template.name == "api-service"

    def test_payments_service_is_critical_tier(self):
        cat = ServiceCatalogue()
        cat.populate_defaults()
        template = cat.get("payments-service")
        assert template is not None
        assert template.tier == ServiceTier.CRITICAL

    def test_get_unknown_service_returns_none(self):
        cat = ServiceCatalogue()
        cat.populate_defaults()
        assert cat.get("unknown-service") is None


class TestEnvironmentProvisioner:

    def _template(self):
        cat = ServiceCatalogue()
        cat.populate_defaults()
        return cat.get("api-service")

    def test_provision_returns_environment_and_manifests(self):
        provisioner = EnvironmentProvisioner()
        request = EnvironmentRequest("api-service", "team-a", EnvironmentType.PREVIEW, "dev1", pr_number=42, ttl_hours=48)
        env, manifests = provisioner.provision(request, self._template())
        assert env.status == ProvisioningStatus.IN_PROGRESS
        assert len(manifests) >= 3

    def test_preview_env_namespace_includes_pr_number(self):
        provisioner = EnvironmentProvisioner()
        request = EnvironmentRequest("api-service", "team-a", EnvironmentType.PREVIEW, "dev1", pr_number=99)
        env, _ = provisioner.provision(request, self._template())
        assert "pr-99" in env.namespace

    def test_provisioned_env_has_endpoint(self):
        provisioner = EnvironmentProvisioner()
        request = EnvironmentRequest("api-service", "team-a", EnvironmentType.STAGING, "dev1")
        env, _ = provisioner.provision(request, self._template())
        assert "api-service" in env.endpoint

    def test_ttl_sets_expires_at(self):
        provisioner = EnvironmentProvisioner()
        request = EnvironmentRequest("api-service", "team-a", EnvironmentType.PREVIEW, "dev1", ttl_hours=24)
        env, _ = provisioner.provision(request, self._template())
        assert env.expires_at is not None

    def test_no_ttl_leaves_expires_at_none(self):
        provisioner = EnvironmentProvisioner()
        request = EnvironmentRequest("api-service", "team-a", EnvironmentType.STAGING, "dev1")
        env, _ = provisioner.provision(request, self._template())
        assert env.expires_at is None

    def test_deployment_manifest_has_security_context(self):
        provisioner = EnvironmentProvisioner()
        manifest = provisioner.generate_deployment_manifest(self._template(), "test-ns")
        containers = manifest["spec"]["template"]["spec"]["containers"]
        assert containers[0]["securityContext"]["runAsNonRoot"] is True

    def test_deployment_manifest_has_readiness_probe(self):
        provisioner = EnvironmentProvisioner()
        manifest = provisioner.generate_deployment_manifest(self._template(), "test-ns")
        containers = manifest["spec"]["template"]["spec"]["containers"]
        assert "readinessProbe" in containers[0]

    def test_hpa_manifest_has_correct_min_max(self):
        provisioner = EnvironmentProvisioner()
        template = self._template()
        manifest = provisioner.generate_hpa_manifest(template, "test-ns")
        assert manifest["spec"]["minReplicas"] == template.hpa_min_replicas
        assert manifest["spec"]["maxReplicas"] == template.hpa_max_replicas

    def test_pdb_manifest_is_none_for_batch(self):
        provisioner = EnvironmentProvisioner()
        cat = ServiceCatalogue()
        cat.populate_defaults()
        batch = cat.get("batch-worker")
        pdb = provisioner.generate_pdb_manifest(batch, "test-ns")
        assert pdb is None


class TestRunbookLibrary:

    def test_all_runbooks_returns_three(self):
        lib = RunbookLibrary()
        assert len(lib.all_runbooks()) == 3

    def test_pod_oom_runbook_has_four_steps(self):
        lib = RunbookLibrary()
        rb = lib.pod_oom_kill_runbook()
        assert len(rb.steps) == 4

    def test_deployment_rollback_is_auto_executable(self):
        lib = RunbookLibrary()
        rb = lib.deployment_rollback_runbook()
        assert rb.safe_to_auto_execute is True
        assert rb.requires_approval is False

    def test_oom_runbook_requires_approval(self):
        lib = RunbookLibrary()
        rb = lib.pod_oom_kill_runbook()
        assert rb.requires_approval is True

    def test_certificate_rotation_is_auto_executable(self):
        lib = RunbookLibrary()
        rb = lib.certificate_rotation_runbook()
        assert rb.safe_to_auto_execute is True


class TestDeveloperPortalAPI:

    def test_list_service_templates_returns_names(self):
        portal = DeveloperPortalAPI()
        templates = portal.list_service_templates()
        assert len(templates) >= 3

    def test_create_preview_environment_succeeds(self):
        portal = DeveloperPortalAPI()
        env, manifests = portal.create_preview_environment("api-service", "team-a", 42, "dev1")
        assert env.status == ProvisioningStatus.IN_PROGRESS
        assert len(manifests) > 0

    def test_active_environments_includes_new_env(self):
        portal = DeveloperPortalAPI()
        portal.create_preview_environment("api-service", "team-a", 100, "dev1")
        assert len(portal.active_environments()) == 1

    def test_cleanup_expired_environments(self):
        portal = DeveloperPortalAPI()
        env, _ = portal.create_preview_environment("api-service", "team-a", 101, "dev1")
        env.expires_at = datetime.utcnow() - timedelta(hours=1)
        deleted = portal.cleanup_expired_environments()
        assert env.env_id in deleted
        assert len(portal.active_environments()) == 0

    def test_get_runbook_by_name(self):
        portal = DeveloperPortalAPI()
        rb = portal.get_runbook("deployment-rollback")
        assert rb is not None
        assert rb.name == "deployment-rollback"

    def test_list_runbooks_returns_expected_count(self):
        portal = DeveloperPortalAPI()
        assert len(portal.list_runbooks()) == 3
