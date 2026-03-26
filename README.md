# DistroKid AWS SRE Platform POC

**Senior Systems Operations Engineer** · AWS EKS · Terraform/OpenTofu · AIOps · SLO Engineering · Cost Optimisation

A production-grade SRE platform POC demonstrating end-to-end operations engineering for a music distribution platform at scale. Built for the DistroKid Senior Systems Operations Engineer role.

---

## Architecture Overview

```
distrokid-aws-sre-platform-poc/
├── terraform_infrastructure.py   # Module 1 — Terraform/OpenTofu IaC + OPA policy-as-code
├── aiops_engine.py               # Module 2 — AIOps anomaly detection + intelligent alerting
├── slo_reliability.py            # Module 3 — SLO engineering, chaos experiments, postmortems
├── cost_optimizer.py             # Module 4 — EC2 rightsizing, Spot strategy, cost governance
├── developer_portal.py           # Module 5 — Internal developer portal + self-service envs
└── test_platform.py              # Pytest suite — 120 tests, 100% pass rate
```

---

## Modules

| Module | Description | Key Classes |
|--------|-------------|-------------|
| **terraform_infrastructure** | Modular HCL generation for VPC/EKS/RDS/S3; OPA Rego policies; Checkov validation simulation | `TerraformModuleGenerator`, `CheckovPolicyValidator` |
| **aiops_engine** | Statistical baseline modelling (z-score), anomaly detection (spike/drop/missing), alert suppression, AI-assisted triage | `BaselineModeller`, `AnomalyDetector`, `AlertSuppressor`, `AITriageEngine` |
| **slo_reliability** | SLO error budget tracking, multi-window burn-rate alerts (Google SRE workbook), LitmusChaos manifests, postmortem generation | `SLOManager`, `ChaosEngineer`, `PostmortemGenerator` |
| **cost_optimizer** | EC2 rightsizing (downsize/upsize/terminate), Spot instance strategy, tagging enforcement, cost anomaly detection | `EC2RightsizingAnalyser`, `SpotStrategyAdvisor`, `TaggingEnforcer`, `CostAnomalyDetector` |
| **developer_portal** | Self-service environment provisioning (Namespace/Deployment/HPA/PDB manifests), service catalogue, runbook library | `ServiceCatalogue`, `EnvironmentProvisioner`, `RunbookLibrary`, `DeveloperPortalAPI` |

---

## SLO Definitions

| SLO | Service | Type | Target | Window |
|-----|---------|------|--------|--------|
| distrokid-api-availability | distrokid-api | Availability | 99.9% | 30d |
| distrokid-api-latency | distrokid-api | Latency | 99.5% | 30d |
| distrokid-ingest-error-rate | music-ingest | Error Rate | 99.99% | 30d |
| distrokid-delivery-success | music-delivery | Availability | 99.95% | 30d |
| distrokid-payments-avail | payments-service | Availability | 99.99% | 30d |

---

## Security & Governance

- **OPA Rego policies**: Enforce required cost tags (Environment, Team, CostCentre, Project, ManagedBy); block public S3 ACLs; block 0.0.0.0/0 ingress security groups
- **Checkov validation**: Simulated policy checks across Terraform plans
- **Container security**: `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false` enforced in all generated manifests
- **PodDisruptionBudgets**: Auto-generated for CRITICAL and STANDARD tier services

---

## Key Capabilities Demonstrated

- **Terraform/OpenTofu**: Modular HCL generation (VPC, EKS nodegroup, RDS multi-AZ, S3 with versioning/encryption)
- **AIOps**: Z-score anomaly detection, flapping suppression, maintenance windows, AI symptom-to-root-cause pattern matching
- **SLO Engineering**: Error budget calculation, multi-window burn-rate alerts (1h/6h/1d × 6h/3d/3d), chaos experiment planning
- **Cost Optimisation**: Fleet rightsizing (downsize/upsize/terminate), Spot eligibility analysis, tagging compliance rate, 30% spike anomaly detection
- **Internal Developer Portal**: Ephemeral preview environments (TTL-based), service tier templates (CRITICAL/STANDARD/BATCH), automated runbooks (OOM recovery, rollback, TLS rotation)

---

## Test Results

```
120 passed in 1.49s
```

No external cloud dependencies — all tests run locally against pure-Python implementations.
