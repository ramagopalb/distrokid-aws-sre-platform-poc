"""
Internal Developer Portal — DistroKid SRE Platform POC.

Self-service environment provisioning, service catalogue, automated
runbook execution, and developer workflow automation for AWS EKS platform.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta
from typing import Optional


class EnvironmentType(Enum):
    PRODUCTION  = "production"
    STAGING     = "staging"
    PREVIEW     = "preview"     # ephemeral per-PR
    DEVELOPMENT = "development"


class ProvisioningStatus(Enum):
    PENDING    = "pending"
    IN_PROGRESS = "in_progress"
    READY      = "ready"
    FAILED     = "failed"
    DELETING   = "deleting"
    DELETED    = "deleted"


class ServiceTier(Enum):
    CRITICAL  = "critical"   # payments, auth — highest SLO
    STANDARD  = "standard"   # most services
    BATCH     = "batch"      # non-real-time


@dataclass
class ServiceTemplate:
    name: str
    tier: ServiceTier
    default_replicas: int
    resource_cpu_request: str
    resource_cpu_limit: str
    resource_mem_request: str
    resource_mem_limit: str
    hpa_min_replicas: int
    hpa_max_replicas: int
    hpa_cpu_target_pct: int = 70
    enable_pdb: bool = True


@dataclass
class EnvironmentRequest:
    service: str
    team: str
    environment_type: EnvironmentType
    requester: str
    pr_number: Optional[int] = None   # for preview envs
    ttl_hours: Optional[int] = None   # None = permanent
    custom_overrides: dict = field(default_factory=dict)


@dataclass
class ProvisionedEnvironment:
    env_id: str
    service: str
    team: str
    environment_type: EnvironmentType
    namespace: str
    status: ProvisioningStatus
    created_at: datetime
    created_by: str
    expires_at: Optional[datetime] = None
    endpoint: str = ""
    cost_estimate_monthly_usd: float = 0.0


@dataclass
class RunbookStep:
    step_id: str
    name: str
    command: str
    expected_outcome: str
    timeout_seconds: int = 60
    rollback_command: str = ""


@dataclass
class AutomatedRunbook:
    name: str
    trigger: str
    steps: list[RunbookStep]
    estimated_duration_seconds: int
    safe_to_auto_execute: bool = False
    requires_approval: bool = True


class ServiceCatalogue:
    """
    Registry of service templates defining deployment standards
    for the DistroKid engineering platform.
    """

    _templates: dict[str, ServiceTemplate] = {}

    def register(self, template: ServiceTemplate) -> None:
        self._templates[template.name] = template

    def get(self, service_name: str) -> Optional[ServiceTemplate]:
        return self._templates.get(service_name)

    def list_services(self) -> list[str]:
        return list(self._templates.keys())

    def default_templates(self) -> list[ServiceTemplate]:
        return [
            ServiceTemplate(
                name="api-service",
                tier=ServiceTier.STANDARD,
                default_replicas=3,
                resource_cpu_request="200m",
                resource_cpu_limit="1000m",
                resource_mem_request="256Mi",
                resource_mem_limit="512Mi",
                hpa_min_replicas=3,
                hpa_max_replicas=20,
                hpa_cpu_target_pct=70,
            ),
            ServiceTemplate(
                name="payments-service",
                tier=ServiceTier.CRITICAL,
                default_replicas=5,
                resource_cpu_request="500m",
                resource_cpu_limit="2000m",
                resource_mem_request="512Mi",
                resource_mem_limit="1Gi",
                hpa_min_replicas=5,
                hpa_max_replicas=30,
                hpa_cpu_target_pct=60,
                enable_pdb=True,
            ),
            ServiceTemplate(
                name="batch-worker",
                tier=ServiceTier.BATCH,
                default_replicas=1,
                resource_cpu_request="100m",
                resource_cpu_limit="4000m",
                resource_mem_request="128Mi",
                resource_mem_limit="2Gi",
                hpa_min_replicas=1,
                hpa_max_replicas=50,
                hpa_cpu_target_pct=80,
                enable_pdb=False,
            ),
        ]

    def populate_defaults(self) -> None:
        for template in self.default_templates():
            self.register(template)


class EnvironmentProvisioner:
    """Generates Kubernetes manifests for self-service environment provisioning."""

    def generate_namespace_manifest(
        self, env: ProvisionedEnvironment, team: str
    ) -> dict:
        labels = {
            "team": team,
            "environment": env.environment_type.value,
            "managed-by": "developer-portal",
        }
        if env.expires_at:
            labels["ttl-expires"] = env.expires_at.strftime("%Y-%m-%d")

        return {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": env.namespace,
                "labels": labels,
                "annotations": {
                    "team/owner": team,
                    "team/requester": env.created_by,
                    "portal/env-id": env.env_id,
                },
            },
        }

    def generate_deployment_manifest(
        self, template: ServiceTemplate, namespace: str, image_tag: str = "latest"
    ) -> dict:
        containers = [{
            "name": template.name,
            "image": f"registry.distrokid.internal/{template.name}:{image_tag}",
            "resources": {
                "requests": {
                    "cpu": template.resource_cpu_request,
                    "memory": template.resource_mem_request,
                },
                "limits": {
                    "cpu": template.resource_cpu_limit,
                    "memory": template.resource_mem_limit,
                },
            },
            "readinessProbe": {
                "httpGet": {"path": "/health", "port": 8080},
                "initialDelaySeconds": 10,
                "periodSeconds": 5,
            },
            "livenessProbe": {
                "httpGet": {"path": "/health", "port": 8080},
                "initialDelaySeconds": 30,
                "periodSeconds": 10,
            },
            "securityContext": {
                "runAsNonRoot": True,
                "readOnlyRootFilesystem": True,
                "allowPrivilegeEscalation": False,
            },
        }]

        return {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": template.name,
                "namespace": namespace,
                "labels": {"app": template.name},
            },
            "spec": {
                "replicas": template.default_replicas,
                "selector": {"matchLabels": {"app": template.name}},
                "template": {
                    "metadata": {"labels": {"app": template.name}},
                    "spec": {
                        "containers": containers,
                        "automountServiceAccountToken": False,
                        "securityContext": {"runAsNonRoot": True},
                    },
                },
                "strategy": {
                    "type": "RollingUpdate",
                    "rollingUpdate": {"maxUnavailable": 1, "maxSurge": 1},
                },
            },
        }

    def generate_hpa_manifest(
        self, template: ServiceTemplate, namespace: str
    ) -> dict:
        return {
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": f"{template.name}-hpa", "namespace": namespace},
            "spec": {
                "scaleTargetRef": {
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "name": template.name,
                },
                "minReplicas": template.hpa_min_replicas,
                "maxReplicas": template.hpa_max_replicas,
                "metrics": [
                    {
                        "type": "Resource",
                        "resource": {
                            "name": "cpu",
                            "target": {
                                "type": "Utilization",
                                "averageUtilization": template.hpa_cpu_target_pct,
                            },
                        },
                    }
                ],
            },
        }

    def generate_pdb_manifest(
        self, template: ServiceTemplate, namespace: str
    ) -> Optional[dict]:
        if not template.enable_pdb:
            return None
        return {
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {"name": f"{template.name}-pdb", "namespace": namespace},
            "spec": {
                "minAvailable": max(1, template.default_replicas - 1),
                "selector": {"matchLabels": {"app": template.name}},
            },
        }

    def provision(
        self,
        request: EnvironmentRequest,
        template: ServiceTemplate,
    ) -> tuple[ProvisionedEnvironment, list[dict]]:
        """
        Generate all Kubernetes manifests for a new environment.
        Returns (ProvisionedEnvironment, list_of_manifests).
        """
        env_id = f"{request.service}-{request.environment_type.value}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
        namespace = f"{request.team}-{request.environment_type.value}"
        if request.pr_number:
            namespace = f"{request.team}-pr-{request.pr_number}"

        expires_at = None
        if request.ttl_hours:
            expires_at = datetime.utcnow() + timedelta(hours=request.ttl_hours)

        env = ProvisionedEnvironment(
            env_id=env_id,
            service=request.service,
            team=request.team,
            environment_type=request.environment_type,
            namespace=namespace,
            status=ProvisioningStatus.IN_PROGRESS,
            created_at=datetime.utcnow(),
            created_by=request.requester,
            expires_at=expires_at,
            endpoint=f"https://{request.service}.{namespace}.distrokid.internal",
        )

        manifests = [
            self.generate_namespace_manifest(env, request.team),
            self.generate_deployment_manifest(template, namespace),
            self.generate_hpa_manifest(template, namespace),
        ]
        pdb = self.generate_pdb_manifest(template, namespace)
        if pdb:
            manifests.append(pdb)

        return env, manifests


class RunbookLibrary:
    """Library of automated runbooks for common operational tasks."""

    def pod_oom_kill_runbook(self) -> AutomatedRunbook:
        return AutomatedRunbook(
            name="pod-oom-kill-recovery",
            trigger="OOMKilled container status detected",
            safe_to_auto_execute=False,
            requires_approval=True,
            estimated_duration_seconds=120,
            steps=[
                RunbookStep(
                    "1", "Identify OOMKilled pods",
                    "kubectl get pods -A --field-selector=status.phase=Failed | grep OOMKilled",
                    "List of affected pods with namespace and name",
                ),
                RunbookStep(
                    "2", "Capture current memory limits",
                    "kubectl describe pod <POD> -n <NS> | grep -A5 Limits",
                    "Current CPU/memory limits displayed",
                ),
                RunbookStep(
                    "3", "Patch memory limit (2x current)",
                    "kubectl patch deployment <DEPLOY> -n <NS> --patch '{\"spec\":{\"template\":{\"spec\":{\"containers\":[{\"name\":\"<NAME>\",\"resources\":{\"limits\":{\"memory\":\"<2X_LIMIT>\"}}}]}}}}'",
                    "Deployment patched, new rollout triggered",
                    rollback_command="kubectl rollout undo deployment/<DEPLOY> -n <NS>",
                ),
                RunbookStep(
                    "4", "Verify rollout completes",
                    "kubectl rollout status deployment/<DEPLOY> -n <NS>",
                    "Rollout complete with 0 OOMKilled restarts",
                ),
            ],
        )

    def deployment_rollback_runbook(self) -> AutomatedRunbook:
        return AutomatedRunbook(
            name="deployment-rollback",
            trigger="Error rate > 5% within 5 minutes of deployment",
            safe_to_auto_execute=True,
            requires_approval=False,
            estimated_duration_seconds=60,
            steps=[
                RunbookStep(
                    "1", "Confirm correlated deployment",
                    "kubectl rollout history deployment/<DEPLOY> -n <NS>",
                    "Recent rollout visible in history",
                ),
                RunbookStep(
                    "2", "Execute rollback",
                    "kubectl rollout undo deployment/<DEPLOY> -n <NS>",
                    "Rollback initiated",
                ),
                RunbookStep(
                    "3", "Monitor error rate",
                    "kubectl rollout status deployment/<DEPLOY> -n <NS>",
                    "Rollout complete, error rate returning to baseline",
                ),
            ],
        )

    def certificate_rotation_runbook(self) -> AutomatedRunbook:
        return AutomatedRunbook(
            name="tls-certificate-rotation",
            trigger="Certificate expiry within 30 days (cert-manager alert)",
            safe_to_auto_execute=True,
            requires_approval=False,
            estimated_duration_seconds=300,
            steps=[
                RunbookStep(
                    "1", "List expiring certificates",
                    "kubectl get certificates -A -o json | python3 -c \"import sys,json; [print(c['metadata']['name']) for c in json.load(sys.stdin)['items'] if not c['status'].get('ready')]\"",
                    "List of certificates needing renewal",
                ),
                RunbookStep(
                    "2", "Trigger cert-manager renewal",
                    "kubectl annotate certificate <CERT_NAME> -n <NS> cert-manager.io/issue-temporary-certificate=true",
                    "cert-manager begins renewal process",
                ),
                RunbookStep(
                    "3", "Verify renewed certificate",
                    "kubectl get certificate <CERT_NAME> -n <NS> -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}'",
                    "Certificate status shows 'True'",
                ),
            ],
        )

    def all_runbooks(self) -> list[AutomatedRunbook]:
        return [
            self.pod_oom_kill_runbook(),
            self.deployment_rollback_runbook(),
            self.certificate_rotation_runbook(),
        ]


class DeveloperPortalAPI:
    """
    Simulates the API surface of the internal developer portal.
    Orchestrates service catalogue, environment provisioning, and runbooks.
    """

    def __init__(self):
        self._catalogue = ServiceCatalogue()
        self._catalogue.populate_defaults()
        self._provisioner = EnvironmentProvisioner()
        self._runbooks = RunbookLibrary()
        self._environments: list[ProvisionedEnvironment] = []

    def list_service_templates(self) -> list[str]:
        return self._catalogue.list_services()

    def create_preview_environment(
        self, service: str, team: str, pr_number: int, requester: str
    ) -> tuple[ProvisionedEnvironment, list[dict]]:
        """Create an ephemeral preview environment for a PR."""
        template = self._catalogue.get(service) or self._catalogue.default_templates()[0]
        request = EnvironmentRequest(
            service=service,
            team=team,
            environment_type=EnvironmentType.PREVIEW,
            requester=requester,
            pr_number=pr_number,
            ttl_hours=48,
        )
        env, manifests = self._provisioner.provision(request, template)
        self._environments.append(env)
        return env, manifests

    def get_runbook(self, name: str) -> Optional[AutomatedRunbook]:
        for rb in self._runbooks.all_runbooks():
            if rb.name == name:
                return rb
        return None

    def list_runbooks(self) -> list[str]:
        return [rb.name for rb in self._runbooks.all_runbooks()]

    def active_environments(self) -> list[ProvisionedEnvironment]:
        return [e for e in self._environments if e.status != ProvisioningStatus.DELETED]

    def cleanup_expired_environments(self) -> list[str]:
        """Mark expired environments for deletion. Returns list of deleted env IDs."""
        now = datetime.utcnow()
        deleted = []
        for env in self._environments:
            if env.expires_at and now >= env.expires_at and env.status != ProvisioningStatus.DELETED:
                env.status = ProvisioningStatus.DELETED
                deleted.append(env.env_id)
        return deleted
