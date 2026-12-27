from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, FrozenSet, Mapping, Optional, Tuple

from .validation import (
    ValidationError,
    freeze_json_value,
    parse_utc_iso,
    require_finite_float,
    require_rate,
    require_strict_bool,
    require_strict_int,
    sanitize_untrusted_text,
    validate_commit_sha,
    validate_identifier,
    validate_sha256_hex,
)


class Platform(str, Enum):
    ANDROID = "android"
    IOS = "ios"
    FLUTTER = "flutter"
    REACT_NATIVE = "react_native"


class WorkflowSensitivity(str, Enum):
    GENERAL_UI = "general_ui"
    COMMERCE_CHECKOUT = "commerce_checkout"
    REGULATED_CLINICAL = "regulated_clinical"


class RolloutStage(str, Enum):
    INTERNAL_1_PCT = "internal_1_pct"
    BETA_5_PCT = "beta_5_pct"
    REGIONAL_15_PCT = "regional_15_pct"
    STAGED_50_PCT = "staged_50_pct"
    FULL_100_PCT = "full_100_pct"
    PAUSED = "paused"
    PAUSED_PENDING_TIER3 = "paused_pending_tier3"
    RESTRICTED = "restricted"
    HALTED = "halted"


STAGE_EXPOSURE_PCT: Mapping[RolloutStage, float] = MappingProxyType(
    {
        RolloutStage.INTERNAL_1_PCT: 1.0,
        RolloutStage.BETA_5_PCT: 5.0,
        RolloutStage.REGIONAL_15_PCT: 15.0,
        RolloutStage.STAGED_50_PCT: 50.0,
        RolloutStage.FULL_100_PCT: 100.0,
        RolloutStage.PAUSED: 0.0,
        RolloutStage.PAUSED_PENDING_TIER3: 0.0,
        RolloutStage.RESTRICTED: 5.0,
        RolloutStage.HALTED: 0.0,
    }
)

PROGRESSION_ORDER = (
    RolloutStage.INTERNAL_1_PCT,
    RolloutStage.BETA_5_PCT,
    RolloutStage.REGIONAL_15_PCT,
    RolloutStage.STAGED_50_PCT,
    RolloutStage.FULL_100_PCT,
)


class DecisionAction(str, Enum):
    CONTINUE = "continue"
    HOLD = "hold"
    RESTRICT = "restrict"
    HALT = "halt"


class RecoveryTier(str, Enum):
    NONE = "none"
    TIER_1_AUTO = "tier_1_auto"
    TIER_2_AUTO_ACK = "tier_2_auto_ack"
    TIER_3_HUMAN_APPROVAL = "tier_3_human_approval"


class GovernanceRole(str, Enum):
    ENGINEERING = "engineering"
    SECURITY = "security"
    BUSINESS = "business"


class ActionType(str, Enum):
    ADVANCE_COHORT = "advance_cohort"
    HOLD_STAGE_INSUFFICIENT_SAMPLE = "hold_stage_insufficient_sample"
    HOLD_STAGE_SOAK_OR_HYSTERESIS = "hold_stage_soak_or_hysteresis"
    OBSERVE_ONLY_ALERT = "observe_only_alert"
    BLOCK_FLAG_ACTIVATION = "block_flag_activation"
    BLOCK_UNVERIFIED_PROVENANCE = "block_unverified_provenance"
    QUARANTINE_UNATTESTED_TELEMETRY = "quarantine_unattested_telemetry"
    PAUSE_COHORT_EXPANSION = "pause_cohort_expansion"
    DISABLE_FEATURE_FLAG = "disable_feature_flag"
    CASCADE_DISABLE_DEPENDENT_FLAGS = "cascade_disable_dependent_flags"
    REVERT_REMOTE_CONFIG = "revert_remote_config"
    REDIRECT_USER_COHORTS = "redirect_user_cohorts"
    DISABLE_FAULTY_SDK = "disable_faulty_sdk"
    ADJUST_DEPENDENCY_PARAMS = "adjust_dependency_params"
    PAUSE_EXPANSION_PENDING_TIER3_APPROVAL = "pause_expansion_pending_tier3_approval"
    RESTRICT_PAYMENT_OR_CLINICAL_WORKFLOW = "restrict_payment_or_clinical_workflow"
    HALT_ROLLOUT = "halt_rollout"
    ESCALATE_CIRCUIT_BREAKER_TO_HUMAN = "escalate_circuit_breaker_to_human"


class AutonomyMode(str, Enum):
    OBSERVE_ONLY = "observe_only"
    MANUAL_APPROVAL = "manual_approval"
    BOUNDED_AUTONOMOUS = "bounded_autonomous"


class SecuritySeverity(str, Enum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityDomain(str, Enum):
    AUTH = "auth"
    PAYMENT = "payment"
    CLINICAL_PHI = "clinical_phi"
    TRANSPORT = "transport"
    DEPENDENCY = "dependency"
    STORAGE = "storage"
    CRYPTO = "crypto"
    PLATFORM = "platform"
    CODE = "code"
    RESILIENCE = "resilience"
    PRIVACY = "privacy"
    ATTESTATION = "attestation"


class AttestationVerdict(str, Enum):
    UNATTESTED = "unattested"
    BASIC_INTEGRITY = "basic_integrity"
    STRONG_INTEGRITY = "strong_integrity"
    COMPROMISED = "compromised"


@dataclass(frozen=True)
class DeviceSessionEvent:
    """Single-device session observation prior to server-side cohort normalization."""

    release_id: str
    build_version: str
    platform: Platform
    feature_flag: str
    cohort: str
    workflow: WorkflowSensitivity
    os_version: str = "unknown"
    device_tier: str = "standard"
    region: str = "global"
    crashed: bool = False
    latency_ms: float = 200.0
    api_error: bool = False
    auth_failure: bool = False
    transaction_attempted: bool = False
    transaction_failed: bool = False
    abandoned: bool = False
    support_incident: bool = False
    attestation_verdict: AttestationVerdict = AttestationVerdict.STRONG_INTEGRITY

    def __post_init__(self) -> None:
        object.__setattr__(self, "release_id", validate_identifier(self.release_id, "release_id"))
        object.__setattr__(
            self, "build_version", validate_identifier(self.build_version, "build_version")
        )
        if not isinstance(self.platform, Platform):
            raise ValidationError(f"platform must be Platform, got {self.platform!r}")
        object.__setattr__(
            self, "feature_flag", validate_identifier(self.feature_flag, "feature_flag")
        )
        object.__setattr__(self, "cohort", validate_identifier(self.cohort, "cohort"))
        if not isinstance(self.workflow, WorkflowSensitivity):
            raise ValidationError(f"workflow must be WorkflowSensitivity, got {self.workflow!r}")
        object.__setattr__(self, "os_version", validate_identifier(self.os_version, "os_version"))
        object.__setattr__(
            self, "device_tier", validate_identifier(self.device_tier, "device_tier")
        )
        object.__setattr__(self, "region", validate_identifier(self.region, "region"))
        require_strict_bool(self.crashed, "crashed")
        require_finite_float(self.latency_ms, "latency_ms", minimum=0.0)
        require_strict_bool(self.api_error, "api_error")
        require_strict_bool(self.auth_failure, "auth_failure")
        require_strict_bool(self.transaction_attempted, "transaction_attempted")
        require_strict_bool(self.transaction_failed, "transaction_failed")
        require_strict_bool(self.abandoned, "abandoned")
        require_strict_bool(self.support_incident, "support_incident")
        if not isinstance(self.attestation_verdict, AttestationVerdict):
            raise ValidationError(
                f"attestation_verdict must be AttestationVerdict, got {self.attestation_verdict!r}"
            )


@dataclass(frozen=True)
class TelemetrySignal:
    release_id: str
    platform: Platform
    feature_flag: str
    cohort: str
    workflow: WorkflowSensitivity
    active_sessions: int
    crash_rate: float
    p95_latency_ms: float
    api_error_rate: float
    auth_failure_rate: float
    transaction_failure_rate: float
    abandonment_rate: float = 0.0
    support_incident_rate: float = 0.0
    historical_stability: float = 0.95
    fallback_available: bool = True
    build_version: str = "1.0.0"
    os_version: str = "all"
    device_tier: str = "all"
    region: str = "global"
    attested_session_ratio: float = 1.0
    compromised_filtered_count: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "release_id", validate_identifier(self.release_id, "release_id"))
        if not isinstance(self.platform, Platform):
            raise ValidationError(f"platform must be Platform, got {self.platform!r}")
        object.__setattr__(
            self, "feature_flag", validate_identifier(self.feature_flag, "feature_flag")
        )
        object.__setattr__(self, "cohort", validate_identifier(self.cohort, "cohort"))
        if not isinstance(self.workflow, WorkflowSensitivity):
            raise ValidationError(f"workflow must be WorkflowSensitivity, got {self.workflow!r}")
        require_strict_int(self.active_sessions, "active_sessions", minimum=0)
        require_rate(self.crash_rate, "crash_rate")
        require_finite_float(self.p95_latency_ms, "p95_latency_ms", minimum=0.0)
        require_rate(self.api_error_rate, "api_error_rate")
        require_rate(self.auth_failure_rate, "auth_failure_rate")
        require_rate(self.transaction_failure_rate, "transaction_failure_rate")
        require_rate(self.abandonment_rate, "abandonment_rate")
        require_rate(self.support_incident_rate, "support_incident_rate")
        require_rate(self.historical_stability, "historical_stability")
        require_strict_bool(self.fallback_available, "fallback_available")
        object.__setattr__(
            self, "build_version", validate_identifier(self.build_version, "build_version")
        )
        object.__setattr__(self, "os_version", validate_identifier(self.os_version, "os_version"))
        object.__setattr__(
            self, "device_tier", validate_identifier(self.device_tier, "device_tier")
        )
        object.__setattr__(self, "region", validate_identifier(self.region, "region"))
        require_rate(self.attested_session_ratio, "attested_session_ratio")
        require_strict_int(
            self.compromised_filtered_count, "compromised_filtered_count", minimum=0
        )


@dataclass(frozen=True)
class SecurityFinding:
    finding_id: str
    standard: str
    severity: SecuritySeverity
    domain: SecurityDomain
    summary: str
    standard_version: str = "2.1"
    remediation_ticket: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "finding_id", validate_identifier(self.finding_id, "finding_id"))
        object.__setattr__(self, "standard", validate_identifier(self.standard, "standard"))
        if not isinstance(self.severity, SecuritySeverity):
            raise ValidationError(f"severity must be SecuritySeverity, got {self.severity!r}")
        if not isinstance(self.domain, SecurityDomain):
            raise ValidationError(f"domain must be SecurityDomain, got {self.domain!r}")
        object.__setattr__(self, "summary", sanitize_untrusted_text(self.summary, "summary"))
        object.__setattr__(
            self,
            "standard_version",
            validate_identifier(self.standard_version, "standard_version"),
        )
        if self.remediation_ticket is not None:
            object.__setattr__(
                self,
                "remediation_ticket",
                validate_identifier(self.remediation_ticket, "remediation_ticket"),
            )


@dataclass(frozen=True)
class ArtifactProvenance:
    """SLSA v1.0 / NIST SSDF v1.1 release-artifact provenance and SBOM attestation."""

    release_id: str
    artifact_sha256: str
    source_commit_sha: str
    builder_id: str
    slsa_level: int
    sbom_sha256: str
    signing_cert_sha256: str
    ssdf_rv_attested: bool = True
    provenance_verified: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "release_id", validate_identifier(self.release_id, "release_id"))
        object.__setattr__(
            self, "artifact_sha256", validate_sha256_hex(self.artifact_sha256, "artifact_sha256")
        )
        object.__setattr__(
            self,
            "source_commit_sha",
            validate_commit_sha(self.source_commit_sha, "source_commit_sha"),
        )
        object.__setattr__(self, "builder_id", validate_identifier(self.builder_id, "builder_id"))
        require_strict_int(self.slsa_level, "slsa_level", minimum=0)
        if self.slsa_level > 4:
            raise ValidationError("slsa_level must be in 0..4")
        object.__setattr__(
            self, "sbom_sha256", validate_sha256_hex(self.sbom_sha256, "sbom_sha256")
        )
        object.__setattr__(
            self,
            "signing_cert_sha256",
            validate_sha256_hex(self.signing_cert_sha256, "signing_cert_sha256"),
        )
        require_strict_bool(self.ssdf_rv_attested, "ssdf_rv_attested")
        require_strict_bool(self.provenance_verified, "provenance_verified")


@dataclass(frozen=True)
class AttestationSummary:
    """Aggregated Play Integrity / App Attest verification summary from edge attestation bridge."""

    release_id: str
    platform: Platform
    total_samples: int
    strong_integrity_count: int
    basic_integrity_count: int
    compromised_count: int = 0
    nonce_verified: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "release_id", validate_identifier(self.release_id, "release_id"))
        if not isinstance(self.platform, Platform):
            raise ValidationError(f"platform must be Platform, got {self.platform!r}")
        require_strict_int(self.total_samples, "total_samples", minimum=0)
        require_strict_int(self.strong_integrity_count, "strong_integrity_count", minimum=0)
        require_strict_int(self.basic_integrity_count, "basic_integrity_count", minimum=0)
        require_strict_int(self.compromised_count, "compromised_count", minimum=0)
        require_strict_bool(self.nonce_verified, "nonce_verified")
        if (
            self.strong_integrity_count + self.basic_integrity_count + self.compromised_count
            > self.total_samples
        ):
            raise ValidationError("Attestation verdict counts cannot exceed total_samples")

    @property
    def attested_ratio(self) -> float:
        if self.total_samples == 0:
            return 0.0
        return (self.strong_integrity_count + self.basic_integrity_count) / self.total_samples

    @property
    def strong_ratio(self) -> float:
        if self.total_samples == 0:
            return 0.0
        return self.strong_integrity_count / self.total_samples

    @property
    def compromised_ratio(self) -> float:
        if self.total_samples == 0:
            return 0.0
        return self.compromised_count / self.total_samples


@dataclass(frozen=True)
class FeatureFlagPolicy:
    flag_key: str
    owner: str
    approved_by: str
    expires_at_iso: str
    created_at_iso: Optional[str] = None
    max_ttl_days: int = 90
    schema_version: str = "1.0"
    dependencies: Tuple[str, ...] = ()
    kill_switch_enabled: bool = True
    remote_config: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "flag_key", validate_identifier(self.flag_key, "flag_key"))
        if not isinstance(self.owner, str):
            raise ValidationError("owner must be a string")
        if not isinstance(self.approved_by, str):
            raise ValidationError("approved_by must be a string")
        if self.owner.strip():
            object.__setattr__(self, "owner", validate_identifier(self.owner, "owner"))
        if self.approved_by.strip():
            object.__setattr__(
                self, "approved_by", validate_identifier(self.approved_by, "approved_by")
            )
        if not isinstance(self.expires_at_iso, str):
            raise ValidationError("expires_at_iso must be a string")
        if self.created_at_iso is not None and not isinstance(self.created_at_iso, str):
            raise ValidationError("created_at_iso must be a string or None")
        require_strict_int(self.max_ttl_days, "max_ttl_days", minimum=1)
        if not isinstance(self.schema_version, str) or not self.schema_version.strip():
            raise ValidationError("schema_version must be a non-empty string")
        require_strict_bool(self.kill_switch_enabled, "kill_switch_enabled")
        cleaned_deps = tuple(validate_identifier(dep, "dependency") for dep in self.dependencies)
        object.__setattr__(self, "dependencies", cleaned_deps)
        if not isinstance(self.remote_config, Mapping):
            raise ValidationError("remote_config must be a mapping")
        object.__setattr__(
            self, "remote_config", freeze_json_value(self.remote_config, "remote_config")
        )


@dataclass(frozen=True)
class ApprovalToken:
    """Cryptographically signed human or service approval bound to release + action + nonce."""

    token_id: str
    role: GovernanceRole
    signer_id: str
    release_id: str
    target_action: DecisionAction
    issued_at_iso: str
    expires_at_iso: str
    nonce: str
    principal_type: str = "human"
    key_id: str = "cab-v1"
    mac_hex: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "token_id", validate_identifier(self.token_id, "token_id"))
        if not isinstance(self.role, GovernanceRole):
            raise ValidationError(f"role must be GovernanceRole, got {self.role!r}")
        object.__setattr__(self, "signer_id", validate_identifier(self.signer_id, "signer_id"))
        object.__setattr__(self, "release_id", validate_identifier(self.release_id, "release_id"))
        if not isinstance(self.target_action, DecisionAction):
            raise ValidationError(
                f"target_action must be DecisionAction, got {self.target_action!r}"
            )
        issued_dt = parse_utc_iso(self.issued_at_iso, "issued_at_iso")
        expires_dt = parse_utc_iso(self.expires_at_iso, "expires_at_iso")
        if expires_dt <= issued_dt:
            raise ValidationError("ApprovalToken expires_at_iso must be strictly after issued_at_iso")
        object.__setattr__(self, "nonce", validate_identifier(self.nonce, "nonce"))
        if self.principal_type not in ("human", "service"):
            raise ValidationError("principal_type must be 'human' or 'service'")
        object.__setattr__(self, "key_id", validate_identifier(self.key_id, "key_id"))
        if not isinstance(self.mac_hex, str) or not self.mac_hex.isascii():
            raise ValidationError("mac_hex must be an ASCII string")


@dataclass(frozen=True)
class SignedClientDirective:
    """Canonical cross-platform signed wire directive consumed by Android/iOS/Flutter/RN SDKs."""

    directive_id: str
    schema_version: str
    epoch: int
    seq: int
    issued_at_iso: str
    expires_at_iso: str
    release_id: str
    platform: Platform
    cohort: str
    action: DecisionAction
    next_stage: RolloutStage
    effective_exposure_pct: float
    risk_score: float
    tier: RecoveryTier
    disabled_flags: Tuple[str, ...]
    safe_mode_required: bool
    reason: str
    key_id: str
    signature_hex: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "directive_id", validate_identifier(self.directive_id, "directive_id")
        )
        object.__setattr__(
            self, "schema_version", validate_identifier(self.schema_version, "schema_version")
        )
        require_strict_int(self.epoch, "epoch", minimum=0)
        require_strict_int(self.seq, "seq", minimum=0)
        parse_utc_iso(self.issued_at_iso, "issued_at_iso")
        parse_utc_iso(self.expires_at_iso, "expires_at_iso")
        object.__setattr__(self, "release_id", validate_identifier(self.release_id, "release_id"))
        if not isinstance(self.platform, Platform):
            raise ValidationError(f"platform must be Platform, got {self.platform!r}")
        object.__setattr__(self, "cohort", validate_identifier(self.cohort, "cohort"))
        if not isinstance(self.action, DecisionAction):
            raise ValidationError(f"action must be DecisionAction, got {self.action!r}")
        if not isinstance(self.next_stage, RolloutStage):
            raise ValidationError(f"next_stage must be RolloutStage, got {self.next_stage!r}")
        require_finite_float(
            self.effective_exposure_pct, "effective_exposure_pct", minimum=0.0, maximum=100.0
        )
        require_rate(self.risk_score, "risk_score")
        if not isinstance(self.tier, RecoveryTier):
            raise ValidationError(f"tier must be RecoveryTier, got {self.tier!r}")
        cleaned_flags = tuple(validate_identifier(f, "disabled_flag") for f in self.disabled_flags)
        object.__setattr__(self, "disabled_flags", cleaned_flags)
        require_strict_bool(self.safe_mode_required, "safe_mode_required")
        object.__setattr__(self, "reason", sanitize_untrusted_text(self.reason, "reason"))
        object.__setattr__(self, "key_id", validate_identifier(self.key_id, "key_id"))
        if not isinstance(self.signature_hex, str) or not self.signature_hex.isascii():
            raise ValidationError("signature_hex must be an ASCII string")

    def to_signable_wire_dict(self) -> dict[str, Any]:
        """Exact camelCase wire preimage signed under `mrcp.directive.v2` (excludes `signatureHex`)."""
        return {
            "action": self.action.value,
            "cohort": self.cohort,
            "directiveId": self.directive_id,
            "disabledFlags": list(self.disabled_flags),
            "effectiveExposurePct": self.effective_exposure_pct,
            "epoch": self.epoch,
            "expiresAtIso": self.expires_at_iso,
            "issuedAtIso": self.issued_at_iso,
            "keyId": self.key_id,
            "nextStage": self.next_stage.value,
            "platform": self.platform.value,
            "reason": self.reason,
            "releaseId": self.release_id,
            "riskScore": self.risk_score,
            "safeModeRequired": self.safe_mode_required,
            "schemaVersion": self.schema_version,
            "seq": self.seq,
            "tier": self.tier.value,
        }

    def to_wire_dict(self) -> dict[str, Any]:
        """Full JSON wire envelope transmitted to Android, iOS, Flutter, and React Native SDKs."""
        wire = self.to_signable_wire_dict()
        wire["signatureHex"] = self.signature_hex
        return wire


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp: str
    release_id: str
    action: DecisionAction
    tier: RecoveryTier
    risk_score: float
    reason: str
    current_stage: RolloutStage = RolloutStage.INTERNAL_1_PCT
    next_stage: RolloutStage = RolloutStage.INTERNAL_1_PCT
    platform: Platform = Platform.ANDROID
    feature_flag: str = "unknown"
    workflow: WorkflowSensitivity = WorkflowSensitivity.GENERAL_UI
    response_actions: Tuple[str, ...] = ()
    approvals_required: FrozenSet[str] = field(default_factory=frozenset)
    verified_signers: Tuple[str, ...] = ()
    key_id: str = "audit-v1"
    prev_hash: str = ""
    entry_hash: str = ""
