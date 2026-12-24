from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import FrozenSet, Tuple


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
    RESTRICTED = "restricted"
    HALTED = "halted"


STAGE_EXPOSURE_PCT = {
    RolloutStage.INTERNAL_1_PCT: 1.0,
    RolloutStage.BETA_5_PCT: 5.0,
    RolloutStage.REGIONAL_15_PCT: 15.0,
    RolloutStage.STAGED_50_PCT: 50.0,
    RolloutStage.FULL_100_PCT: 100.0,
    RolloutStage.PAUSED: 0.0,
    RolloutStage.RESTRICTED: 5.0,
    RolloutStage.HALTED: 0.0,
}

PROGRESSION_ORDER = (
    RolloutStage.INTERNAL_1_PCT,
    RolloutStage.BETA_5_PCT,
    RolloutStage.REGIONAL_15_PCT,
    RolloutStage.STAGED_50_PCT,
    RolloutStage.FULL_100_PCT,
)


class DecisionAction(str, Enum):
    CONTINUE = "continue"
    RESTRICT = "restrict"
    HALT = "halt"


class RecoveryTier(str, Enum):
    NONE = "none"
    TIER_1_AUTO = "tier_1_auto"
    TIER_2_AUTO_ACK = "tier_2_auto_ack"
    TIER_3_HUMAN_APPROVAL = "tier_3_human_approval"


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


@dataclass(frozen=True)
class SecurityFinding:
    finding_id: str
    standard: str  # e.g. "OWASP-MASVS" or "NIST-SSDF"
    severity: SecuritySeverity
    domain: SecurityDomain
    summary: str


@dataclass(frozen=True)
class FeatureFlagPolicy:
    flag_key: str
    owner: str
    approved_by: str
    expires_at_iso: str
    schema_version: str = "1.0"
    dependencies: Tuple[str, ...] = ()
    kill_switch_enabled: bool = True


@dataclass(frozen=True)
class AuditEntry:
    timestamp: str
    release_id: str
    action: DecisionAction
    tier: RecoveryTier
    risk_score: float
    reason: str
    approvals_required: FrozenSet[str] = field(default_factory=frozenset)
    prev_hash: str = ""
    entry_hash: str = ""
