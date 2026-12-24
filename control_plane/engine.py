from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import FrozenSet, List, Optional, Sequence, Tuple

from .models import (
    PROGRESSION_ORDER,
    STAGE_EXPOSURE_PCT,
    AuditEntry,
    DecisionAction,
    FeatureFlagPolicy,
    RecoveryTier,
    RolloutStage,
    SecurityDomain,
    SecurityFinding,
    SecuritySeverity,
    TelemetrySignal,
    WorkflowSensitivity,
)

SENSITIVITY_MULTIPLIER = {
    WorkflowSensitivity.GENERAL_UI: 1.00,
    WorkflowSensitivity.COMMERCE_CHECKOUT: 1.25,
    WorkflowSensitivity.REGULATED_CLINICAL: 1.35,
}

SECURITY_WEIGHT = {
    SecuritySeverity.LOW: 0.15,
    SecuritySeverity.MODERATE: 0.35,
    SecuritySeverity.HIGH: 0.65,
    SecuritySeverity.CRITICAL: 1.00,
}

CRITICAL_DOMAINS = frozenset(
    {SecurityDomain.AUTH, SecurityDomain.PAYMENT, SecurityDomain.CLINICAL_PHI}
)

TIER_3_REQUIRED_ROLES = frozenset({"engineering", "security", "business"})


@dataclass(frozen=True)
class ControlDecision:
    action: DecisionAction
    next_stage: RolloutStage
    risk_score: float
    recovery_tier: RecoveryTier
    response_actions: Tuple[str, ...]
    approvals_required: FrozenSet[str]
    reason: str
    audit_entry: AuditEntry


class AuditLog:
    """Immutable SHA-256 hash-chained audit trail for release governance actions."""

    def __init__(self) -> None:
        self._entries: List[AuditEntry] = []

    @property
    def entries(self) -> Tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def append(
        self,
        release_id: str,
        action: DecisionAction,
        tier: RecoveryTier,
        risk_score: float,
        reason: str,
        approvals_required: FrozenSet[str] = frozenset(),
        timestamp: Optional[str] = None,
    ) -> AuditEntry:
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        prev_hash = self._entries[-1].entry_hash if self._entries else "GENESIS"
        payload = (
            f"{prev_hash}|{ts}|{release_id}|{action.value}|"
            f"{tier.value}|{risk_score:.4f}|{reason}|{sorted(approvals_required)}"
        )
        entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        entry = AuditEntry(
            timestamp=ts,
            release_id=release_id,
            action=action,
            tier=tier,
            risk_score=risk_score,
            reason=reason,
            approvals_required=approvals_required,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        expected_prev = "GENESIS"
        for entry in self._entries:
            if entry.prev_hash != expected_prev:
                return False
            payload = (
                f"{entry.prev_hash}|{entry.timestamp}|{entry.release_id}|"
                f"{entry.action.value}|{entry.tier.value}|{entry.risk_score:.4f}|"
                f"{entry.reason}|{sorted(entry.approvals_required)}"
            )
            recomputed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if recomputed != entry.entry_hash:
                return False
            expected_prev = entry.entry_hash
        return True


class RiskScorer:
    """Computes a normalized [0.0, 1.0] multi-signal release-risk score."""

    MIN_SAMPLE_SESSIONS = 50

    def score(
        self,
        signal: TelemetrySignal,
        findings: Sequence[SecurityFinding] = (),
        exposure_pct: float = 1.0,
    ) -> float:
        crash_norm = min(1.0, max(0.0, signal.crash_rate / 0.05))
        tx_norm = min(1.0, max(0.0, signal.transaction_failure_rate / 0.10))
        api_norm = min(
            1.0, max(0.0, (signal.api_error_rate + signal.auth_failure_rate) / 0.10)
        )
        latency_norm = min(1.0, max(0.0, (signal.p95_latency_ms - 500.0) / 2500.0))
        support_norm = min(1.0, max(0.0, signal.support_incident_rate / 0.05))
        security_norm = max(
            (SECURITY_WEIGHT[f.severity] for f in findings), default=0.0
        )

        technical_base = (
            0.28 * crash_norm
            + 0.24 * tx_norm
            + 0.18 * api_norm
            + 0.10 * latency_norm
            + 0.05 * support_norm
            + 0.15 * security_norm
        )

        multiplier = SENSITIVITY_MULTIPLIER[signal.workflow]
        exposure_factor = 1.0 + 0.20 * min(1.0, max(0.0, exposure_pct / 100.0))
        fallback_delta = -0.04 if signal.fallback_available else 0.08
        stability_penalty = 0.05 * (1.0 - min(1.0, max(0.0, signal.historical_stability)))

        raw = technical_base * multiplier * exposure_factor + fallback_delta + stability_penalty

        has_critical_security = any(
            f.severity == SecuritySeverity.CRITICAL for f in findings
        )
        if signal.active_sessions < self.MIN_SAMPLE_SESSIONS and not has_critical_security:
            raw = min(raw, 0.25)

        return round(min(1.0, max(0.0, raw)), 4)


class SecurityGate:
    """Continuous OWASP MASVS / NIST SSDF release-time security evaluator."""

    def evaluate(
        self, findings: Sequence[SecurityFinding]
    ) -> Tuple[DecisionAction, str]:
        for finding in findings:
            if (
                finding.severity == SecuritySeverity.CRITICAL
                and finding.domain in CRITICAL_DOMAINS
            ):
                return (
                    DecisionAction.HALT,
                    f"Critical {finding.standard} finding in {finding.domain.value}: {finding.finding_id}",
                )
        for finding in findings:
            if finding.severity in (SecuritySeverity.HIGH, SecuritySeverity.MODERATE):
                return (
                    DecisionAction.RESTRICT,
                    f"Non-critical {finding.standard} finding ({finding.severity.value}): {finding.finding_id}",
                )
        return DecisionAction.CONTINUE, "Security checks passed"


class FlagGovernanceValidator:
    """Validates feature flag ownership, approval, expiration, and kill-switch readiness."""

    def validate(
        self, policy: FeatureFlagPolicy, now_iso: Optional[str] = None
    ) -> Tuple[bool, Tuple[str, ...]]:
        violations: List[str] = []
        if not policy.owner.strip():
            violations.append("missing_flag_owner")
        if not policy.approved_by.strip():
            violations.append("missing_approval_record")
        if not policy.kill_switch_enabled:
            violations.append("kill_switch_disabled")

        ref_time = (
            datetime.fromisoformat(now_iso.replace("Z", "+00:00"))
            if now_iso
            else datetime.now(timezone.utc)
        )
        expires = datetime.fromisoformat(policy.expires_at_iso.replace("Z", "+00:00"))
        if expires <= ref_time:
            violations.append("flag_expired")

        return (len(violations) == 0, tuple(violations))


class RecoveryController:
    """Maps risk scores and workflow sensitivity into bounded 3-tier self-healing actions."""

    def plan_recovery(
        self,
        risk_score: float,
        workflow: WorkflowSensitivity,
        security_action: DecisionAction,
        approvals_granted: FrozenSet[str] = frozenset(),
    ) -> Tuple[RecoveryTier, Tuple[str, ...], FrozenSet[str]]:
        is_regulated = workflow in (
            WorkflowSensitivity.COMMERCE_CHECKOUT,
            WorkflowSensitivity.REGULATED_CLINICAL,
        )

        if security_action == DecisionAction.HALT or risk_score >= 0.70:
            if is_regulated:
                missing = TIER_3_REQUIRED_ROLES - approvals_granted
                actions = (
                    ("restrict_payment_or_clinical_workflow", "halt_rollout")
                    if not missing
                    else ("pause_expansion_pending_tier3_approval",)
                )
                return RecoveryTier.TIER_3_HUMAN_APPROVAL, actions, missing
            return (
                RecoveryTier.TIER_2_AUTO_ACK,
                ("redirect_user_cohorts", "disable_faulty_sdk", "halt_rollout"),
                frozenset({"engineering_owner"}) - approvals_granted,
            )

        if risk_score >= 0.45:
            return (
                RecoveryTier.TIER_2_AUTO_ACK,
                ("redirect_user_cohorts", "disable_faulty_sdk", "adjust_dependency_params"),
                frozenset({"engineering_owner"}) - approvals_granted,
            )

        if risk_score >= 0.28 or security_action == DecisionAction.RESTRICT:
            return (
                RecoveryTier.TIER_1_AUTO,
                ("pause_cohort_expansion", "disable_feature_flag", "revert_remote_config"),
                frozenset(),
            )

        return RecoveryTier.NONE, (), frozenset()


class ReleaseControlPlane:
    """Central autonomous mobile release control plane coordinator."""

    def __init__(self) -> None:
        self.risk_scorer = RiskScorer()
        self.security_gate = SecurityGate()
        self.flag_validator = FlagGovernanceValidator()
        self.recovery_controller = RecoveryController()
        self.audit_log = AuditLog()

    def evaluate_step(
        self,
        current_stage: RolloutStage,
        signal: TelemetrySignal,
        flag_policy: FeatureFlagPolicy,
        findings: Sequence[SecurityFinding] = (),
        approvals_granted: FrozenSet[str] = frozenset(),
        now_iso: Optional[str] = None,
    ) -> ControlDecision:
        compliant, violations = self.flag_validator.validate(flag_policy, now_iso=now_iso)
        if not compliant:
            reason = f"Feature flag governance violation: {', '.join(violations)}"
            audit = self.audit_log.append(
                release_id=signal.release_id,
                action=DecisionAction.HALT,
                tier=RecoveryTier.TIER_1_AUTO,
                risk_score=1.0,
                reason=reason,
                timestamp=now_iso,
            )
            return ControlDecision(
                action=DecisionAction.HALT,
                next_stage=RolloutStage.HALTED,
                risk_score=1.0,
                recovery_tier=RecoveryTier.TIER_1_AUTO,
                response_actions=("block_flag_activation",),
                approvals_required=frozenset(),
                reason=reason,
                audit_entry=audit,
            )

        exposure = STAGE_EXPOSURE_PCT.get(current_stage, 1.0)
        risk_score = self.risk_scorer.score(signal, findings=findings, exposure_pct=exposure)
        sec_action, sec_reason = self.security_gate.evaluate(findings)
        tier, actions, missing_approvals = self.recovery_controller.plan_recovery(
            risk_score=risk_score,
            workflow=signal.workflow,
            security_action=sec_action,
            approvals_granted=approvals_granted,
        )

        if sec_action == DecisionAction.HALT or risk_score >= 0.70:
            action = DecisionAction.HALT
            next_stage = RolloutStage.HALTED
            reason = sec_reason if sec_action == DecisionAction.HALT else f"Risk score {risk_score:.2f} exceeded halt threshold"
        elif sec_action == DecisionAction.RESTRICT or risk_score >= 0.28:
            action = DecisionAction.RESTRICT
            next_stage = RolloutStage.RESTRICTED if sec_action == DecisionAction.RESTRICT else RolloutStage.PAUSED
            reason = sec_reason if sec_action == DecisionAction.RESTRICT else f"Risk score {risk_score:.2f} exceeded progressive SLO threshold"
        else:
            action = DecisionAction.CONTINUE
            next_stage = self._next_progression_stage(current_stage)
            reason = f"Healthy telemetry (risk={risk_score:.2f}); advancing to {next_stage.value}"

        audit = self.audit_log.append(
            release_id=signal.release_id,
            action=action,
            tier=tier,
            risk_score=risk_score,
            reason=reason,
            approvals_required=missing_approvals,
            timestamp=now_iso,
        )
        return ControlDecision(
            action=action,
            next_stage=next_stage,
            risk_score=risk_score,
            recovery_tier=tier,
            response_actions=actions,
            approvals_required=missing_approvals,
            reason=reason,
            audit_entry=audit,
        )

    @staticmethod
    def _next_progression_stage(current: RolloutStage) -> RolloutStage:
        if current not in PROGRESSION_ORDER:
            return RolloutStage.INTERNAL_1_PCT
        idx = PROGRESSION_ORDER.index(current)
        return PROGRESSION_ORDER[min(idx + 1, len(PROGRESSION_ORDER) - 1)]
