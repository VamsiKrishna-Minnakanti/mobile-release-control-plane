from __future__ import annotations

import math
import threading
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from .agentic import (
    AgenticTriageAdvisor,
    AgentPolicyGuard,
    PolicyGuardVerdict,
    TriageRecommendation,
)
from .models import (
    PROGRESSION_ORDER,
    STAGE_EXPOSURE_PCT,
    ActionType,
    ApprovalToken,
    ArtifactProvenance,
    AttestationSummary,
    AttestationVerdict,
    AuditEntry,
    AutonomyMode,
    DecisionAction,
    DeviceSessionEvent,
    FeatureFlagPolicy,
    GovernanceRole,
    Platform,
    RecoveryTier,
    RolloutStage,
    SecurityDomain,
    SecurityFinding,
    SecuritySeverity,
    SignedClientDirective,
    TelemetrySignal,
    WorkflowSensitivity,
)
from .security import (
    AUDIT_DOMAIN,
    ApprovalAuthenticator,
    DirectiveIssuer,
    DirectiveSigner,
    compute_domain_hmac,
    normalize_keyring,
    safe_ascii_digest_equals,
)
from .validation import (
    ValidationError,
    format_utc_iso,
    parse_utc_iso,
    require_finite_float,
    sanitize_untrusted_text,
    validate_remote_config_schema,
)

SENSITIVITY_MULTIPLIER: Mapping[WorkflowSensitivity, float] = MappingProxyType(
    {
        WorkflowSensitivity.GENERAL_UI: 1.00,
        WorkflowSensitivity.COMMERCE_CHECKOUT: 1.25,
        WorkflowSensitivity.REGULATED_CLINICAL: 1.35,
    }
)

SECURITY_WEIGHT: Mapping[SecuritySeverity, float] = MappingProxyType(
    {
        SecuritySeverity.LOW: 0.15,
        SecuritySeverity.MODERATE: 0.35,
        SecuritySeverity.HIGH: 0.65,
        SecuritySeverity.CRITICAL: 1.00,
    }
)

SEVERITY_RANK: Mapping[SecuritySeverity, int] = MappingProxyType(
    {
        SecuritySeverity.LOW: 1,
        SecuritySeverity.MODERATE: 2,
        SecuritySeverity.HIGH: 3,
        SecuritySeverity.CRITICAL: 4,
    }
)

REGULATED_SECURITY_DOMAINS = frozenset(
    {
        SecurityDomain.AUTH,
        SecurityDomain.PAYMENT,
        SecurityDomain.CLINICAL_PHI,
        SecurityDomain.CRYPTO,
        SecurityDomain.STORAGE,
        SecurityDomain.PRIVACY,
        SecurityDomain.ATTESTATION,
    }
)

TIER_3_REQUIRED_ROLES = frozenset(
    {
        GovernanceRole.ENGINEERING.value,
        GovernanceRole.SECURITY.value,
        GovernanceRole.BUSINESS.value,
    }
)

MAX_SECURITY_FINDINGS = 500


@dataclass(frozen=True)
class ReleaseSessionSnapshot:
    """Immutable snapshot of per-release progression state returned to external callers."""

    release_id: str
    current_stage: RolloutStage
    active_exposure_pct: float
    prior_progression_stage: RolloutStage
    consecutive_healthy_windows: int
    epoch: int
    seq: int
    is_terminal_halt: bool
    pending_tier3_restriction: bool
    last_transition_iso: Optional[str]


@dataclass
class _MutableReleaseSession:
    release_id: str
    current_stage: RolloutStage = RolloutStage.INTERNAL_1_PCT
    active_exposure_pct: float = 1.0
    prior_progression_stage: RolloutStage = RolloutStage.INTERNAL_1_PCT
    consecutive_healthy_windows: int = 0
    epoch: int = 1
    seq: int = 0
    is_terminal_halt: bool = False
    pending_tier3_restriction: bool = False
    last_transition_iso: Optional[str] = None

    def to_snapshot(self) -> ReleaseSessionSnapshot:
        return ReleaseSessionSnapshot(
            release_id=self.release_id,
            current_stage=self.current_stage,
            active_exposure_pct=self.active_exposure_pct,
            prior_progression_stage=self.prior_progression_stage,
            consecutive_healthy_windows=self.consecutive_healthy_windows,
            epoch=self.epoch,
            seq=self.seq,
            is_terminal_halt=self.is_terminal_halt,
            pending_tier3_restriction=self.pending_tier3_restriction,
            last_transition_iso=self.last_transition_iso,
        )


# Preserve public export alias
ReleaseSessionState = ReleaseSessionSnapshot


@dataclass(frozen=True)
class ControlDecision:
    action: DecisionAction
    next_stage: RolloutStage
    effective_exposure_pct: float
    risk_score: float
    recovery_tier: RecoveryTier
    response_actions: Tuple[str, ...]
    disabled_flags: Tuple[str, ...]
    approvals_required: FrozenSet[str]
    reason: str
    audit_entry: AuditEntry
    signed_directive: Optional[SignedClientDirective] = None
    triage_recommendation: Optional[TriageRecommendation] = None
    guard_verdict: Optional[PolicyGuardVerdict] = None


class TelemetryNormalizer:
    """Aggregates raw per-device session events into homogeneous cohort TelemetrySignal snapshots."""

    @staticmethod
    def from_events(
        events: Sequence[DeviceSessionEvent],
        *,
        historical_stability: float = 0.95,
        fallback_available: bool = True,
        exclude_compromised_devices: bool = True,
    ) -> TelemetrySignal:
        if not events:
            raise ValidationError("Cannot normalize an empty DeviceSessionEvent sequence")

        first = events[0]
        for idx, ev in enumerate(events[1:], start=1):
            if (
                ev.release_id != first.release_id
                or ev.platform != first.platform
                or ev.feature_flag != first.feature_flag
                or ev.cohort != first.cohort
                or ev.workflow != first.workflow
            ):
                raise ValidationError(
                    f"Heterogeneous DeviceSessionEvent batch at index {idx}: "
                    "all events in a cohort window must share (release_id, platform, "
                    "feature_flag, cohort, workflow)"
                )

        compromised_count = sum(
            1 for e in events if e.attestation_verdict == AttestationVerdict.COMPROMISED
        )
        filtered = [
            e
            for e in events
            if not (
                exclude_compromised_devices
                and e.attestation_verdict == AttestationVerdict.COMPROMISED
            )
        ]
        attested_total = sum(
            1
            for e in events
            if e.attestation_verdict
            in (AttestationVerdict.STRONG_INTEGRITY, AttestationVerdict.BASIC_INTEGRITY)
        )
        attested_ratio = round(attested_total / len(events), 6)

        if not filtered:
            return TelemetrySignal(
                release_id=first.release_id,
                platform=first.platform,
                feature_flag=first.feature_flag,
                cohort=first.cohort,
                workflow=first.workflow,
                active_sessions=0,
                crash_rate=0.0,
                p95_latency_ms=0.0,
                api_error_rate=0.0,
                auth_failure_rate=0.0,
                transaction_failure_rate=0.0,
                historical_stability=historical_stability,
                fallback_available=fallback_available,
                build_version=first.build_version,
                os_version=first.os_version,
                device_tier=first.device_tier,
                region=first.region,
                attested_session_ratio=attested_ratio,
                compromised_filtered_count=compromised_count,
            )

        n = len(filtered)
        crashes = sum(1 for e in filtered if e.crashed)
        api_errs = sum(1 for e in filtered if e.api_error)
        auth_fails = sum(1 for e in filtered if e.auth_failure)
        tx_attempts = sum(1 for e in filtered if e.transaction_attempted)
        tx_fails = sum(1 for e in filtered if e.transaction_attempted and e.transaction_failed)
        abandoned = sum(1 for e in filtered if e.abandoned)
        incidents = sum(1 for e in filtered if e.support_incident)

        sorted_latencies = sorted(e.latency_ms for e in filtered)
        p95_idx = min(n - 1, max(0, math.ceil(0.95 * n) - 1))
        p95_ms = sorted_latencies[p95_idx]

        return TelemetrySignal(
            release_id=first.release_id,
            platform=first.platform,
            feature_flag=first.feature_flag,
            cohort=first.cohort,
            workflow=first.workflow,
            active_sessions=n,
            crash_rate=round(crashes / n, 6),
            p95_latency_ms=round(p95_ms, 2),
            api_error_rate=round(api_errs / n, 6),
            auth_failure_rate=round(auth_fails / n, 6),
            transaction_failure_rate=(
                round(tx_fails / tx_attempts, 6) if tx_attempts > 0 else 0.0
            ),
            abandonment_rate=round(abandoned / n, 6),
            support_incident_rate=round(incidents / n, 6),
            historical_stability=historical_stability,
            fallback_available=fallback_available,
            build_version=first.build_version,
            os_version=first.os_version,
            device_tier=first.device_tier,
            region=first.region,
            attested_session_ratio=attested_ratio,
            compromised_filtered_count=compromised_count,
        )


class AuditLog:
    """Thread-safe, domain-separated HMAC-SHA256 canonical-JSON hash-chained audit trail."""

    def __init__(
        self,
        keys: Optional[Mapping[str, bytes]] = None,
        active_key_id: str = "audit-v1",
    ) -> None:
        self._keys = normalize_keyring(keys, active_key_id)
        self._active_key_id = active_key_id
        self._entries: List[AuditEntry] = []
        self._last_ts_by_release: Dict[str, datetime] = {}
        self._lock = threading.Lock()

    @property
    def entries(self) -> Tuple[AuditEntry, ...]:
        with self._lock:
            return tuple(self._entries)

    def validate_timestamp_monotonicity(self, release_id: str, timestamp_iso: str) -> datetime:
        """Checks per-release timestamp monotonicity before mutating caller state."""
        ts_dt = parse_utc_iso(timestamp_iso, "timestamp")
        with self._lock:
            prev_dt = self._last_ts_by_release.get(release_id)
            if prev_dt is not None and ts_dt < prev_dt:
                raise ValidationError(
                    f"Non-monotonic audit timestamp for {release_id}: "
                    f"{format_utc_iso(ts_dt)} < {format_utc_iso(prev_dt)}"
                )
        return ts_dt

    def append(
        self,
        release_id: str,
        action: DecisionAction,
        tier: RecoveryTier,
        risk_score: float,
        reason: str,
        approvals_required: FrozenSet[str] = frozenset(),
        timestamp: Optional[str] = None,
        *,
        current_stage: RolloutStage = RolloutStage.INTERNAL_1_PCT,
        next_stage: RolloutStage = RolloutStage.INTERNAL_1_PCT,
        platform: Platform = Platform.ANDROID,
        feature_flag: str = "unknown",
        workflow: WorkflowSensitivity = WorkflowSensitivity.GENERAL_UI,
        response_actions: Tuple[str, ...] = (),
        verified_signers: Tuple[str, ...] = (),
    ) -> AuditEntry:
        ts_dt = (
            parse_utc_iso(timestamp, "timestamp")
            if timestamp is not None
            else datetime.now(timezone.utc)
        )
        ts_iso = format_utc_iso(ts_dt)
        clean_reason = sanitize_untrusted_text(reason, "reason")
        checked_score = require_finite_float(
            risk_score, "risk_score", minimum=0.0, maximum=1.0
        )
        rounded_score = round(checked_score, 4)

        with self._lock:
            prev_rel_dt = self._last_ts_by_release.get(release_id)
            if prev_rel_dt is not None and ts_dt < prev_rel_dt:
                raise ValidationError(
                    f"Non-monotonic audit timestamp for {release_id}: "
                    f"{ts_iso} < {format_utc_iso(prev_rel_dt)}"
                )
            prev_hash = self._entries[-1].entry_hash if self._entries else "GENESIS"
            seq = len(self._entries)
            record = self._canonical_record(
                seq=seq,
                timestamp=ts_iso,
                release_id=release_id,
                action=action,
                tier=tier,
                risk_score=rounded_score,
                reason=clean_reason,
                current_stage=current_stage,
                next_stage=next_stage,
                platform=platform,
                feature_flag=feature_flag,
                workflow=workflow,
                response_actions=response_actions,
                approvals_required=approvals_required,
                verified_signers=verified_signers,
                key_id=self._active_key_id,
                prev_hash=prev_hash,
            )
            entry_hash = compute_domain_hmac(
                self._keys[self._active_key_id], AUDIT_DOMAIN, record
            )
            entry = AuditEntry(
                seq=seq,
                timestamp=ts_iso,
                release_id=release_id,
                action=action,
                tier=tier,
                risk_score=rounded_score,
                reason=clean_reason,
                current_stage=current_stage,
                next_stage=next_stage,
                platform=platform,
                feature_flag=feature_flag,
                workflow=workflow,
                response_actions=tuple(response_actions),
                approvals_required=approvals_required,
                verified_signers=tuple(verified_signers),
                key_id=self._active_key_id,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            self._entries.append(entry)
            self._last_ts_by_release[release_id] = ts_dt
            return entry

    def verify_chain(
        self,
        *,
        expected_length: Optional[int] = None,
        expected_head_hash: Optional[str] = None,
    ) -> bool:
        with self._lock:
            snapshot = list(self._entries)

        if expected_length is not None and len(snapshot) != expected_length:
            return False
        if expected_head_hash is not None:
            if not snapshot or not safe_ascii_digest_equals(
                snapshot[-1].entry_hash, expected_head_hash
            ):
                return False

        expected_prev = "GENESIS"
        per_release_dt: Dict[str, datetime] = {}

        for idx, entry in enumerate(snapshot):
            if entry.seq != idx:
                return False
            if not safe_ascii_digest_equals(expected_prev, entry.prev_hash):
                return False
            secret = self._keys.get(entry.key_id)
            if secret is None:
                return False
            try:
                cur_dt = parse_utc_iso(entry.timestamp, "timestamp")
            except ValidationError:
                return False
            prev_dt = per_release_dt.get(entry.release_id)
            if prev_dt is not None and cur_dt < prev_dt:
                return False

            record = self._canonical_record(
                seq=entry.seq,
                timestamp=entry.timestamp,
                release_id=entry.release_id,
                action=entry.action,
                tier=entry.tier,
                risk_score=entry.risk_score,
                reason=entry.reason,
                current_stage=entry.current_stage,
                next_stage=entry.next_stage,
                platform=entry.platform,
                feature_flag=entry.feature_flag,
                workflow=entry.workflow,
                response_actions=entry.response_actions,
                approvals_required=entry.approvals_required,
                verified_signers=entry.verified_signers,
                key_id=entry.key_id,
                prev_hash=entry.prev_hash,
            )
            recomputed = compute_domain_hmac(secret, AUDIT_DOMAIN, record)
            if not safe_ascii_digest_equals(recomputed, entry.entry_hash):
                return False

            expected_prev = entry.entry_hash
            per_release_dt[entry.release_id] = cur_dt

        return True

    @staticmethod
    def _canonical_record(
        *,
        seq: int,
        timestamp: str,
        release_id: str,
        action: DecisionAction,
        tier: RecoveryTier,
        risk_score: float,
        reason: str,
        current_stage: RolloutStage,
        next_stage: RolloutStage,
        platform: Platform,
        feature_flag: str,
        workflow: WorkflowSensitivity,
        response_actions: Tuple[str, ...],
        approvals_required: FrozenSet[str],
        verified_signers: Tuple[str, ...],
        key_id: str,
        prev_hash: str,
    ) -> dict[str, Any]:
        return {
            "action": action.value,
            "approvals_required": sorted(approvals_required),
            "current_stage": current_stage.value,
            "feature_flag": feature_flag,
            "key_id": key_id,
            "next_stage": next_stage.value,
            "platform": platform.value,
            "prev_hash": prev_hash,
            "reason": reason,
            "release_id": release_id,
            "response_actions": list(response_actions),
            "risk_score": round(float(risk_score), 4),
            "schema": "mrcp.audit.entry.v2",
            "seq": seq,
            "tier": tier.value,
            "timestamp": timestamp,
            "verified_signers": list(verified_signers),
            "workflow": workflow.value,
        }


class RiskScorer:
    """Computes a normalized [0.0, 1.0] multi-signal risk score with non-compensatory SLO floors."""

    MIN_SAMPLE_SESSIONS = 50

    @staticmethod
    def wilson_lower_bound(observed_rate: float, n: int, z: float = 1.96) -> float:
        """95% Wilson score lower confidence bound for binomial proportions."""
        if n <= 0 or observed_rate <= 0.0:
            return 0.0
        p = min(1.0, max(0.0, observed_rate))
        z2 = z * z
        denom = 1.0 + z2 / n
        center = p + z2 / (2.0 * n)
        margin = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
        return max(0.0, (center - margin) / denom)

    def score(
        self,
        signal: TelemetrySignal,
        findings: Sequence[SecurityFinding] = (),
        exposure_pct: float = 1.0,
        baseline_signal: Optional[TelemetrySignal] = None,
    ) -> float:
        if len(findings) > MAX_SECURITY_FINDINGS:
            raise ValidationError(f"findings count exceeds maximum {MAX_SECURITY_FINDINGS}")

        use_baseline = (
            baseline_signal is not None
            and baseline_signal.active_sessions >= self.MIN_SAMPLE_SESSIONS
            and baseline_signal.platform == signal.platform
            and baseline_signal.workflow == signal.workflow
        )

        eff_crash = (
            max(0.0, signal.crash_rate - baseline_signal.crash_rate)
            if use_baseline and baseline_signal is not None
            else signal.crash_rate
        )
        eff_tx = (
            max(0.0, signal.transaction_failure_rate - baseline_signal.transaction_failure_rate)
            if use_baseline and baseline_signal is not None
            else signal.transaction_failure_rate
        )
        eff_api = (
            max(0.0, signal.api_error_rate - baseline_signal.api_error_rate)
            if use_baseline and baseline_signal is not None
            else signal.api_error_rate
        )
        eff_auth = (
            max(0.0, signal.auth_failure_rate - baseline_signal.auth_failure_rate)
            if use_baseline and baseline_signal is not None
            else signal.auth_failure_rate
        )
        eff_latency = (
            max(500.0, 500.0 + (signal.p95_latency_ms - baseline_signal.p95_latency_ms))
            if use_baseline and baseline_signal is not None
            else signal.p95_latency_ms
        )

        if signal.active_sessions < self.MIN_SAMPLE_SESSIONS:
            eval_crash = self.wilson_lower_bound(eff_crash, signal.active_sessions)
            eval_tx = self.wilson_lower_bound(eff_tx, signal.active_sessions)
            eval_api = self.wilson_lower_bound(eff_api, signal.active_sessions)
            eval_auth = self.wilson_lower_bound(eff_auth, signal.active_sessions)
        else:
            eval_crash = eff_crash
            eval_tx = eff_tx
            eval_api = eff_api
            eval_auth = eff_auth

        crash_norm = min(1.0, max(0.0, eval_crash / 0.05))
        tx_norm = min(1.0, max(0.0, eval_tx / 0.10))
        api_norm = min(1.0, (max(0.0, eval_api) + max(0.0, eval_auth)) / 0.10)
        latency_norm = min(1.0, max(0.0, (eff_latency - 500.0) / 2500.0))
        abandon_norm = min(1.0, max(0.0, signal.abandonment_rate / 0.25))
        support_norm = min(1.0, max(0.0, signal.support_incident_rate / 0.05))
        security_norm = max(
            (SECURITY_WEIGHT[f.severity] for f in findings), default=0.0
        )

        technical_base = (
            0.26 * crash_norm
            + 0.23 * tx_norm
            + 0.17 * api_norm
            + 0.09 * latency_norm
            + 0.05 * abandon_norm
            + 0.05 * support_norm
            + 0.15 * security_norm
        )

        multiplier = SENSITIVITY_MULTIPLIER[signal.workflow]
        exposure_factor = 1.0 + 0.20 * min(1.0, max(0.0, exposure_pct / 100.0))
        fallback_delta = -0.03 if signal.fallback_available else 0.08
        stability_penalty = 0.05 * (
            1.0 - min(1.0, max(0.0, signal.historical_stability))
        )

        composite = (
            technical_base * multiplier * exposure_factor
            + fallback_delta
            + stability_penalty
        )

        # Non-compensatory single-metric hard-SLO guardrail floors across crash, tx, auth, API & latency
        guardrail_floor = 0.0
        if (
            eval_crash >= 0.03
            or eval_tx >= 0.07
            or eval_auth >= 0.06
            or eval_api >= 0.15
        ):
            guardrail_floor = max(guardrail_floor, 0.72)
        elif (
            eval_crash >= 0.012
            or eval_tx >= 0.03
            or eval_auth >= 0.025
            or eval_api >= 0.06
            or (signal.active_sessions >= self.MIN_SAMPLE_SESSIONS and eff_latency >= 3500.0)
        ):
            guardrail_floor = max(guardrail_floor, 0.32)

        if any(f.severity == SecuritySeverity.CRITICAL for f in findings):
            guardrail_floor = max(guardrail_floor, 0.90)
        elif any(f.severity == SecuritySeverity.HIGH for f in findings):
            guardrail_floor = max(guardrail_floor, 0.35)

        raw = max(composite, guardrail_floor)
        return round(min(1.0, max(0.0, raw)), 4)


class SecurityGate:
    """Continuous OWASP MASVS v2.1 / NIST SSDF v1.1 / SLSA provenance & attestation gate."""

    def evaluate(
        self,
        findings: Sequence[SecurityFinding],
        *,
        signal: Optional[TelemetrySignal] = None,
        workflow: WorkflowSensitivity = WorkflowSensitivity.GENERAL_UI,
        provenance: Optional[ArtifactProvenance] = None,
        attestation: Optional[AttestationSummary] = None,
        current_stage: RolloutStage = RolloutStage.INTERNAL_1_PCT,
    ) -> Tuple[DecisionAction, str, bool]:
        """Returns `(action, reason, requires_regulated_tier3)`."""
        if len(findings) > MAX_SECURITY_FINDINGS:
            return (
                DecisionAction.HALT,
                f"Findings count ({len(findings)}) exceeded security gate cap ({MAX_SECURITY_FINDINGS})",
                True,
            )

        eff_workflow = signal.workflow if signal is not None else workflow
        is_regulated_workflow = eff_workflow in (
            WorkflowSensitivity.COMMERCE_CHECKOUT,
            WorkflowSensitivity.REGULATED_CLINICAL,
        )

        # Enforce SLSA / NIST SSDF artifact provenance binding when provided
        if provenance is not None:
            if signal is not None and provenance.release_id != signal.release_id:
                return (
                    DecisionAction.HALT,
                    (
                        f"Artifact provenance release_id mismatch: "
                        f"{provenance.release_id} != {signal.release_id}"
                    ),
                    is_regulated_workflow,
                )
            min_slsa = 3 if is_regulated_workflow else 2
            if (
                not provenance.provenance_verified
                or not provenance.ssdf_rv_attested
                or provenance.slsa_level < min_slsa
            ):
                return (
                    DecisionAction.HALT,
                    (
                        f"Artifact provenance/SLSA gate failed "
                        f"(verified={provenance.provenance_verified}, "
                        f"ssdf_rv={provenance.ssdf_rv_attested}, "
                        f"slsa_level={provenance.slsa_level}<{min_slsa})"
                    ),
                    is_regulated_workflow,
                )

        # Enforce Play Integrity / App Attest zero-trust device posture (both summary & signal ratio)
        if attestation is not None:
            if signal is not None and (
                attestation.release_id != signal.release_id
                or attestation.platform != signal.platform
            ):
                return (
                    DecisionAction.HALT,
                    "Attestation summary release_id/platform mismatch with telemetry signal",
                    is_regulated_workflow,
                )
            if not attestation.nonce_verified or attestation.compromised_ratio >= 0.15:
                return (
                    DecisionAction.HALT,
                    (
                        f"Device attestation compromise detected "
                        f"(nonce_verified={attestation.nonce_verified}, "
                        f"compromised_ratio={attestation.compromised_ratio:.2%})"
                    ),
                    is_regulated_workflow,
                )
            if attestation.total_samples >= 20 and attestation.attested_ratio < 0.70:
                return (
                    DecisionAction.RESTRICT,
                    f"Unattested telemetry ratio too high (attested={attestation.attested_ratio:.2%})",
                    False,
                )

        if signal is not None:
            total_raw = signal.active_sessions + signal.compromised_filtered_count
            if total_raw > 0 and signal.active_sessions == 0 and signal.compromised_filtered_count > 0:
                return (
                    DecisionAction.HALT,
                    "100% of observed cohort events came from COMPROMISED devices",
                    is_regulated_workflow,
                )
            if signal.active_sessions >= 20 and signal.attested_session_ratio < 0.70:
                return (
                    DecisionAction.RESTRICT,
                    f"Signal attested_session_ratio ({signal.attested_session_ratio:.2%}) below 70% threshold",
                    False,
                )

        if not findings:
            return DecisionAction.CONTINUE, "Security checks passed", False

        ranked = sorted(
            findings,
            key=lambda f: (
                SEVERITY_RANK[f.severity],
                1 if f.domain in REGULATED_SECURITY_DOMAINS else 0,
                f.finding_id,
            ),
            reverse=True,
        )
        worst = ranked[0]

        if worst.severity == SecuritySeverity.CRITICAL:
            requires_tier3 = is_regulated_workflow or (
                worst.domain in REGULATED_SECURITY_DOMAINS
            )
            return (
                DecisionAction.HALT,
                (
                    f"Critical {worst.standard} v{worst.standard_version} finding in "
                    f"{worst.domain.value}: {worst.finding_id} (+{len(ranked) - 1} more)"
                ),
                requires_tier3,
            )

        if worst.severity in (SecuritySeverity.HIGH, SecuritySeverity.MODERATE):
            return (
                DecisionAction.RESTRICT,
                (
                    f"Non-critical {worst.standard} v{worst.standard_version} finding "
                    f"({worst.severity.value} in {worst.domain.value}): {worst.finding_id}"
                ),
                False,
            )

        # Check ALL low-severity findings for missing remediation tickets beyond 1% canary
        if current_stage != RolloutStage.INTERNAL_1_PCT:
            untracked_low = [
                f.finding_id
                for f in ranked
                if f.severity == SecuritySeverity.LOW and f.remediation_ticket is None
            ]
            if untracked_low:
                return (
                    DecisionAction.RESTRICT,
                    f"Untracked low-severity finding {untracked_low[0]} requires remediation_ticket beyond 1%",
                    False,
                )

        return DecisionAction.CONTINUE, "Security checks passed (low findings tracked)", False


class FlagGovernanceValidator:
    """Validates ownership, Separation of Duties, max TTL, DAG dependency graphs, and config schemas."""

    SUPPORTED_SCHEMAS: Mapping[str, Mapping[str, Any]] = MappingProxyType(
        {
            "1.0": MappingProxyType({"additional_properties": True, "properties": MappingProxyType({})}),
            "2.0": MappingProxyType(
                {
                    "required": ("rollout_region",),
                    "additional_properties": False,
                    "properties": MappingProxyType(
                        {
                            "rollout_region": MappingProxyType({"type": "str"}),
                            "timeout_ms": MappingProxyType({"type": "int", "min": 100, "max": 30000}),
                            "max_retries": MappingProxyType({"type": "int", "min": 0, "max": 5}),
                            "enable_fallback": MappingProxyType({"type": "bool"}),
                        }
                    ),
                }
            ),
        }
    )

    def validate(
        self,
        policy: FeatureFlagPolicy,
        *,
        expected_flag_key: Optional[str] = None,
        now_iso: Optional[str] = None,
        flag_registry: Optional[Mapping[str, FeatureFlagPolicy]] = None,
        active_flags: Optional[FrozenSet[str]] = None,
        custom_schemas: Optional[Mapping[str, Mapping[str, Any]]] = None,
    ) -> Tuple[bool, Tuple[str, ...]]:
        violations: List[str] = []

        if expected_flag_key is not None and policy.flag_key != expected_flag_key:
            violations.append("flag_key_mismatch_with_telemetry")

        owner = policy.owner.strip()
        approver = policy.approved_by.strip()
        if not owner:
            violations.append("missing_flag_owner")
        if not approver:
            violations.append("missing_approval_record")
        if owner and approver and owner.lower() == approver.lower():
            violations.append("self_approval_prohibited")
        if not policy.kill_switch_enabled:
            violations.append("kill_switch_disabled")

        try:
            ref_time = (
                parse_utc_iso(now_iso, "now_iso")
                if now_iso is not None
                else datetime.now(timezone.utc)
            )
        except ValidationError:
            return False, ("invalid_reference_timestamp",)

        try:
            expires = parse_utc_iso(policy.expires_at_iso, "expires_at_iso")
        except ValidationError:
            violations.append("invalid_expires_at_timestamp")
            expires = None

        if expires is not None:
            if expires <= ref_time:
                violations.append("flag_expired")
            ttl_anchor = ref_time
            if policy.created_at_iso is not None:
                try:
                    ttl_anchor = parse_utc_iso(policy.created_at_iso, "created_at_iso")
                    if expires <= ttl_anchor:
                        violations.append("expires_before_created_at")
                except ValidationError:
                    violations.append("invalid_created_at_timestamp")
            if (expires - ttl_anchor).total_seconds() > policy.max_ttl_days * 86400:
                violations.append("flag_exceeds_max_ttl")

        # Always run schema check when schema defines `required` keys or remote_config is non-empty
        schemas: dict[str, Mapping[str, Any]] = dict(self.SUPPORTED_SCHEMAS)
        if custom_schemas:
            schemas.update(custom_schemas)
        if policy.schema_version not in schemas:
            violations.append(f"unsupported_schema_version:{policy.schema_version}")
        else:
            spec = schemas[policy.schema_version]
            if policy.remote_config or spec.get("required"):
                schema_ok, schema_errs = validate_remote_config_schema(
                    policy.remote_config, spec
                )
                if not schema_ok:
                    violations.extend(schema_errs)

        if policy.dependencies:
            if policy.flag_key in policy.dependencies:
                violations.append("dependency_self_cycle")
            if active_flags is not None:
                for dep in policy.dependencies:
                    if dep not in active_flags:
                        violations.append(f"inactive_prerequisite_flag:{dep}")
            if flag_registry is not None:
                has_cycle = self._has_cycle_iterative(
                    policy.flag_key, policy, flag_registry
                )
                if has_cycle:
                    violations.append("dependency_cycle_detected")
                # Check transitive prerequisites (validity, expiry, and active status)
                visited_deps: Set[str] = set()
                stack = list(policy.dependencies)
                while stack:
                    dep = stack.pop()
                    if dep in visited_deps or dep == policy.flag_key:
                        continue
                    visited_deps.add(dep)
                    if active_flags is not None and dep not in active_flags:
                        msg = f"inactive_prerequisite_flag:{dep}"
                        if msg not in violations:
                            violations.append(msg)
                    dep_policy = flag_registry.get(dep)
                    if dep_policy is None:
                        violations.append(f"unknown_dependency_flag:{dep}")
                    else:
                        try:
                            dep_exp = parse_utc_iso(dep_policy.expires_at_iso, "dep_expires_at")
                            if dep_exp <= ref_time:
                                violations.append(f"expired_dependency_flag:{dep}")
                        except ValidationError:
                            violations.append(f"invalid_dependency_timestamp:{dep}")
                        stack.extend(dep_policy.dependencies)

        return len(violations) == 0, tuple(violations)

    @staticmethod
    def dependent_closure(
        disabled_root_flag: str,
        flag_registry: Optional[Mapping[str, FeatureFlagPolicy]],
    ) -> Tuple[str, ...]:
        """Computes transitive reverse-dependency closure so dependent flags disable atomically."""
        if not flag_registry:
            return (disabled_root_flag,)
        reverse_graph: Dict[str, Set[str]] = {}
        for key, pol in flag_registry.items():
            for dep in pol.dependencies:
                reverse_graph.setdefault(dep, set()).add(key)

        visited: Set[str] = {disabled_root_flag}
        stack = [disabled_root_flag]
        while stack:
            cur = stack.pop()
            for child in reverse_graph.get(cur, ()):
                if child not in visited:
                    visited.add(child)
                    stack.append(child)
        return tuple(sorted(visited))

    @staticmethod
    def _has_cycle_iterative(
        start_key: str,
        root_policy: FeatureFlagPolicy,
        registry: Mapping[str, FeatureFlagPolicy],
    ) -> bool:
        """Iterative 3-color DFS cycle detector safe for arbitrarily deep flag graphs."""
        graph: Dict[str, Tuple[str, ...]] = {
            k: p.dependencies for k, p in registry.items()
        }
        graph[start_key] = root_policy.dependencies
        state: Dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited

        stack: List[Tuple[str, int]] = [(start_key, 0)]
        state[start_key] = 1

        while stack:
            node, edge_idx = stack[-1]
            neighbors = graph.get(node, ())
            if edge_idx < len(neighbors):
                stack[-1] = (node, edge_idx + 1)
                nxt = neighbors[edge_idx]
                nxt_state = state.get(nxt, 0)
                if nxt_state == 1:
                    return True
                if nxt_state == 0 and nxt in graph:
                    state[nxt] = 1
                    stack.append((nxt, 0))
            else:
                state[node] = 2
                stack.pop()
        return False


class RecoveryController:
    """Maps risk scores and workflow sensitivity into monotonic bounded 3-tier self-healing actions."""

    def plan_recovery(
        self,
        risk_score: float,
        workflow: WorkflowSensitivity,
        security_action: DecisionAction,
        approvals_granted: FrozenSet[str] = frozenset(),
        *,
        force_tier3: bool = False,
        has_dependent_flags: bool = False,
    ) -> Tuple[RecoveryTier, Tuple[ActionType, ...], FrozenSet[str]]:
        is_regulated = force_tier3 or workflow in (
            WorkflowSensitivity.COMMERCE_CHECKOUT,
            WorkflowSensitivity.REGULATED_CLINICAL,
        )

        if security_action == DecisionAction.HALT or risk_score >= 0.70:
            if is_regulated:
                missing = TIER_3_REQUIRED_ROLES - approvals_granted
                if not missing:
                    actions: List[ActionType] = [
                        ActionType.DISABLE_FEATURE_FLAG,
                        ActionType.RESTRICT_PAYMENT_OR_CLINICAL_WORKFLOW,
                        ActionType.HALT_ROLLOUT,
                    ]
                else:
                    actions = [
                        ActionType.DISABLE_FEATURE_FLAG,
                        ActionType.PAUSE_EXPANSION_PENDING_TIER3_APPROVAL,
                    ]
                if has_dependent_flags:
                    actions.append(ActionType.CASCADE_DISABLE_DEPENDENT_FLAGS)
                return RecoveryTier.TIER_3_HUMAN_APPROVAL, tuple(actions), missing

            t2_halt_actions: List[ActionType] = [
                ActionType.DISABLE_FEATURE_FLAG,
                ActionType.REDIRECT_USER_COHORTS,
                ActionType.DISABLE_FAULTY_SDK,
                ActionType.HALT_ROLLOUT,
            ]
            if has_dependent_flags:
                t2_halt_actions.append(ActionType.CASCADE_DISABLE_DEPENDENT_FLAGS)
            return (
                RecoveryTier.TIER_2_AUTO_ACK,
                tuple(t2_halt_actions),
                frozenset({GovernanceRole.ENGINEERING.value}) - approvals_granted,
            )

        if risk_score >= 0.45:
            # Monotonic escalation: Tier 2 moderate recovery also disables the faulty canary flag
            mod_actions: List[ActionType] = [
                ActionType.PAUSE_COHORT_EXPANSION,
                ActionType.DISABLE_FEATURE_FLAG,
                ActionType.REDIRECT_USER_COHORTS,
                ActionType.DISABLE_FAULTY_SDK,
                ActionType.ADJUST_DEPENDENCY_PARAMS,
            ]
            if has_dependent_flags:
                mod_actions.append(ActionType.CASCADE_DISABLE_DEPENDENT_FLAGS)
            return (
                RecoveryTier.TIER_2_AUTO_ACK,
                tuple(mod_actions),
                frozenset({GovernanceRole.ENGINEERING.value}) - approvals_granted,
            )

        if risk_score >= 0.28 or security_action == DecisionAction.RESTRICT:
            t1_actions: List[ActionType] = [
                ActionType.PAUSE_COHORT_EXPANSION,
                ActionType.DISABLE_FEATURE_FLAG,
                ActionType.REVERT_REMOTE_CONFIG,
            ]
            if has_dependent_flags:
                t1_actions.append(ActionType.CASCADE_DISABLE_DEPENDENT_FLAGS)
            return RecoveryTier.TIER_1_AUTO, tuple(t1_actions), frozenset()

        return RecoveryTier.NONE, (), frozenset()


class ReleaseControlPlane:
    """Central autonomous mobile release control plane coordinator."""

    RESUME_HYSTERESIS_THRESHOLD = 0.18

    def __init__(
        self,
        *,
        min_healthy_windows_to_advance: int = 1,
        min_healthy_windows_to_resume: int = 2,
        autonomy_mode: AutonomyMode = AutonomyMode.BOUNDED_AUTONOMOUS,
        max_auto_mutations_per_window: int = 10,
        allow_unsigned_legacy_approvals: bool = False,
        directive_signer: Optional[DirectiveSigner] = None,
        approval_authenticator: Optional[ApprovalAuthenticator] = None,
    ) -> None:
        self.min_healthy_windows_to_advance = max(1, min_healthy_windows_to_advance)
        self.min_healthy_windows_to_resume = max(1, min_healthy_windows_to_resume)
        self.allow_unsigned_legacy_approvals = allow_unsigned_legacy_approvals
        self.risk_scorer = RiskScorer()
        self.security_gate = SecurityGate()
        self.flag_validator = FlagGovernanceValidator()
        self.recovery_controller = RecoveryController()
        self.audit_log = AuditLog()
        self.approval_authenticator = approval_authenticator or ApprovalAuthenticator()
        self.directive_issuer = DirectiveIssuer(signer=directive_signer)
        self.triage_advisor = AgenticTriageAdvisor()
        self.policy_guard = AgentPolicyGuard(
            autonomy_mode=autonomy_mode,
            max_auto_mutations_per_window=max_auto_mutations_per_window,
        )
        self._sessions: Dict[str, _MutableReleaseSession] = {}
        self._lock = threading.RLock()

    def get_release_state(self, release_id: str) -> Optional[ReleaseSessionSnapshot]:
        """Returns an immutable snapshot of the release session state."""
        with self._lock:
            session = self._sessions.get(release_id)
            return session.to_snapshot() if session is not None else None

    def authorize_unhalt(
        self,
        release_id: str,
        *,
        approval_tokens: Sequence[ApprovalToken],
        now_iso: str,
        resume_stage: RolloutStage = RolloutStage.INTERNAL_1_PCT,
    ) -> Tuple[bool, str]:
        """Explicit cryptographic human CAB reset required to exit a terminal HALTED state."""
        if resume_stage not in PROGRESSION_ORDER:
            raise ValidationError("resume_stage must be a progression stage")

        ref_iso = format_utc_iso(parse_utc_iso(now_iso, "now_iso"))
        with self._lock:
            self.audit_log.validate_timestamp_monotonicity(release_id, ref_iso)
            verified_roles, signers, rejections = self.approval_authenticator.verify_tokens(
                approval_tokens,
                release_id=release_id,
                target_action=DecisionAction.CONTINUE,
                now_iso=ref_iso,
                require_human=True,
                required_quorum_roles=TIER_3_REQUIRED_ROLES,
            )
            missing = TIER_3_REQUIRED_ROLES - verified_roles
            if missing:
                return (
                    False,
                    f"Missing unhalt CAB roles: {sorted(missing)} ({', '.join(rejections)})",
                )

            session = self._sessions.setdefault(
                release_id, _MutableReleaseSession(release_id=release_id)
            )
            session.is_terminal_halt = False
            session.pending_tier3_restriction = False
            session.current_stage = resume_stage
            session.prior_progression_stage = resume_stage
            session.active_exposure_pct = STAGE_EXPOSURE_PCT[resume_stage]
            session.consecutive_healthy_windows = 0
            session.epoch += 1
            session.last_transition_iso = ref_iso

            self.audit_log.append(
                release_id=release_id,
                action=DecisionAction.HOLD,
                tier=RecoveryTier.TIER_3_HUMAN_APPROVAL,
                risk_score=0.0,
                reason=f"Authorized CAB unhalt reset to {resume_stage.value}",
                timestamp=ref_iso,
                current_stage=RolloutStage.HALTED,
                next_stage=resume_stage,
                verified_signers=signers,
            )
            return True, "unhalted"

    def evaluate_step(
        self,
        current_stage: RolloutStage,
        signal: TelemetrySignal,
        flag_policy: FeatureFlagPolicy,
        findings: Sequence[SecurityFinding] = (),
        approvals_granted: FrozenSet[str] = frozenset(),
        now_iso: Optional[str] = None,
        *,
        approval_tokens: Optional[Sequence[ApprovalToken]] = None,
        provenance: Optional[ArtifactProvenance] = None,
        attestation: Optional[AttestationSummary] = None,
        baseline_signal: Optional[TelemetrySignal] = None,
        flag_registry: Optional[Mapping[str, FeatureFlagPolicy]] = None,
        active_flags: Optional[FrozenSet[str]] = None,
        untrusted_diagnostic_notes: Sequence[str] = (),
    ) -> ControlDecision:
        if not isinstance(current_stage, RolloutStage):
            raise ValidationError(f"Unknown RolloutStage: {current_stage!r}")

        ref_iso = (
            format_utc_iso(parse_utc_iso(now_iso, "now_iso"))
            if now_iso is not None
            else format_utc_iso(datetime.now(timezone.utc))
        )

        # Single atomic critical section prevents torn state, epoch races, and partial mutations
        with self._lock:
            self.audit_log.validate_timestamp_monotonicity(signal.release_id, ref_iso)
            return self._evaluate_step_locked(
                caller_stage=current_stage,
                signal=signal,
                flag_policy=flag_policy,
                findings=findings,
                approvals_granted=approvals_granted,
                ref_iso=ref_iso,
                approval_tokens=approval_tokens,
                provenance=provenance,
                attestation=attestation,
                baseline_signal=baseline_signal,
                flag_registry=flag_registry,
                active_flags=active_flags,
                untrusted_diagnostic_notes=untrusted_diagnostic_notes,
            )

    def _evaluate_step_locked(
        self,
        *,
        caller_stage: RolloutStage,
        signal: TelemetrySignal,
        flag_policy: FeatureFlagPolicy,
        findings: Sequence[SecurityFinding],
        approvals_granted: FrozenSet[str],
        ref_iso: str,
        approval_tokens: Optional[Sequence[ApprovalToken]],
        provenance: Optional[ArtifactProvenance],
        attestation: Optional[AttestationSummary],
        baseline_signal: Optional[TelemetrySignal],
        flag_registry: Optional[Mapping[str, FeatureFlagPolicy]],
        active_flags: Optional[FrozenSet[str]],
        untrusted_diagnostic_notes: Sequence[str],
    ) -> ControlDecision:
        is_new_session = signal.release_id not in self._sessions
        if is_new_session:
            init_exp = STAGE_EXPOSURE_PCT.get(caller_stage, 1.0)
            session = _MutableReleaseSession(
                release_id=signal.release_id,
                current_stage=caller_stage,
                active_exposure_pct=init_exp,
                prior_progression_stage=(
                    caller_stage
                    if caller_stage in PROGRESSION_ORDER
                    else RolloutStage.INTERNAL_1_PCT
                ),
                is_terminal_halt=(caller_stage == RolloutStage.HALTED),
                pending_tier3_restriction=(
                    caller_stage == RolloutStage.PAUSED_PENDING_TIER3
                ),
            )
            self._sessions[signal.release_id] = session
        else:
            session = self._sessions[signal.release_id]

        # Reconcile effective stage from authoritative session state so callers cannot
        # skip hysteresis (`PAUSED`/`RESTRICTED`) or jump stages arbitrarily.
        effective_stage = caller_stage if is_new_session else session.current_stage
        if caller_stage == RolloutStage.HALTED:
            session.is_terminal_halt = True
            effective_stage = RolloutStage.HALTED

        next_seq = session.seq + 1
        epoch = session.epoch
        closure_flags = self.flag_validator.dependent_closure(
            flag_policy.flag_key, flag_registry
        )

        # 0. Sticky HALT enforcement
        if session.is_terminal_halt:
            session.seq = next_seq
            session.current_stage = RolloutStage.HALTED
            session.active_exposure_pct = 0.0
            return self._finalize_decision(
                epoch=epoch,
                seq=next_seq,
                current_stage=RolloutStage.HALTED,
                next_stage=RolloutStage.HALTED,
                effective_exposure_pct=0.0,
                action=DecisionAction.HALT,
                tier=RecoveryTier.TIER_3_HUMAN_APPROVAL,
                action_enums=(ActionType.HALT_ROLLOUT,),
                disabled_flags=closure_flags,
                missing_approvals=TIER_3_REQUIRED_ROLES,
                verified_signers=(),
                risk_score=1.0,
                reason="Release is in sticky HALTED state; cryptographic CAB unhalt required",
                signal=signal,
                ref_iso=ref_iso,
                triage=None,
                guard_verdict=None,
            )

        # Resolve verified cryptographic approvals (do not burn nonces unless quorum is met)
        verified_signers: Tuple[str, ...] = ()
        has_crypto_approval = False
        if approval_tokens is not None:
            effective_approvals, verified_signers, _ = (
                self.approval_authenticator.verify_tokens(
                    approval_tokens,
                    release_id=signal.release_id,
                    target_action=DecisionAction.HALT,
                    now_iso=ref_iso,
                    require_human=True,
                    required_quorum_roles=TIER_3_REQUIRED_ROLES,
                )
            )
            has_crypto_approval = len(effective_approvals) > 0
        elif self.allow_unsigned_legacy_approvals and approvals_granted:
            normalized_roles = {
                GovernanceRole.ENGINEERING.value if r == "engineering_owner" else r
                for r in approvals_granted
            }
            effective_approvals = frozenset(normalized_roles)
        else:
            effective_approvals = frozenset()

        # 0b. Sticky PAUSED_PENDING_TIER3 until CAB quorum completes Tier 3 halt
        if (
            session.pending_tier3_restriction
            or effective_stage == RolloutStage.PAUSED_PENDING_TIER3
        ):
            session.seq = next_seq
            missing_t3 = TIER_3_REQUIRED_ROLES - effective_approvals
            if not missing_t3:
                session.pending_tier3_restriction = False
                session.is_terminal_halt = True
                session.current_stage = RolloutStage.HALTED
                session.active_exposure_pct = 0.0
                return self._finalize_decision(
                    epoch=epoch,
                    seq=next_seq,
                    current_stage=RolloutStage.PAUSED_PENDING_TIER3,
                    next_stage=RolloutStage.HALTED,
                    effective_exposure_pct=0.0,
                    action=DecisionAction.HALT,
                    tier=RecoveryTier.TIER_3_HUMAN_APPROVAL,
                    action_enums=(
                        ActionType.DISABLE_FEATURE_FLAG,
                        ActionType.RESTRICT_PAYMENT_OR_CLINICAL_WORKFLOW,
                        ActionType.HALT_ROLLOUT,
                    ),
                    disabled_flags=closure_flags,
                    missing_approvals=frozenset(),
                    verified_signers=verified_signers,
                    risk_score=1.0,
                    reason="Tier 3 CAB quorum verified; regulated workflow restriction and terminal HALT applied",
                    signal=signal,
                    ref_iso=ref_iso,
                    triage=None,
                    guard_verdict=None,
                )
            session.pending_tier3_restriction = True
            session.current_stage = RolloutStage.PAUSED_PENDING_TIER3
            session.active_exposure_pct = 0.0
            return self._finalize_decision(
                epoch=epoch,
                seq=next_seq,
                current_stage=RolloutStage.PAUSED_PENDING_TIER3,
                next_stage=RolloutStage.PAUSED_PENDING_TIER3,
                effective_exposure_pct=0.0,
                action=DecisionAction.HALT,
                tier=RecoveryTier.TIER_3_HUMAN_APPROVAL,
                action_enums=(
                    ActionType.DISABLE_FEATURE_FLAG,
                    ActionType.PAUSE_EXPANSION_PENDING_TIER3_APPROVAL,
                ),
                disabled_flags=closure_flags,
                missing_approvals=missing_t3,
                verified_signers=verified_signers,
                risk_score=1.0,
                reason=f"Canary disabled; holding in PAUSED_PENDING_TIER3 awaiting CAB roles {sorted(missing_t3)}",
                signal=signal,
                ref_iso=ref_iso,
                triage=None,
                guard_verdict=None,
            )

        # 1. Feature flag governance & DAG validation
        compliant, violations = self.flag_validator.validate(
            flag_policy,
            expected_flag_key=signal.feature_flag,
            now_iso=ref_iso,
            flag_registry=flag_registry,
            active_flags=active_flags,
        )
        if not compliant:
            reason = f"Feature flag governance violation: {', '.join(violations)}"
            session.seq = next_seq
            if self.policy_guard.autonomy_mode == AutonomyMode.OBSERVE_ONLY:
                return self._finalize_decision(
                    epoch=epoch,
                    seq=next_seq,
                    current_stage=effective_stage,
                    next_stage=effective_stage,
                    effective_exposure_pct=session.active_exposure_pct,
                    action=DecisionAction.HOLD,
                    tier=RecoveryTier.TIER_1_AUTO,
                    action_enums=(ActionType.OBSERVE_ONLY_ALERT,),
                    disabled_flags=(),
                    missing_approvals=frozenset(),
                    verified_signers=verified_signers,
                    risk_score=1.0,
                    reason=f"[OBSERVE_ONLY] {reason}",
                    signal=signal,
                    ref_iso=ref_iso,
                    triage=None,
                    guard_verdict=None,
                )
            session.is_terminal_halt = True
            session.current_stage = RolloutStage.HALTED
            session.active_exposure_pct = 0.0
            return self._finalize_decision(
                epoch=epoch,
                seq=next_seq,
                current_stage=effective_stage,
                next_stage=RolloutStage.HALTED,
                effective_exposure_pct=0.0,
                action=DecisionAction.HALT,
                tier=RecoveryTier.TIER_1_AUTO,
                action_enums=(ActionType.BLOCK_FLAG_ACTIVATION,),
                disabled_flags=closure_flags,
                missing_approvals=frozenset(),
                verified_signers=verified_signers,
                risk_score=1.0,
                reason=reason,
                signal=signal,
                ref_iso=ref_iso,
                triage=None,
                guard_verdict=None,
            )

        if effective_stage in PROGRESSION_ORDER:
            current_exposure = STAGE_EXPOSURE_PCT[effective_stage]
            session.prior_progression_stage = effective_stage
            session.active_exposure_pct = current_exposure
        else:
            current_exposure = session.active_exposure_pct

        # 2. Multi-signal risk scoring
        risk_score = self.risk_scorer.score(
            signal,
            findings=findings,
            exposure_pct=current_exposure,
            baseline_signal=baseline_signal,
        )

        # 3. Continuous OWASP MASVS v2.1 / NIST SSDF / SLSA / Attestation security gate
        sec_action, sec_reason, force_tier3 = self.security_gate.evaluate(
            findings,
            signal=signal,
            workflow=signal.workflow,
            provenance=provenance,
            attestation=attestation,
            current_stage=effective_stage,
        )

        # 4. Agentic AI triage advisory
        triage = self.triage_advisor.analyze(
            signal,
            risk_score=risk_score,
            baseline_signal=baseline_signal,
            untrusted_notes=(
                tuple(untrusted_diagnostic_notes) + tuple(f.summary for f in findings)
            ),
        )

        # 5. Low-sample gate
        if (
            signal.active_sessions < self.risk_scorer.MIN_SAMPLE_SESSIONS
            and sec_action == DecisionAction.CONTINUE
            and risk_score < 0.28
        ):
            hold_stage = (
                effective_stage
                if effective_stage in PROGRESSION_ORDER
                else session.prior_progression_stage
            )
            session.seq = next_seq
            return self._finalize_decision(
                epoch=epoch,
                seq=next_seq,
                current_stage=effective_stage,
                next_stage=hold_stage,
                effective_exposure_pct=current_exposure,
                action=DecisionAction.HOLD,
                tier=RecoveryTier.NONE,
                action_enums=(ActionType.HOLD_STAGE_INSUFFICIENT_SAMPLE,),
                disabled_flags=(),
                missing_approvals=frozenset(),
                verified_signers=verified_signers,
                risk_score=risk_score,
                reason=(
                    f"Holding {hold_stage.value}: active_sessions={signal.active_sessions} "
                    f"below minimum sample threshold ({self.risk_scorer.MIN_SAMPLE_SESSIONS})"
                ),
                signal=signal,
                ref_iso=ref_iso,
                triage=triage,
                guard_verdict=None,
            )

        has_dependents = len(closure_flags) > 1

        # 6. Bounded 3-tier recovery planning & runtime AgentPolicyGuard verification
        tier, raw_actions, missing_approvals = self.recovery_controller.plan_recovery(
            risk_score=risk_score,
            workflow=signal.workflow,
            security_action=sec_action,
            approvals_granted=effective_approvals,
            force_tier3=force_tier3,
            has_dependent_flags=has_dependents,
        )
        guard_verdict = self.policy_guard.authorize(
            tier=tier,
            proposed_actions=raw_actions,
            missing_approvals=missing_approvals,
            has_explicit_human_approval=has_crypto_approval,
            now_iso=ref_iso,
        )
        enforced_actions = guard_verdict.permitted_actions
        session.seq = next_seq

        # 7. Respect OBSERVE_ONLY mode across all paths (zero state or flag mutations)
        if self.policy_guard.autonomy_mode == AutonomyMode.OBSERVE_ONLY and (
            sec_action != DecisionAction.CONTINUE or risk_score >= 0.28
        ):
            return self._finalize_decision(
                epoch=epoch,
                seq=next_seq,
                current_stage=effective_stage,
                next_stage=effective_stage,
                effective_exposure_pct=current_exposure,
                action=DecisionAction.HOLD,
                tier=tier,
                action_enums=enforced_actions,
                disabled_flags=(),
                missing_approvals=missing_approvals,
                verified_signers=verified_signers,
                risk_score=risk_score,
                reason=f"[OBSERVE_ONLY] {sec_reason if sec_action != DecisionAction.CONTINUE else f'Risk {risk_score:.2f}'} ({guard_verdict.guard_reason})",
                signal=signal,
                ref_iso=ref_iso,
                triage=triage,
                guard_verdict=guard_verdict,
            )

        # 8. State machine transitions honoring `enforced_actions` from `AgentPolicyGuard`
        flag_disable_permitted = ActionType.DISABLE_FEATURE_FLAG in enforced_actions
        halt_permitted = ActionType.HALT_ROLLOUT in enforced_actions

        if sec_action == DecisionAction.HALT or risk_score >= 0.70:
            disabled_flags = closure_flags if flag_disable_permitted else ()
            base_reason = (
                sec_reason
                if sec_action == DecisionAction.HALT
                else f"Risk score {risk_score:.2f} exceeded halt threshold"
            )
            if not guard_verdict.approved and not halt_permitted:
                # Circuit breaker or MANUAL_APPROVAL held automatic mutation: freeze expansion safely
                action = DecisionAction.RESTRICT
                next_stage = RolloutStage.PAUSED
                effective_exposure = 0.0 if flag_disable_permitted else current_exposure
                session.current_stage = next_stage
                session.active_exposure_pct = effective_exposure
                session.consecutive_healthy_windows = 0
                reason = f"{base_reason} ({guard_verdict.guard_reason})"
            elif tier == RecoveryTier.TIER_3_HUMAN_APPROVAL and len(missing_approvals) > 0:
                action = DecisionAction.HALT
                next_stage = RolloutStage.PAUSED_PENDING_TIER3
                effective_exposure = 0.0 if flag_disable_permitted else current_exposure
                session.pending_tier3_restriction = True
                session.current_stage = next_stage
                session.active_exposure_pct = effective_exposure
                session.consecutive_healthy_windows = 0
                reason = (
                    f"{base_reason}; canary disabled, awaiting Tier 3 CAB quorum "
                    f"{sorted(missing_approvals)}"
                )
            else:
                action = DecisionAction.HALT
                next_stage = RolloutStage.HALTED
                effective_exposure = 0.0
                session.is_terminal_halt = True
                session.pending_tier3_restriction = False
                session.current_stage = RolloutStage.HALTED
                session.active_exposure_pct = 0.0
                session.consecutive_healthy_windows = 0
                reason = base_reason

        elif sec_action == DecisionAction.RESTRICT or risk_score >= 0.28:
            action = DecisionAction.RESTRICT
            next_stage = (
                RolloutStage.RESTRICTED
                if sec_action == DecisionAction.RESTRICT
                else RolloutStage.PAUSED
            )
            disabled_flags = closure_flags if flag_disable_permitted else ()
            if flag_disable_permitted and next_stage == RolloutStage.PAUSED:
                effective_exposure = 0.0
            elif next_stage == RolloutStage.RESTRICTED:
                effective_exposure = min(
                    current_exposure, STAGE_EXPOSURE_PCT[RolloutStage.RESTRICTED]
                )
            else:
                effective_exposure = current_exposure

            session.current_stage = next_stage
            session.active_exposure_pct = effective_exposure
            session.consecutive_healthy_windows = 0
            reason = (
                sec_reason
                if sec_action == DecisionAction.RESTRICT
                else f"Risk score {risk_score:.2f} exceeded progressive SLO threshold"
            )
            if not guard_verdict.approved:
                reason = f"{reason} ({guard_verdict.guard_reason})"

        else:
            disabled_flags = ()
            is_recovering = effective_stage in (
                RolloutStage.PAUSED,
                RolloutStage.RESTRICTED,
            )
            if is_recovering and risk_score > self.RESUME_HYSTERESIS_THRESHOLD:
                action = DecisionAction.HOLD
                next_stage = effective_stage
                effective_exposure = current_exposure
                enforced_actions = (ActionType.HOLD_STAGE_SOAK_OR_HYSTERESIS,)
                reason = (
                    f"Hysteresis hold at {effective_stage.value}: risk {risk_score:.2f} > "
                    f"resume threshold {self.RESUME_HYSTERESIS_THRESHOLD:.2f}"
                )
            else:
                session.consecutive_healthy_windows += 1
                healthy_streak = session.consecutive_healthy_windows
                prior_prog = session.prior_progression_stage
                required_windows = (
                    self.min_healthy_windows_to_resume
                    if is_recovering
                    else self.min_healthy_windows_to_advance
                )
                if healthy_streak < required_windows:
                    action = DecisionAction.HOLD
                    next_stage = effective_stage
                    effective_exposure = current_exposure
                    enforced_actions = (ActionType.HOLD_STAGE_SOAK_OR_HYSTERESIS,)
                    reason = (
                        f"Soak window {healthy_streak}/{required_windows} healthy "
                        f"(risk={risk_score:.2f}); holding {effective_stage.value}"
                    )
                else:
                    action = DecisionAction.CONTINUE
                    next_stage = (
                        prior_prog
                        if is_recovering
                        else self._next_progression_stage(effective_stage)
                    )
                    effective_exposure = STAGE_EXPOSURE_PCT[next_stage]
                    enforced_actions = (ActionType.ADVANCE_COHORT,)
                    session.current_stage = next_stage
                    session.prior_progression_stage = next_stage
                    session.active_exposure_pct = effective_exposure
                    session.consecutive_healthy_windows = 0
                    reason = (
                        f"Healthy telemetry (risk={risk_score:.2f}); "
                        f"advancing to {next_stage.value}"
                    )

        session.last_transition_iso = ref_iso
        return self._finalize_decision(
            epoch=epoch,
            seq=next_seq,
            current_stage=effective_stage,
            next_stage=next_stage,
            effective_exposure_pct=effective_exposure,
            action=action,
            tier=tier,
            action_enums=enforced_actions,
            disabled_flags=disabled_flags,
            missing_approvals=missing_approvals,
            verified_signers=verified_signers,
            risk_score=risk_score,
            reason=reason,
            signal=signal,
            ref_iso=ref_iso,
            triage=triage,
            guard_verdict=guard_verdict,
        )

    def _finalize_decision(
        self,
        *,
        epoch: int,
        seq: int,
        current_stage: RolloutStage,
        next_stage: RolloutStage,
        effective_exposure_pct: float,
        action: DecisionAction,
        tier: RecoveryTier,
        action_enums: Sequence[ActionType],
        disabled_flags: Tuple[str, ...],
        missing_approvals: FrozenSet[str],
        verified_signers: Tuple[str, ...],
        risk_score: float,
        reason: str,
        signal: TelemetrySignal,
        ref_iso: str,
        triage: Optional[TriageRecommendation],
        guard_verdict: Optional[PolicyGuardVerdict],
    ) -> ControlDecision:
        action_strings = tuple(a.value for a in action_enums)
        audit = self.audit_log.append(
            release_id=signal.release_id,
            action=action,
            tier=tier,
            risk_score=risk_score,
            reason=reason,
            approvals_required=missing_approvals,
            timestamp=ref_iso,
            current_stage=current_stage,
            next_stage=next_stage,
            platform=signal.platform,
            feature_flag=signal.feature_flag,
            workflow=signal.workflow,
            response_actions=action_strings,
            verified_signers=verified_signers,
        )
        directive = self.directive_issuer.issue(
            epoch=epoch,
            seq=seq,
            issued_at_iso=ref_iso,
            release_id=signal.release_id,
            platform=signal.platform,
            cohort=signal.cohort,
            action=action,
            next_stage=next_stage,
            effective_exposure_pct=effective_exposure_pct,
            risk_score=risk_score,
            tier=tier,
            disabled_flags=disabled_flags,
            safe_mode_required=(
                action == DecisionAction.HALT
                and ActionType.OBSERVE_ONLY_ALERT not in action_enums
            ),
            reason=reason,
        )
        return ControlDecision(
            action=action,
            next_stage=next_stage,
            effective_exposure_pct=effective_exposure_pct,
            risk_score=risk_score,
            recovery_tier=tier,
            response_actions=action_strings,
            disabled_flags=disabled_flags,
            approvals_required=missing_approvals,
            reason=reason,
            audit_entry=audit,
            signed_directive=directive,
            triage_recommendation=triage,
            guard_verdict=guard_verdict,
        )

    @staticmethod
    def _next_progression_stage(current: RolloutStage) -> RolloutStage:
        if current not in PROGRESSION_ORDER:
            raise ValidationError(
                f"Cannot auto-progress non-progression stage {current.value}"
            )
        idx = PROGRESSION_ORDER.index(current)
        return PROGRESSION_ORDER[min(idx + 1, len(PROGRESSION_ORDER) - 1)]
