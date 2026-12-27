from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import FrozenSet, List, Mapping, Sequence, Tuple

from .models import ActionType, AutonomyMode, DecisionAction, RecoveryTier, TelemetrySignal
from .validation import (
    ValidationError,
    detect_prompt_injection_signals,
    parse_utc_iso,
    require_rate,
    require_strict_int,
    sanitize_untrusted_text,
)

TIER_ALLOWED_ACTIONS: Mapping[RecoveryTier, FrozenSet[ActionType]] = MappingProxyType(
    {
        RecoveryTier.NONE: frozenset(
            {
                ActionType.ADVANCE_COHORT,
                ActionType.HOLD_STAGE_INSUFFICIENT_SAMPLE,
                ActionType.HOLD_STAGE_SOAK_OR_HYSTERESIS,
                ActionType.OBSERVE_ONLY_ALERT,
            }
        ),
        RecoveryTier.TIER_1_AUTO: frozenset(
            {
                ActionType.OBSERVE_ONLY_ALERT,
                ActionType.BLOCK_FLAG_ACTIVATION,
                ActionType.BLOCK_UNVERIFIED_PROVENANCE,
                ActionType.QUARANTINE_UNATTESTED_TELEMETRY,
                ActionType.PAUSE_COHORT_EXPANSION,
                ActionType.DISABLE_FEATURE_FLAG,
                ActionType.CASCADE_DISABLE_DEPENDENT_FLAGS,
                ActionType.REVERT_REMOTE_CONFIG,
            }
        ),
        RecoveryTier.TIER_2_AUTO_ACK: frozenset(
            {
                ActionType.OBSERVE_ONLY_ALERT,
                ActionType.PAUSE_COHORT_EXPANSION,
                ActionType.DISABLE_FEATURE_FLAG,
                ActionType.CASCADE_DISABLE_DEPENDENT_FLAGS,
                ActionType.REDIRECT_USER_COHORTS,
                ActionType.DISABLE_FAULTY_SDK,
                ActionType.ADJUST_DEPENDENCY_PARAMS,
                ActionType.HALT_ROLLOUT,
            }
        ),
        RecoveryTier.TIER_3_HUMAN_APPROVAL: frozenset(
            {
                ActionType.OBSERVE_ONLY_ALERT,
                ActionType.PAUSE_COHORT_EXPANSION,
                ActionType.PAUSE_EXPANSION_PENDING_TIER3_APPROVAL,
                ActionType.DISABLE_FEATURE_FLAG,
                ActionType.CASCADE_DISABLE_DEPENDENT_FLAGS,
                ActionType.RESTRICT_PAYMENT_OR_CLINICAL_WORKFLOW,
                ActionType.HALT_ROLLOUT,
                ActionType.ESCALATE_CIRCUIT_BREAKER_TO_HUMAN,
            }
        ),
    }
)


@dataclass(frozen=True)
class TriageRecommendation:
    """Structured, schema-validated AI triage advisory output (advisory-only, never self-executing)."""

    release_id: str
    hypothesis: str
    suggested_action: DecisionAction
    confidence: float
    attributable_to_release: bool
    prompt_injection_flags: Tuple[str, ...]
    sanitized_notes_count: int = 0
    advisory_only: bool = True


@dataclass(frozen=True)
class PolicyGuardVerdict:
    approved: bool
    permitted_actions: Tuple[ActionType, ...]
    blocked_actions: Tuple[ActionType, ...]
    circuit_breaker_tripped: bool
    guard_reason: str


class AgenticTriageAdvisor:
    """Deterministic/hybrid AI incident-triage boundary defending against indirect prompt injection."""

    def analyze(
        self,
        signal: TelemetrySignal,
        *,
        risk_score: float,
        baseline_signal: TelemetrySignal | None = None,
        untrusted_notes: Sequence[str] = (),
    ) -> TriageRecommendation:
        checked_score = require_rate(risk_score, "risk_score")

        injection_hits: list[str] = []
        cleaned_count = 0
        for idx, raw_note in enumerate(untrusted_notes):
            if not isinstance(raw_note, str):
                raise ValidationError(f"untrusted_notes[{idx}] must be a string")
            cleaned = sanitize_untrusted_text(
                raw_note, f"note_{idx}", max_len=500, allow_empty=True
            )
            if cleaned:
                cleaned_count += 1
            hits = detect_prompt_injection_signals(raw_note)
            if hits:
                injection_hits.extend(f"note_{idx}:{h}" for h in hits)

        attributable = True
        if (
            baseline_signal is not None
            and baseline_signal.active_sessions >= 50
            and baseline_signal.platform == signal.platform
        ):
            crash_delta = signal.crash_rate - baseline_signal.crash_rate
            api_delta = signal.api_error_rate - baseline_signal.api_error_rate
            auth_delta = signal.auth_failure_rate - baseline_signal.auth_failure_rate
            tx_delta = signal.transaction_failure_rate - baseline_signal.transaction_failure_rate
            latency_delta = signal.p95_latency_ms - baseline_signal.p95_latency_ms
            if (
                api_delta < 0.008
                and auth_delta < 0.005
                and tx_delta < 0.008
                and crash_delta < 0.003
                and latency_delta < 400.0
                and (
                    baseline_signal.api_error_rate >= 0.03
                    or baseline_signal.transaction_failure_rate >= 0.03
                )
            ):
                attributable = False

        if injection_hits:
            return TriageRecommendation(
                release_id=signal.release_id,
                hypothesis=(
                    "Untrusted diagnostic text triggered prompt-injection guard; "
                    "ignoring embedded directives and deferring to deterministic SLO policy."
                ),
                suggested_action=(
                    DecisionAction.RESTRICT if checked_score < 0.70 else DecisionAction.HALT
                ),
                confidence=0.99,
                attributable_to_release=attributable,
                prompt_injection_flags=tuple(injection_hits),
                sanitized_notes_count=cleaned_count,
                advisory_only=True,
            )

        if not attributable:
            return TriageRecommendation(
                release_id=signal.release_id,
                hypothesis=(
                    "Control cohort exhibits matching backend error elevation; "
                    "hold cohort expansion without tripping global feature kill switches."
                ),
                suggested_action=DecisionAction.HOLD,
                confidence=0.88,
                attributable_to_release=False,
                prompt_injection_flags=(),
                sanitized_notes_count=cleaned_count,
                advisory_only=True,
            )

        if checked_score >= 0.70:
            action = DecisionAction.HALT
            hypothesis = "Severe release-isolated SLO or security breach; contain cohort immediately."
        elif checked_score >= 0.28:
            action = DecisionAction.RESTRICT
            hypothesis = (
                "Moderate release-specific degradation; freeze expansion and disable canary flag."
            )
        else:
            action = DecisionAction.CONTINUE
            hypothesis = "Canary telemetry within SLO bounds relative to control baseline."

        return TriageRecommendation(
            release_id=signal.release_id,
            hypothesis=hypothesis,
            suggested_action=action,
            confidence=0.92 if signal.active_sessions >= 100 else 0.65,
            attributable_to_release=True,
            prompt_injection_flags=(),
            sanitized_notes_count=cleaned_count,
            advisory_only=True,
        )


class AgentPolicyGuard:
    """Enforces bounded autonomy, closed ActionType allowlists, and blast-radius circuit breakers."""

    def __init__(
        self,
        *,
        autonomy_mode: AutonomyMode = AutonomyMode.BOUNDED_AUTONOMOUS,
        max_auto_mutations_per_window: int = 5,
        window_minutes: int = 60,
    ) -> None:
        if not isinstance(autonomy_mode, AutonomyMode):
            raise ValidationError(f"autonomy_mode must be AutonomyMode, got {autonomy_mode!r}")
        require_strict_int(max_auto_mutations_per_window, "max_auto_mutations_per_window", minimum=0)
        require_strict_int(window_minutes, "window_minutes", minimum=1)
        self.autonomy_mode = autonomy_mode
        self.max_auto_mutations_per_window = max_auto_mutations_per_window
        self.window_minutes = window_minutes
        self._lock = threading.Lock()
        self._mutation_timestamps: List[datetime] = []

    def authorize(
        self,
        *,
        tier: RecoveryTier,
        proposed_actions: Sequence[ActionType],
        missing_approvals: FrozenSet[str],
        has_explicit_human_approval: bool = False,
        now_iso: str,
    ) -> PolicyGuardVerdict:
        now_dt = parse_utc_iso(now_iso, "now_iso")
        allowed_set = TIER_ALLOWED_ACTIONS.get(tier, frozenset())

        permitted: list[ActionType] = []
        blocked: list[ActionType] = []

        for act in proposed_actions:
            if act not in allowed_set:
                blocked.append(act)
                continue
            if (
                act == ActionType.RESTRICT_PAYMENT_OR_CLINICAL_WORKFLOW
                and len(missing_approvals) > 0
            ):
                blocked.append(act)
                continue
            permitted.append(act)

        passive_actions = (
            ActionType.ADVANCE_COHORT,
            ActionType.HOLD_STAGE_INSUFFICIENT_SAMPLE,
            ActionType.HOLD_STAGE_SOAK_OR_HYSTERESIS,
            ActionType.OBSERVE_ONLY_ALERT,
        )

        if self.autonomy_mode == AutonomyMode.OBSERVE_ONLY:
            non_passive = [a for a in permitted if a not in passive_actions]
            if non_passive:
                return PolicyGuardVerdict(
                    approved=False,
                    permitted_actions=(ActionType.OBSERVE_ONLY_ALERT,),
                    blocked_actions=tuple(proposed_actions),
                    circuit_breaker_tripped=False,
                    guard_reason="AutonomyMode.OBSERVE_ONLY blocks state-mutating actions",
                )

        if (
            self.autonomy_mode == AutonomyMode.MANUAL_APPROVAL
            and not has_explicit_human_approval
            and any(a not in passive_actions for a in permitted)
        ):
            return PolicyGuardVerdict(
                approved=False,
                permitted_actions=(ActionType.PAUSE_COHORT_EXPANSION,),
                blocked_actions=tuple(
                    a for a in permitted if a != ActionType.PAUSE_COHORT_EXPANSION
                ),
                circuit_breaker_tripped=False,
                guard_reason="AutonomyMode.MANUAL_APPROVAL requires explicit cryptographic approval",
            )

        is_auto_mutation = any(
            a
            in (
                ActionType.DISABLE_FEATURE_FLAG,
                ActionType.CASCADE_DISABLE_DEPENDENT_FLAGS,
                ActionType.REVERT_REMOTE_CONFIG,
                ActionType.REDIRECT_USER_COHORTS,
                ActionType.DISABLE_FAULTY_SDK,
            )
            for a in permitted
        )

        if is_auto_mutation and not has_explicit_human_approval:
            with self._lock:
                cutoff = now_dt - timedelta(minutes=self.window_minutes)
                self._mutation_timestamps = [
                    ts for ts in self._mutation_timestamps if ts > cutoff
                ]
                if len(self._mutation_timestamps) >= self.max_auto_mutations_per_window:
                    return PolicyGuardVerdict(
                        approved=False,
                        permitted_actions=(
                            ActionType.PAUSE_COHORT_EXPANSION,
                            ActionType.ESCALATE_CIRCUIT_BREAKER_TO_HUMAN,
                        ),
                        blocked_actions=tuple(permitted),
                        circuit_breaker_tripped=True,
                        guard_reason=(
                            f"Autonomous blast-radius circuit breaker tripped "
                            f"(>={self.max_auto_mutations_per_window} mutations/{self.window_minutes}m)"
                        ),
                    )
                self._mutation_timestamps.append(now_dt)

        return PolicyGuardVerdict(
            approved=len(blocked) == 0,
            permitted_actions=tuple(permitted),
            blocked_actions=tuple(blocked),
            circuit_breaker_tripped=False,
            guard_reason="Policy guard verified tier allowlist and blast-radius bounds",
        )
