from __future__ import annotations

import math
import random
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Sequence, Tuple

# Ensure repository root is importable when invoked as `python benchmarks/comparative_eval.py`
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control_plane import (  # noqa: E402
    DecisionAction,
    FeatureFlagPolicy,
    GovernanceRole,
    Platform,
    ReleaseControlPlane,
    RolloutStage,
    SecurityDomain,
    SecurityFinding,
    SecuritySeverity,
    TelemetrySignal,
    WorkflowSensitivity,
)
from control_plane.models import STAGE_EXPOSURE_PCT  # noqa: E402
from control_plane.validation import format_utc_iso  # noqa: E402

WINDOW_MINUTES = 15
TOTAL_WINDOWS = 24  # 6-hour unified evaluation horizon across all three release modes
GLOBAL_SESSIONS_PER_WINDOW = 10_000
MONTE_CARLO_TRIALS = 50
CLIENT_PROPAGATION_DECAY = 0.20  # 80% of active devices apply kill switch within 15m


@dataclass(frozen=True)
class FaultScenario:
    name: str
    platform: Platform
    workflow: WorkflowSensitivity
    fault_start_step: int
    fault_duration_steps: int
    fault_crash_rate: float
    fault_tx_failure_rate: float
    fault_api_error_rate: float
    fault_auth_failure_rate: float
    fault_latency_ms: float
    is_shared_backend_brownout: bool = False
    is_benign_transient_blip: bool = False
    findings: Tuple[SecurityFinding, ...] = ()


@dataclass(frozen=True)
class AggregatedBenchmarkResult:
    scenario: str
    mode: str
    mttd_mean_min: float
    mttc_canary_mean_min: float
    mttc_tier3_workflow_mean_min: float
    peak_exposure_pct: float
    crash_free_session_rate_pct: float
    transaction_success_rate_pct: float
    binary_free_containment_pct: float
    false_positive_intervention_pct: float


def _sample_binomial_rate(rng: random.Random, true_rate: float, sessions: int) -> float:
    """Exact Bernoulli sum for small `n` and Poisson/normal draw for larger cohorts."""
    if sessions <= 0 or true_rate <= 0.0:
        return 0.0
    p = min(1.0, max(0.0, true_rate))
    if sessions <= 250:
        hits = sum(1 for _ in range(sessions) if rng.random() < p)
        return round(hits / sessions, 6)
    std = math.sqrt(p * (1.0 - p) / sessions)
    sampled = rng.gauss(p, std)
    return round(min(1.0, max(0.0, sampled)), 6)


def _simulate_trial(
    scenario: FaultScenario,
    mode: str,
    seed: int,
) -> Tuple[float, float, float, float, float, float, bool, bool]:
    """Runs one seeded trial over a fixed global 10,000-session/window population.

    Compares three distinct operational baselines over the exact same 6-hour horizon:
      1. `Binary-Only Phased Rollout`: Store rollout expands on fixed schedule; store halt
         stops new installs after manual crash alert (3 windows = 45m MTTD), while already-
         updated clients remain on the broken binary until hotfix store review (> 6h).
      2. `Manual Alert + Kill-Switch Flag`: Single-metric velocity alert triggers at
         `crash >= 2.0%` or `tx_fail >= 5.0%` (2 windows = 30m MTTD), followed by on-call
         human triage + manual remote flag disablement (+2 windows = 60m total MTTC).
      3. `Autonomous Control Plane`: Multi-signal risk + MASVS security gate + control-cohort
         diffing + immediate Tier-1 canary disablement (15m MTTC) + realistic +2 window (45m
         total) cryptographic 3-role human CAB sign-off for Tier 3 workflow restriction.
    """
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)

    schedule = (
        RolloutStage.INTERNAL_1_PCT,
        RolloutStage.BETA_5_PCT,
        RolloutStage.REGIONAL_15_PCT,
        RolloutStage.STAGED_50_PCT,
        RolloutStage.FULL_100_PCT,
    )

    plane = ReleaseControlPlane(
        min_healthy_windows_to_advance=2,
        min_healthy_windows_to_resume=2,
    )
    flag = FeatureFlagPolicy(
        flag_key="mission_critical_rollout",
        owner="mobile-platform-lead",
        approved_by="release-cab",
        created_at_iso="2026-12-20T00:00:00Z",
        expires_at_iso="2027-02-15T00:00:00Z",
    )

    stage = RolloutStage.INTERNAL_1_PCT
    target_exposure_pct = STAGE_EXPOSURE_PCT[stage]
    actual_client_exposure_pct = target_exposure_pct

    detected_step: int | None = None
    canary_contained_step: int | None = None
    tier3_approved_step: int | None = None
    manual_alert_step: int | None = None
    intervention_triggered = False

    peak_fault_exposure = 0.0
    total_global_sessions = 0
    total_crashes = 0.0
    total_tx_failures = 0.0

    for step in range(TOTAL_WINDOWS):
        step_iso = format_utc_iso(base_time + timedelta(minutes=step * WINDOW_MINUTES))
        fault_window = (
            scenario.fault_start_step
            <= step
            < (scenario.fault_start_step + scenario.fault_duration_steps)
        )

        if target_exposure_pct < actual_client_exposure_pct:
            gap = actual_client_exposure_pct - target_exposure_pct
            actual_client_exposure_pct = target_exposure_pct + gap * CLIENT_PROPAGATION_DECAY
            if actual_client_exposure_pct - target_exposure_pct < 0.05:
                actual_client_exposure_pct = target_exposure_pct
        else:
            actual_client_exposure_pct = target_exposure_pct

        canary_sessions = int(
            round(GLOBAL_SESSIONS_PER_WINDOW * (actual_client_exposure_pct / 100.0))
        )
        control_sessions = GLOBAL_SESSIONS_PER_WINDOW - canary_sessions

        base_crash = 0.001
        base_tx_fail = 0.002
        base_api_err = (
            0.045 if (fault_window and scenario.is_shared_backend_brownout) else 0.002
        )

        canary_true_crash = scenario.fault_crash_rate if fault_window else base_crash
        canary_true_tx = scenario.fault_tx_failure_rate if fault_window else base_tx_fail
        canary_true_api = scenario.fault_api_error_rate if fault_window else base_api_err
        canary_true_auth = scenario.fault_auth_failure_rate if fault_window else 0.001
        canary_latency = scenario.fault_latency_ms if fault_window else 300.0

        obs_crash = _sample_binomial_rate(rng, canary_true_crash, canary_sessions)
        obs_tx = _sample_binomial_rate(rng, canary_true_tx, canary_sessions)
        obs_api = _sample_binomial_rate(rng, canary_true_api, canary_sessions)
        obs_auth = _sample_binomial_rate(rng, canary_true_auth, canary_sessions)

        ctrl_obs_crash = _sample_binomial_rate(rng, base_crash, control_sessions)
        ctrl_obs_tx = _sample_binomial_rate(
            rng,
            scenario.fault_tx_failure_rate
            if (fault_window and scenario.is_shared_backend_brownout)
            else base_tx_fail,
            control_sessions,
        )
        ctrl_obs_api = _sample_binomial_rate(rng, base_api_err, control_sessions)

        if fault_window:
            peak_fault_exposure = max(peak_fault_exposure, actual_client_exposure_pct)

        total_global_sessions += GLOBAL_SESSIONS_PER_WINDOW
        total_crashes += canary_sessions * obs_crash + control_sessions * ctrl_obs_crash
        total_tx_failures += canary_sessions * obs_tx + control_sessions * ctrl_obs_tx

        if mode == "Binary-Only Phased Rollout":
            if (
                manual_alert_step is None
                and (obs_crash >= 0.02 or obs_tx >= 0.05)
                and canary_sessions >= 50
            ):
                manual_alert_step = step
                detected_step = step + 2
            if detected_step is not None and step >= detected_step:
                intervention_triggered = True
                target_exposure_pct = actual_client_exposure_pct
            else:
                sched_stage = schedule[min(step // 2, len(schedule) - 1)]
                target_exposure_pct = max(
                    target_exposure_pct, STAGE_EXPOSURE_PCT[sched_stage]
                )

        elif mode == "Manual Alert + Kill-Switch Flag":
            if (
                manual_alert_step is None
                and (obs_crash >= 0.02 or obs_tx >= 0.05)
                and canary_sessions >= 50
            ):
                manual_alert_step = step
                detected_step = step + 1
            if detected_step is not None and step >= detected_step + 2:
                intervention_triggered = True
                target_exposure_pct = 0.0
                if canary_contained_step is None:
                    canary_contained_step = step
                    tier3_approved_step = step
            elif not intervention_triggered:
                sched_stage = schedule[min(step // 2, len(schedule) - 1)]
                target_exposure_pct = STAGE_EXPOSURE_PCT[sched_stage]

        elif mode == "Autonomous Control Plane":
            active_findings = scenario.findings if fault_window else ()
            signal = TelemetrySignal(
                release_id=f"rel-{scenario.platform.value}-2.0",
                platform=scenario.platform,
                feature_flag=flag.flag_key,
                cohort=stage.value,
                workflow=scenario.workflow,
                active_sessions=canary_sessions,
                crash_rate=obs_crash,
                p95_latency_ms=canary_latency,
                api_error_rate=obs_api,
                auth_failure_rate=obs_auth,
                transaction_failure_rate=obs_tx,
            )
            baseline_sig = (
                TelemetrySignal(
                    release_id=f"rel-{scenario.platform.value}-baseline",
                    platform=scenario.platform,
                    feature_flag="baseline_control",
                    cohort="control",
                    workflow=scenario.workflow,
                    active_sessions=control_sessions,
                    crash_rate=ctrl_obs_crash,
                    p95_latency_ms=(
                        canary_latency
                        if (fault_window and scenario.is_shared_backend_brownout)
                        else 290.0
                    ),
                    api_error_rate=ctrl_obs_api,
                    auth_failure_rate=0.001,
                    transaction_failure_rate=ctrl_obs_tx,
                )
                if control_sessions >= 50
                else None
            )

            tokens = ()
            if detected_step is not None and step >= detected_step + 2:
                tokens = (
                    plane.approval_authenticator.issue_token(
                        role=GovernanceRole.ENGINEERING,
                        signer_id="eng-lead-1",
                        release_id=signal.release_id,
                        target_action=DecisionAction.HALT,
                        issued_at_iso=step_iso,
                    ),
                    plane.approval_authenticator.issue_token(
                        role=GovernanceRole.SECURITY,
                        signer_id="sec-architect-1",
                        release_id=signal.release_id,
                        target_action=DecisionAction.HALT,
                        issued_at_iso=step_iso,
                    ),
                    plane.approval_authenticator.issue_token(
                        role=GovernanceRole.BUSINESS,
                        signer_id="release-director-1",
                        release_id=signal.release_id,
                        target_action=DecisionAction.HALT,
                        issued_at_iso=step_iso,
                    ),
                )

            decision = plane.evaluate_step(
                current_stage=stage,
                signal=signal,
                flag_policy=flag,
                findings=active_findings,
                approval_tokens=tokens if tokens else None,
                baseline_signal=baseline_sig,
                now_iso=step_iso,
            )

            if decision.action in (DecisionAction.RESTRICT, DecisionAction.HALT):
                if detected_step is None:
                    detected_step = step
                if decision.disabled_flags:
                    intervention_triggered = True
                    if canary_contained_step is None:
                        canary_contained_step = step
                if (
                    decision.next_stage == RolloutStage.HALTED
                    and tier3_approved_step is None
                ):
                    tier3_approved_step = step

            stage = decision.next_stage
            target_exposure_pct = decision.effective_exposure_pct

    if mode == "Autonomous Control Plane":
        if not plane.audit_log.verify_chain(expected_length=TOTAL_WINDOWS):
            raise RuntimeError("Cryptographic audit chain verification failed")

    horizon_min = float(TOTAL_WINDOWS * WINDOW_MINUTES)
    mttd = (
        float(max(1, detected_step - scenario.fault_start_step + 1) * WINDOW_MINUTES)
        if detected_step is not None
        else horizon_min
    )
    mttc_canary = (
        float(
            max(1, canary_contained_step - scenario.fault_start_step + 1)
            * WINDOW_MINUTES
        )
        if canary_contained_step is not None
        else horizon_min
    )
    mttc_tier3 = (
        float(
            max(1, tier3_approved_step - scenario.fault_start_step + 1)
            * WINDOW_MINUTES
        )
        if tier3_approved_step is not None
        else horizon_min
    )

    crash_free_pct = (1.0 - total_crashes / total_global_sessions) * 100.0
    tx_success_pct = (1.0 - total_tx_failures / total_global_sessions) * 100.0
    binary_free_contained = canary_contained_step is not None
    false_positive = scenario.is_benign_transient_blip and intervention_triggered

    return (
        mttd,
        mttc_canary,
        mttc_tier3,
        peak_fault_exposure,
        crash_free_pct,
        tx_success_pct,
        binary_free_contained,
        false_positive,
    )


def evaluate_scenario(scenario: FaultScenario, mode: str) -> AggregatedBenchmarkResult:
    mttds: List[float] = []
    mttc_canaries: List[float] = []
    mttc_tier3s: List[float] = []
    exposures: List[float] = []
    crash_frees: List[float] = []
    tx_succs: List[float] = []
    contained_count = 0
    fp_count = 0

    for trial in range(MONTE_CARLO_TRIALS):
        (
            mttd,
            mttc_c,
            mttc_t3,
            peak_exp,
            cf,
            txs,
            contained,
            fp,
        ) = _simulate_trial(scenario, mode, seed=10_000 + trial * 37)
        mttds.append(mttd)
        mttc_canaries.append(mttc_c)
        mttc_tier3s.append(mttc_t3)
        exposures.append(peak_exp)
        crash_frees.append(cf)
        tx_succs.append(txs)
        if contained:
            contained_count += 1
        if fp:
            fp_count += 1

    n = float(MONTE_CARLO_TRIALS)
    return AggregatedBenchmarkResult(
        scenario=scenario.name,
        mode=mode,
        mttd_mean_min=round(sum(mttds) / n, 1),
        mttc_canary_mean_min=round(sum(mttc_canaries) / n, 1),
        mttc_tier3_workflow_mean_min=round(sum(mttc_tier3s) / n, 1),
        peak_exposure_pct=round(sum(exposures) / n, 2),
        crash_free_session_rate_pct=round(sum(crash_frees) / n, 3),
        transaction_success_rate_pct=round(sum(tx_succs) / n, 3),
        binary_free_containment_pct=round((contained_count / n) * 100.0, 1),
        false_positive_intervention_pct=round((fp_count / n) * 100.0, 1),
    )


def build_scenarios() -> Sequence[FaultScenario]:
    return (
        FaultScenario(
            name="Android Checkout Payment Timeout",
            platform=Platform.ANDROID,
            workflow=WorkflowSensitivity.COMMERCE_CHECKOUT,
            fault_start_step=2,
            fault_duration_steps=20,
            fault_crash_rate=0.035,
            fault_tx_failure_rate=0.085,
            fault_api_error_rate=0.055,
            fault_auth_failure_rate=0.010,
            fault_latency_ms=2200.0,
        ),
        FaultScenario(
            name="iOS Clinical Auth MASVS Critical",
            platform=Platform.IOS,
            workflow=WorkflowSensitivity.REGULATED_CLINICAL,
            fault_start_step=1,
            fault_duration_steps=20,
            fault_crash_rate=0.002,
            fault_tx_failure_rate=0.004,
            fault_api_error_rate=0.003,
            fault_auth_failure_rate=0.004,
            fault_latency_ms=340.0,
            findings=(
                SecurityFinding(
                    finding_id="MASVS-AUTH-002",
                    standard="OWASP-MASVS",
                    severity=SecuritySeverity.CRITICAL,
                    domain=SecurityDomain.CLINICAL_PHI,
                    summary="Token persistence regression detected at release time",
                ),
            ),
        ),
        FaultScenario(
            name="Flutter Cart Startup Crash Spike",
            platform=Platform.FLUTTER,
            workflow=WorkflowSensitivity.COMMERCE_CHECKOUT,
            fault_start_step=3,
            fault_duration_steps=20,
            fault_crash_rate=0.048,
            fault_tx_failure_rate=0.003,
            fault_api_error_rate=0.002,
            fault_auth_failure_rate=0.001,
            fault_latency_ms=320.0,
        ),
        FaultScenario(
            name="React Native Shared Backend Brownout (FPR Test)",
            platform=Platform.REACT_NATIVE,
            workflow=WorkflowSensitivity.COMMERCE_CHECKOUT,
            fault_start_step=2,
            fault_duration_steps=2,
            fault_crash_rate=0.001,
            fault_tx_failure_rate=0.062,
            fault_api_error_rate=0.050,
            fault_auth_failure_rate=0.001,
            fault_latency_ms=1900.0,
            is_shared_backend_brownout=True,
            is_benign_transient_blip=True,
        ),
    )


def main() -> None:
    modes = (
        "Binary-Only Phased Rollout",
        "Manual Alert + Kill-Switch Flag",
        "Autonomous Control Plane",
    )
    print(
        f"Monte Carlo Comparative Evaluation (N={MONTE_CARLO_TRIALS} seeded trials/cell, "
        f"Horizon={TOTAL_WINDOWS * WINDOW_MINUTES}m, "
        f"Global Pool={GLOBAL_SESSIONS_PER_WINDOW:,} sessions/15m)\n"
    )
    print(
        "| Scenario | Mode | MTTD (m) | Canary MTTC (m) | Tier-3 CAB MTTC (m) | "
        "Peak Exposure | Global Crash-Free | Global Tx Success | Binary-Free Contain | False-Positive Halt |"
    )
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for sc in build_scenarios():
        for mode in modes:
            res = evaluate_scenario(sc, mode)
            print(
                f"| {res.scenario} | {res.mode} | {res.mttd_mean_min:.1f} | "
                f"{res.mttc_canary_mean_min:.1f} | {res.mttc_tier3_workflow_mean_min:.1f} | "
                f"{res.peak_exposure_pct:.1f}% | {res.crash_free_session_rate_pct:.3f}% | "
                f"{res.transaction_success_rate_pct:.3f}% | "
                f"{res.binary_free_containment_pct:.0f}% | "
                f"{res.false_positive_intervention_pct:.0f}% |"
            )


if __name__ == "__main__":
    main()
