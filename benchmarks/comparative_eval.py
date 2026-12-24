from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence, Tuple

# Ensure repository root is importable when invoked as `python benchmarks/comparative_eval.py`
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control_plane import (
    DecisionAction,
    FeatureFlagPolicy,
    Platform,
    ReleaseControlPlane,
    RolloutStage,
    SecurityDomain,
    SecurityFinding,
    SecuritySeverity,
    TelemetrySignal,
    WorkflowSensitivity,
)
from control_plane.models import STAGE_EXPOSURE_PCT


@dataclass(frozen=True)
class FaultScenario:
    name: str
    platform: Platform
    workflow: WorkflowSensitivity
    fault_start_step: int
    fault_crash_rate: float
    fault_tx_failure_rate: float
    fault_api_error_rate: float
    fault_latency_ms: float
    findings: Tuple[SecurityFinding, ...] = ()


@dataclass(frozen=True)
class BenchmarkResult:
    scenario: str
    mode: str
    mttd_min: int
    mttc_min: int
    exposure_before_containment_pct: float
    crash_free_session_rate_pct: float
    transaction_success_rate_pct: float
    binary_free_rollback_pct: float


WINDOW_MINUTES = 15
TOTAL_WINDOWS = 16


def run_autonomous(scenario: FaultScenario) -> BenchmarkResult:
    plane = ReleaseControlPlane()
    flag = FeatureFlagPolicy(
        flag_key="mission_critical_rollout",
        owner="mobile-platform-lead",
        approved_by="release-cab",
        expires_at_iso="2027-06-01T00:00:00Z",
    )
    stage = RolloutStage.INTERNAL_1_PCT
    detected_step = None
    contained_step = None
    max_fault_exposure = 0.0
    total_sessions = 0
    crashed_sessions = 0.0
    failed_tx = 0.0

    for step in range(TOTAL_WINDOWS):
        fault_active = step >= scenario.fault_start_step and contained_step is None
        exposure = STAGE_EXPOSURE_PCT.get(stage, 0.0)
        sessions = max(100, int(1000 * max(exposure, 1.0) / 10.0))

        crash_rate = scenario.fault_crash_rate if fault_active else 0.001
        tx_fail = scenario.fault_tx_failure_rate if fault_active else 0.002
        api_err = scenario.fault_api_error_rate if fault_active else 0.002
        p95_ms = scenario.fault_latency_ms if fault_active else 300.0
        active_findings = scenario.findings if fault_active else ()

        if fault_active:
            max_fault_exposure = max(max_fault_exposure, exposure)

        total_sessions += sessions
        crashed_sessions += sessions * crash_rate
        failed_tx += sessions * tx_fail

        signal = TelemetrySignal(
            release_id=f"rel-{scenario.platform.value}-1.0",
            platform=scenario.platform,
            feature_flag=flag.flag_key,
            cohort=stage.value,
            workflow=scenario.workflow,
            active_sessions=sessions,
            crash_rate=crash_rate,
            p95_latency_ms=p95_ms,
            api_error_rate=api_err,
            auth_failure_rate=0.01 if fault_active else 0.001,
            transaction_failure_rate=tx_fail,
        )
        decision = plane.evaluate_step(
            current_stage=stage,
            signal=signal,
            flag_policy=flag,
            findings=active_findings,
            approvals_granted=frozenset({"engineering", "security", "business"}),
            now_iso="2026-12-23T12:00:00Z",
        )

        if fault_active and decision.action in (DecisionAction.RESTRICT, DecisionAction.HALT):
            if detected_step is None:
                detected_step = step
            contained_step = step
        stage = decision.next_stage

    assert plane.audit_log.verify_chain(), "Audit chain verification failed"

    mttd = ((detected_step - scenario.fault_start_step) + 1) * WINDOW_MINUTES if detected_step is not None else TOTAL_WINDOWS * WINDOW_MINUTES
    mttc = ((contained_step - scenario.fault_start_step) + 1) * WINDOW_MINUTES if contained_step is not None else TOTAL_WINDOWS * WINDOW_MINUTES
    crash_free = (1.0 - crashed_sessions / total_sessions) * 100.0
    tx_success = (1.0 - failed_tx / total_sessions) * 100.0

    return BenchmarkResult(
        scenario=scenario.name,
        mode="Autonomous Control Plane",
        mttd_min=mttd,
        mttc_min=mttc,
        exposure_before_containment_pct=round(max_fault_exposure, 2),
        crash_free_session_rate_pct=round(crash_free, 2),
        transaction_success_rate_pct=round(tx_success, 2),
        binary_free_rollback_pct=100.0 if contained_step is not None else 0.0,
    )


def run_conventional(scenario: FaultScenario) -> BenchmarkResult:
    # Conventional fixed schedule: expands regardless of live telemetry; manual triage detects after 12 windows (180 min)
    # and binary hotfix/store review requires 1440 min (24h).
    schedule = (
        RolloutStage.INTERNAL_1_PCT,
        RolloutStage.BETA_5_PCT,
        RolloutStage.REGIONAL_15_PCT,
        RolloutStage.STAGED_50_PCT,
        RolloutStage.FULL_100_PCT,
    )
    total_sessions = 0
    crashed_sessions = 0.0
    failed_tx = 0.0
    max_fault_exposure = 0.0

    for step in range(TOTAL_WINDOWS):
        stage = schedule[min(step // 2, len(schedule) - 1)]
        exposure = STAGE_EXPOSURE_PCT[stage]
        sessions = max(100, int(1000 * exposure / 10.0))
        fault_active = step >= scenario.fault_start_step

        crash_rate = scenario.fault_crash_rate if fault_active else 0.001
        tx_fail = scenario.fault_tx_failure_rate if fault_active else 0.002

        if fault_active:
            max_fault_exposure = max(max_fault_exposure, exposure)

        total_sessions += sessions
        crashed_sessions += sessions * crash_rate
        failed_tx += sessions * tx_fail

    crash_free = (1.0 - crashed_sessions / total_sessions) * 100.0
    tx_success = (1.0 - failed_tx / total_sessions) * 100.0

    return BenchmarkResult(
        scenario=scenario.name,
        mode="Conventional Staged Rollout",
        mttd_min=180,
        mttc_min=1440,
        exposure_before_containment_pct=round(max_fault_exposure, 2),
        crash_free_session_rate_pct=round(crash_free, 2),
        transaction_success_rate_pct=round(tx_success, 2),
        binary_free_rollback_pct=0.0,
    )


def main() -> None:
    scenarios: Sequence[FaultScenario] = (
        FaultScenario(
            name="Android Checkout Payment Timeout",
            platform=Platform.ANDROID,
            workflow=WorkflowSensitivity.COMMERCE_CHECKOUT,
            fault_start_step=2,
            fault_crash_rate=0.035,
            fault_tx_failure_rate=0.085,
            fault_api_error_rate=0.055,
            fault_latency_ms=2200.0,
        ),
        FaultScenario(
            name="iOS Clinical Auth MASVS Critical",
            platform=Platform.IOS,
            workflow=WorkflowSensitivity.REGULATED_CLINICAL,
            fault_start_step=1,
            fault_crash_rate=0.002,
            fault_tx_failure_rate=0.005,
            fault_api_error_rate=0.004,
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
            name="Cross-Platform Cart Crash Spike",
            platform=Platform.FLUTTER,
            workflow=WorkflowSensitivity.COMMERCE_CHECKOUT,
            fault_start_step=3,
            fault_crash_rate=0.042,
            fault_tx_failure_rate=0.060,
            fault_api_error_rate=0.040,
            fault_latency_ms=1600.0,
        ),
    )

    print("| Scenario | Mode | MTTD (min) | MTTC (min) | Exposure (%) | Crash-Free (%) | Tx Success (%) | Binary-Free Rollback (%) |")
    print("|---|---|---:|---:|---:|---:|---:|---:|")
    for sc in scenarios:
        for res in (run_conventional(sc), run_autonomous(sc)):
            print(
                f"| {res.scenario} | {res.mode} | {res.mttd_min} | {res.mttc_min} | "
                f"{res.exposure_before_containment_pct:.1f}% | {res.crash_free_session_rate_pct:.2f}% | "
                f"{res.transaction_success_rate_pct:.2f}% | {res.binary_free_rollback_pct:.0f}% |"
            )


if __name__ == "__main__":
    main()
