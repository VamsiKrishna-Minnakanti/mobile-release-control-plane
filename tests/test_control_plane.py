import unittest

from control_plane import (
    DecisionAction,
    FeatureFlagPolicy,
    Platform,
    RecoveryTier,
    ReleaseControlPlane,
    RolloutStage,
    SecurityDomain,
    SecurityFinding,
    SecuritySeverity,
    TelemetrySignal,
    WorkflowSensitivity,
)


class ReleaseControlPlaneTest(unittest.TestCase):
    def setUp(self) -> None:
        self.plane = ReleaseControlPlane()
        self.valid_flag = FeatureFlagPolicy(
            flag_key="checkout_v2_flow",
            owner="mobile-platform-lead",
            approved_by="release-cab",
            expires_at_iso="2027-06-01T00:00:00Z",
        )

    def test_healthy_release_advances_progressively(self) -> None:
        signal = TelemetrySignal(
            release_id="app-5.28.0",
            platform=Platform.ANDROID,
            feature_flag="checkout_v2_flow",
            cohort="internal",
            workflow=WorkflowSensitivity.COMMERCE_CHECKOUT,
            active_sessions=800,
            crash_rate=0.001,
            p95_latency_ms=320.0,
            api_error_rate=0.002,
            auth_failure_rate=0.001,
            transaction_failure_rate=0.002,
        )
        decision = self.plane.evaluate_step(
            current_stage=RolloutStage.INTERNAL_1_PCT,
            signal=signal,
            flag_policy=self.valid_flag,
            now_iso="2026-12-23T12:00:00Z",
        )
        self.assertEqual(decision.action, DecisionAction.CONTINUE)
        self.assertEqual(decision.next_stage, RolloutStage.BETA_5_PCT)
        self.assertEqual(decision.recovery_tier, RecoveryTier.NONE)
        self.assertTrue(self.plane.audit_log.verify_chain())

    def test_critical_masvs_finding_halts_immediately(self) -> None:
        signal = TelemetrySignal(
            release_id="app-5.28.1",
            platform=Platform.IOS,
            feature_flag="checkout_v2_flow",
            cohort="beta",
            workflow=WorkflowSensitivity.REGULATED_CLINICAL,
            active_sessions=1200,
            crash_rate=0.001,
            p95_latency_ms=280.0,
            api_error_rate=0.001,
            auth_failure_rate=0.001,
            transaction_failure_rate=0.001,
        )
        finding = SecurityFinding(
            finding_id="MASVS-AUTH-001",
            standard="OWASP-MASVS",
            severity=SecuritySeverity.CRITICAL,
            domain=SecurityDomain.CLINICAL_PHI,
            summary="Unencrypted session token cached on device",
        )
        decision = self.plane.evaluate_step(
            current_stage=RolloutStage.BETA_5_PCT,
            signal=signal,
            flag_policy=self.valid_flag,
            findings=(finding,),
            now_iso="2026-12-23T12:05:00Z",
        )
        self.assertEqual(decision.action, DecisionAction.HALT)
        self.assertEqual(decision.next_stage, RolloutStage.HALTED)
        self.assertEqual(decision.recovery_tier, RecoveryTier.TIER_3_HUMAN_APPROVAL)
        self.assertEqual(decision.approvals_required, frozenset({"engineering", "security", "business"}))

    def test_tier3_approvals_unlock_regulated_workflow_restriction(self) -> None:
        signal = TelemetrySignal(
            release_id="app-5.28.2",
            platform=Platform.FLUTTER,
            feature_flag="checkout_v2_flow",
            cohort="regional",
            workflow=WorkflowSensitivity.COMMERCE_CHECKOUT,
            active_sessions=1500,
            crash_rate=0.045,
            p95_latency_ms=2400.0,
            api_error_rate=0.06,
            auth_failure_rate=0.02,
            transaction_failure_rate=0.09,
            fallback_available=False,
        )
        decision = self.plane.evaluate_step(
            current_stage=RolloutStage.REGIONAL_15_PCT,
            signal=signal,
            flag_policy=self.valid_flag,
            approvals_granted=frozenset({"engineering", "security", "business"}),
            now_iso="2026-12-23T12:10:00Z",
        )
        self.assertEqual(decision.action, DecisionAction.HALT)
        self.assertEqual(decision.approvals_required, frozenset())
        self.assertIn("restrict_payment_or_clinical_workflow", decision.response_actions)

    def test_expired_feature_flag_blocked_by_governance(self) -> None:
        expired = FeatureFlagPolicy(
            flag_key="legacy_flag",
            owner="mobile-platform-lead",
            approved_by="release-cab",
            expires_at_iso="2026-01-01T00:00:00Z",
        )
        signal = TelemetrySignal(
            release_id="app-5.28.3",
            platform=Platform.REACT_NATIVE,
            feature_flag="legacy_flag",
            cohort="internal",
            workflow=WorkflowSensitivity.GENERAL_UI,
            active_sessions=500,
            crash_rate=0.0,
            p95_latency_ms=200.0,
            api_error_rate=0.0,
            auth_failure_rate=0.0,
            transaction_failure_rate=0.0,
        )
        decision = self.plane.evaluate_step(
            current_stage=RolloutStage.INTERNAL_1_PCT,
            signal=signal,
            flag_policy=expired,
            now_iso="2026-12-23T12:15:00Z",
        )
        self.assertEqual(decision.action, DecisionAction.HALT)
        self.assertIn("flag_expired", decision.reason)

    def test_audit_chain_integrity(self) -> None:
        signal = TelemetrySignal(
            release_id="app-5.28.4",
            platform=Platform.ANDROID,
            feature_flag="checkout_v2_flow",
            cohort="internal",
            workflow=WorkflowSensitivity.GENERAL_UI,
            active_sessions=400,
            crash_rate=0.025,
            p95_latency_ms=1300.0,
            api_error_rate=0.03,
            auth_failure_rate=0.01,
            transaction_failure_rate=0.04,
        )
        decision = self.plane.evaluate_step(
            current_stage=RolloutStage.INTERNAL_1_PCT,
            signal=signal,
            flag_policy=self.valid_flag,
            now_iso="2026-12-23T12:20:00Z",
        )
        self.assertEqual(decision.action, DecisionAction.RESTRICT)
        self.assertEqual(decision.recovery_tier, RecoveryTier.TIER_1_AUTO)
        self.assertTrue(self.plane.audit_log.verify_chain())


if __name__ == "__main__":
    unittest.main()
