/// Cross-platform Flutter (Dart) contract for reporting normalized release telemetry
/// and enforcing remote kill switches from the Autonomous Mobile Release Control Plane.
class ReleaseTelemetryPayload {
  final String releaseId;
  final String featureFlag;
  final String cohort;
  final String workflow;
  final int activeSessions;
  final double crashRate;
  final double p95LatencyMs;
  final double apiErrorRate;
  final double authFailureRate;
  final double transactionFailureRate;

  const ReleaseTelemetryPayload({
    required this.releaseId,
    required this.featureFlag,
    required this.cohort,
    required this.workflow,
    required this.activeSessions,
    required this.crashRate,
    required this.p95LatencyMs,
    required this.apiErrorRate,
    required this.authFailureRate,
    required this.transactionFailureRate,
  });
}

enum EnforcementAction { continueRollout, restrict, halt }

class EnforcementDirective {
  final EnforcementAction action;
  final double riskScore;
  final String tier;
  final List<String> disabledFlags;
  final String reason;

  const EnforcementDirective({
    required this.action,
    required this.riskScore,
    required this.tier,
    required this.disabledFlags,
    required this.reason,
  });
}

abstract class ReleaseControlPlaneClient {
  Future<EnforcementDirective> reportTelemetry(ReleaseTelemetryPayload payload);
  bool isFeatureEnabled(String flagKey);
  void applyKillSwitch(String flagKey);
}
