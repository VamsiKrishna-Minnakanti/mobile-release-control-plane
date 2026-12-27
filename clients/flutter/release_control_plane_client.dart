/// Canonical Flutter (Dart 3) contract for the Autonomous Mobile Release Control Plane.
///
/// Matches the wire schema of Android (Kotlin), iOS (Swift), React Native (TypeScript),
/// and Python `SignedClientDirective.to_wire_dict()`.
enum MobilePlatform {
  android('android'),
  ios('ios'),
  flutter('flutter'),
  reactNative('react_native');

  final String wireValue;
  const MobilePlatform(this.wireValue);
}

enum WorkflowSensitivity {
  generalUi('general_ui'),
  commerceCheckout('commerce_checkout'),
  regulatedClinical('regulated_clinical');

  final String wireValue;
  const WorkflowSensitivity(this.wireValue);
}

enum DirectiveAction {
  continueRollout('continue'),
  hold('hold'),
  restrict('restrict'),
  halt('halt');

  final String wireValue;
  const DirectiveAction(this.wireValue);
}

class DeviceAttestationEnvelope {
  final String provider;
  final String nonce;
  final String tokenOrAssertion;

  const DeviceAttestationEnvelope({
    required this.provider,
    required this.nonce,
    required this.tokenOrAssertion,
  });
}

class DeviceSessionEventPayload {
  final String releaseId;
  final String buildVersion;
  final MobilePlatform platform;
  final String osVersion;
  final String deviceTier;
  final String region;
  final String featureFlag;
  final String cohort;
  final WorkflowSensitivity workflow;
  final bool crashed;
  final double latencyMs;
  final bool apiError;
  final bool authFailure;
  final bool transactionAttempted;
  final bool transactionFailed;
  final bool abandoned;
  final bool supportIncident;
  final DeviceAttestationEnvelope? attestation;

  const DeviceSessionEventPayload({
    required this.releaseId,
    required this.buildVersion,
    this.platform = MobilePlatform.flutter,
    required this.osVersion,
    required this.deviceTier,
    required this.region,
    required this.featureFlag,
    required this.cohort,
    required this.workflow,
    required this.crashed,
    required this.latencyMs,
    required this.apiError,
    required this.authFailure,
    required this.transactionAttempted,
    required this.transactionFailed,
    this.abandoned = false,
    this.supportIncident = false,
    this.attestation,
  });
}

class SignedClientDirective {
  final String directiveId;
  final String schemaVersion;
  final int epoch;
  final int seq;
  final String issuedAtIso;
  final String expiresAtIso;
  final String releaseId;
  final MobilePlatform platform;
  final String cohort;
  final DirectiveAction action;
  final String nextStage;
  final double effectiveExposurePct;
  final double riskScore;
  final String tier;
  final List<String> disabledFlags;
  final bool safeModeRequired;
  final String reason;
  final String keyId;
  final String signatureHex;

  const SignedClientDirective({
    required this.directiveId,
    required this.schemaVersion,
    required this.epoch,
    required this.seq,
    required this.issuedAtIso,
    required this.expiresAtIso,
    required this.releaseId,
    required this.platform,
    required this.cohort,
    required this.action,
    required this.nextStage,
    required this.effectiveExposurePct,
    required this.riskScore,
    required this.tier,
    required this.disabledFlags,
    required this.safeModeRequired,
    required this.reason,
    required this.keyId,
    required this.signatureHex,
  });
}

class EnforcementReceipt {
  final String directiveId;
  final int epoch;
  final int seq;
  final List<String> appliedFlagsDisabled;
  final bool safeModeEntered;
  final String appliedAtIso;

  const EnforcementReceipt({
    required this.directiveId,
    required this.epoch,
    required this.seq,
    required this.appliedFlagsDisabled,
    required this.safeModeEntered,
    required this.appliedAtIso,
  });
}

abstract class ReleaseControlPlaneClient {
  bool enterSafeModeIfCrashLoopDetected({int maxConsecutiveBootCrashes = 2});
  Future<void> recordSessionEvent(DeviceSessionEventPayload event);
  Future<EnforcementReceipt> syncSignedDirective();
  bool isFeatureEnabled(
    String flagKey, {
    required WorkflowSensitivity workflow,
    bool defaultValue = false,
  });
  EnforcementReceipt applySignedDirective(SignedClientDirective directive);
}
