/**
 * Canonical React Native (TypeScript) contract for the Autonomous Mobile Release Control Plane.
 *
 * Matches the wire schema of Android (Kotlin), iOS (Swift), Flutter (Dart),
 * and Python `SignedClientDirective.to_wire_dict()`.
 */
export type MobilePlatform = "android" | "ios" | "flutter" | "react_native";

export type WorkflowSensitivity =
  | "general_ui"
  | "commerce_checkout"
  | "regulated_clinical";

export type DirectiveAction = "continue" | "hold" | "restrict" | "halt";

export interface DeviceAttestationEnvelope {
  readonly provider: "play_integrity" | "app_attest";
  readonly nonce: string;
  readonly tokenOrAssertion: string;
  readonly keyId?: string;
  readonly counter?: number;
}

export interface DeviceSessionEventPayload {
  readonly releaseId: string;
  readonly buildVersion: string;
  readonly platform: MobilePlatform;
  readonly osVersion: string;
  readonly deviceTier: string;
  readonly region: string;
  readonly featureFlag: string;
  readonly cohort: string;
  readonly workflow: WorkflowSensitivity;
  readonly crashed: boolean;
  readonly latencyMs: number;
  readonly apiError: boolean;
  readonly authFailure: boolean;
  readonly transactionAttempted: boolean;
  readonly transactionFailed: boolean;
  readonly abandoned?: boolean;
  readonly supportIncident?: boolean;
  readonly attestation?: DeviceAttestationEnvelope;
}

export interface SignedClientDirective {
  readonly directiveId: string;
  readonly schemaVersion: string;
  readonly epoch: number;
  readonly seq: number;
  readonly issuedAtIso: string;
  readonly expiresAtIso: string;
  readonly releaseId: string;
  readonly platform: MobilePlatform;
  readonly cohort: string;
  readonly action: DirectiveAction;
  readonly nextStage: string;
  readonly effectiveExposurePct: number;
  readonly riskScore: number;
  readonly tier: string;
  readonly disabledFlags: readonly string[];
  readonly safeModeRequired: boolean;
  readonly reason: string;
  readonly keyId: string;
  readonly signatureHex: string;
}

export interface EnforcementReceipt {
  readonly directiveId: string;
  readonly epoch: number;
  readonly seq: number;
  readonly appliedFlagsDisabled: readonly string[];
  readonly safeModeEntered: boolean;
  readonly appliedAtIso: string;
}

export interface ReleaseControlPlaneClient {
  enterSafeModeIfCrashLoopDetected(maxConsecutiveBootCrashes?: number): boolean;
  recordSessionEvent(event: DeviceSessionEventPayload): Promise<void>;
  syncSignedDirective(): Promise<EnforcementReceipt>;
  isFeatureEnabled(
    flagKey: string,
    workflow: WorkflowSensitivity,
    defaultValue?: boolean
  ): boolean;
  applySignedDirective(directive: SignedClientDirective): EnforcementReceipt;
}
