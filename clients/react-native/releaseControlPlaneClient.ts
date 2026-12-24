/**
 * Cross-platform React Native (TypeScript) contract for reporting normalized release telemetry
 * and enforcing remote kill switches from the Autonomous Mobile Release Control Plane.
 */
export interface ReleaseTelemetryPayload {
  releaseId: string;
  featureFlag: string;
  cohort: string;
  workflow: "general_ui" | "commerce_checkout" | "regulated_clinical";
  activeSessions: number;
  crashRate: number;
  p95LatencyMs: number;
  apiErrorRate: number;
  authFailureRate: number;
  transactionFailureRate: number;
}

export type EnforcementDirective =
  | { action: "continue"; nextStage: string; riskScore: number }
  | { action: "restrict"; disabledFlags: string[]; riskScore: number; reason: string }
  | { action: "halt"; tier: string; approvalsRequired: string[]; reason: string };

export interface ReleaseControlPlaneClient {
  reportTelemetry(payload: ReleaseTelemetryPayload): Promise<EnforcementDirective>;
  isFeatureEnabled(flagKey: string): boolean;
  applyKillSwitch(flagKey: string): void;
}
