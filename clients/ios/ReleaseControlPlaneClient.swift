import Foundation

/// Cross-platform iOS (Swift) contract for reporting normalized release telemetry
/// and enforcing remote kill switches from the Autonomous Mobile Release Control Plane.
public struct ReleaseTelemetryPayload: Codable, Sendable {
    public let releaseId: String
    public let featureFlag: String
    public let cohort: String
    public let workflow: String
    public let activeSessions: Int
    public let crashRate: Double
    public let p95LatencyMs: Double
    public let apiErrorRate: Double
    public let authFailureRate: Double
    public let transactionFailureRate: Double
}

public enum EnforcementDirective: Sendable {
    case continueRollout(nextStage: String, riskScore: Double)
    case restrict(disabledFlags: Set<String>, riskScore: Double, reason: String)
    case halt(tier: String, approvalsRequired: Set<String>, reason: String)
}

public protocol ReleaseControlPlaneClient: Sendable {
    func reportTelemetry(_ payload: ReleaseTelemetryPayload) async throws -> EnforcementDirective
    func isFeatureEnabled(_ flagKey: String) -> Bool
    func applyKillSwitch(for flagKey: String)
}
