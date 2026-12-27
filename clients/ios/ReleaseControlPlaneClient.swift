import Foundation

/// Canonical iOS (Swift) contract for the Autonomous Mobile Release Control Plane.
///
/// Separates per-device session event ingestion + Apple App Attest binding from
/// Ed25519/ECDSA-verified monotonic directive snapshots (`mrcp.directive.v2`),
/// offline LKG caching, and pre-UI crash-loop safe-mode protection.
public enum MobilePlatform: String, Codable, Sendable {
    case android = "android"
    case ios = "ios"
    case flutter = "flutter"
    case reactNative = "react_native"
}

public enum WorkflowSensitivity: String, Codable, Sendable {
    case generalUi = "general_ui"
    case commerceCheckout = "commerce_checkout"
    case regulatedClinical = "regulated_clinical"
}

public enum DirectiveAction: String, Codable, Sendable {
    case `continue` = "continue"
    case hold = "hold"
    case restrict = "restrict"
    case halt = "halt"
}

public struct DeviceAttestationEnvelope: Codable, Sendable {
    public let provider: String
    public let keyId: String
    public let nonce: String
    public let assertionBase64: String
    public let counter: Int

    public init(
        provider: String = "app_attest",
        keyId: String,
        nonce: String,
        assertionBase64: String,
        counter: Int
    ) {
        self.provider = provider
        self.keyId = keyId
        self.nonce = nonce
        self.assertionBase64 = assertionBase64
        self.counter = counter
    }
}

public struct DeviceSessionEventPayload: Codable, Sendable {
    public let releaseId: String
    public let buildVersion: String
    public let platform: MobilePlatform
    public let osVersion: String
    public let deviceTier: String
    public let region: String
    public let featureFlag: String
    public let cohort: String
    public let workflow: WorkflowSensitivity
    public let crashed: Bool
    public let latencyMs: Double
    public let apiError: Bool
    public let authFailure: Bool
    public let transactionAttempted: Bool
    public let transactionFailed: Bool
    public let abandoned: Bool
    public let supportIncident: Bool
    public let attestation: DeviceAttestationEnvelope?

    public init(
        releaseId: String,
        buildVersion: String,
        platform: MobilePlatform = .ios,
        osVersion: String,
        deviceTier: String,
        region: String,
        featureFlag: String,
        cohort: String,
        workflow: WorkflowSensitivity,
        crashed: Bool,
        latencyMs: Double,
        apiError: Bool,
        authFailure: Bool,
        transactionAttempted: Bool,
        transactionFailed: Bool,
        abandoned: Bool = false,
        supportIncident: Bool = false,
        attestation: DeviceAttestationEnvelope? = nil
    ) {
        self.releaseId = releaseId
        self.buildVersion = buildVersion
        self.platform = platform
        self.osVersion = osVersion
        self.deviceTier = deviceTier
        self.region = region
        self.featureFlag = featureFlag
        self.cohort = cohort
        self.workflow = workflow
        self.crashed = crashed
        self.latencyMs = latencyMs
        self.apiError = apiError
        self.authFailure = authFailure
        self.transactionAttempted = transactionAttempted
        self.transactionFailed = transactionFailed
        self.abandoned = abandoned
        self.supportIncident = supportIncident
        self.attestation = attestation
    }
}

public struct SignedClientDirective: Codable, Sendable {
    public let directiveId: String
    public let schemaVersion: String
    public let epoch: Int
    public let seq: Int
    public let issuedAtIso: String
    public let expiresAtIso: String
    public let releaseId: String
    public let platform: MobilePlatform
    public let cohort: String
    public let action: DirectiveAction
    public let nextStage: String
    public let effectiveExposurePct: Double
    public let riskScore: Double
    public let tier: String
    public let disabledFlags: [String]
    public let safeModeRequired: Bool
    public let reason: String
    public let keyId: String
    public let signatureHex: String

    public init(
        directiveId: String,
        schemaVersion: String,
        epoch: Int,
        seq: Int,
        issuedAtIso: String,
        expiresAtIso: String,
        releaseId: String,
        platform: MobilePlatform,
        cohort: String,
        action: DirectiveAction,
        nextStage: String,
        effectiveExposurePct: Double,
        riskScore: Double,
        tier: String,
        disabledFlags: [String],
        safeModeRequired: Bool,
        reason: String,
        keyId: String,
        signatureHex: String
    ) {
        self.directiveId = directiveId
        self.schemaVersion = schemaVersion
        self.epoch = epoch
        self.seq = seq
        self.issuedAtIso = issuedAtIso
        self.expiresAtIso = expiresAtIso
        self.releaseId = releaseId
        self.platform = platform
        self.cohort = cohort
        self.action = action
        self.nextStage = nextStage
        self.effectiveExposurePct = effectiveExposurePct
        self.riskScore = riskScore
        self.tier = tier
        self.disabledFlags = disabledFlags
        self.safeModeRequired = safeModeRequired
        self.reason = reason
        self.keyId = keyId
        self.signatureHex = signatureHex
    }
}

public struct EnforcementReceipt: Codable, Sendable {
    public let directiveId: String
    public let epoch: Int
    public let seq: Int
    public let appliedFlagsDisabled: [String]
    public let safeModeEntered: Bool
    public let appliedAtIso: String

    public init(
        directiveId: String,
        epoch: Int,
        seq: Int,
        appliedFlagsDisabled: [String],
        safeModeEntered: Bool,
        appliedAtIso: String
    ) {
        self.directiveId = directiveId
        self.epoch = epoch
        self.seq = seq
        self.appliedFlagsDisabled = appliedFlagsDisabled
        self.safeModeEntered = safeModeEntered
        self.appliedAtIso = appliedAtIso
    }
}

public protocol ReleaseControlPlaneClient: Sendable {
    /// Checks pre-launch crash marker in Keychain/UserDefaults before initializing feature flags.
    func enterSafeModeIfCrashLoopDetected(maxConsecutiveBootCrashes: Int) -> Bool

    /// Reports a single device session event asynchronously with optional App Attest assertion.
    func recordSessionEvent(_ event: DeviceSessionEventPayload) async throws

    /// Synchronizes and verifies a monotonic signed directive against a pinned public key.
    func syncSignedDirective() async throws -> EnforcementReceipt

    /// Evaluates flag state; regulated workflows fail closed (`false`) if cached directive expired.
    func isFeatureEnabled(
        _ flagKey: String,
        workflow: WorkflowSensitivity,
        defaultValue: Bool
    ) -> Bool

    /// Verifies signature + monotonic `(epoch, seq)` cursor and persists enforcement receipt.
    func applySignedDirective(_ directive: SignedClientDirective) throws -> EnforcementReceipt
}
