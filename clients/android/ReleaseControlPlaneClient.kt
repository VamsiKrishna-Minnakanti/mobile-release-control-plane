package io.github.vamsikrishna.releaseplane

/**
 * Canonical Android (Kotlin) contract for the Autonomous Mobile Release Control Plane.
 *
 * Separates per-device session event ingestion + Play Integrity attestation from
 * Ed25519/ECDSA-verified monotonic directive snapshots (`mrcp.directive.v2`),
 * offline LKG caching, and startup crash-loop safe-mode protection.
 */
enum class MobilePlatform(val wireValue: String) {
    ANDROID("android"),
    IOS("ios"),
    FLUTTER("flutter"),
    REACT_NATIVE("react_native"),
}

enum class WorkflowSensitivity(val wireValue: String) {
    GENERAL_UI("general_ui"),
    COMMERCE_CHECKOUT("commerce_checkout"),
    REGULATED_CLINICAL("regulated_clinical"),
}

enum class DirectiveAction(val wireValue: String) {
    CONTINUE("continue"),
    HOLD("hold"),
    RESTRICT("restrict"),
    HALT("halt"),
}

data class DeviceAttestationEnvelope(
    val provider: String = "play_integrity",
    val nonce: String,
    val tokenJws: String,
    val appSigningCertSha256: String,
)

data class DeviceSessionEventPayload(
    val releaseId: String,
    val buildVersion: String,
    val platform: MobilePlatform = MobilePlatform.ANDROID,
    val osVersion: String,
    val deviceTier: String,
    val region: String,
    val featureFlag: String,
    val cohort: String,
    val workflow: WorkflowSensitivity,
    val crashed: Boolean,
    val latencyMs: Double,
    val apiError: Boolean,
    val authFailure: Boolean,
    val transactionAttempted: Boolean,
    val transactionFailed: Boolean,
    val abandoned: Boolean = false,
    val supportIncident: Boolean = false,
    val attestation: DeviceAttestationEnvelope? = null,
)

data class SignedClientDirective(
    val directiveId: String,
    val schemaVersion: String,
    val epoch: Int,
    val seq: Int,
    val issuedAtIso: String,
    val expiresAtIso: String,
    val releaseId: String,
    val platform: MobilePlatform,
    val cohort: String,
    val action: DirectiveAction,
    val nextStage: String,
    val effectiveExposurePct: Double,
    val riskScore: Double,
    val tier: String,
    val disabledFlags: List<String>,
    val safeModeRequired: Boolean,
    val reason: String,
    val keyId: String,
    val signatureHex: String,
)

data class EnforcementReceipt(
    val directiveId: String,
    val epoch: Int,
    val seq: Int,
    val appliedFlagsDisabled: List<String>,
    val safeModeEntered: Boolean,
    val appliedAtIso: String,
)

interface ReleaseControlPlaneClient {
    /** Bootstraps cached LKG directives before UI initialization and checks consecutive crash counter. */
    fun enterSafeModeIfCrashLoopDetected(maxConsecutiveBootCrashes: Int = 2): Boolean

    /** Records an individual device session outcome (never aggregates cohort-wide rates on device). */
    suspend fun recordSessionEvent(event: DeviceSessionEventPayload)

    /** Fetches, signature-verifies (pinned Ed25519 public key), and applies a monotonic directive. */
    suspend fun syncSignedDirective(): Result<EnforcementReceipt>

    /** Evaluates flag state; regulated workflows fail closed (`false`) if directive TTL has expired. */
    fun isFeatureEnabled(
        flagKey: String,
        workflow: WorkflowSensitivity,
        defaultValue: Boolean = false,
    ): Boolean

    /** Atomically applies a verified directive and returns an auditable receipt. */
    fun applySignedDirective(directive: SignedClientDirective): Result<EnforcementReceipt>
}
