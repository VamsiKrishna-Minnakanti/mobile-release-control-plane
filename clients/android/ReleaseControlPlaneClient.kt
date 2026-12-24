package io.github.vamsikrishna.releaseplane

/**
 * Cross-platform Android (Kotlin) contract for reporting normalized release telemetry
 * and enforcing remote kill switches from the Autonomous Mobile Release Control Plane.
 */
data class ReleaseTelemetryPayload(
    val releaseId: String,
    val featureFlag: String,
    val cohort: String,
    val workflow: String,
    val activeSessions: Int,
    val crashRate: Double,
    val p95LatencyMs: Double,
    val apiErrorRate: Double,
    val authFailureRate: Double,
    val transactionFailureRate: Double,
)

sealed interface EnforcementDirective {
    data class Continue(val nextStage: String, val riskScore: Double) : EnforcementDirective
    data class Restrict(val disabledFlags: Set<String>, val riskScore: Double, val reason: String) : EnforcementDirective
    data class Halt(val tier: String, val approvalsRequired: Set<String>, val reason: String) : EnforcementDirective
}

interface ReleaseControlPlaneClient {
    suspend fun reportTelemetry(payload: ReleaseTelemetryPayload): EnforcementDirective
    fun isFeatureEnabled(flagKey: String): Boolean
    fun applyKillSwitch(flagKey: String)
}
