# Autonomous Mobile Release Control Plane

A zero-dependency reference architecture, zero-trust release governance engine, bounded agentic AI triage layer, and Monte Carlo comparative evaluation harness for **mission-critical mobile releases** across **Android (Kotlin), iOS (Swift), Flutter (Dart), and React Native (TypeScript)** — built for regulated financial services, high-volume mobile commerce, healthcare/clinical workflows, and enterprise mobile operations.

This repository serves as the open-source prototype implementation and reproducible empirical evaluation companion to **"Autonomous Mobile Release Control Plane: Telemetry-Driven Risk, Progressive Delivery, and Self-Healing Recovery"**.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Clients["Cross-Platform Mobile Clients (Android · iOS · Flutter · React Native)"]
        DEV["Per-Device Session Events + Play Integrity / App Attest"]
        GUARD["Safe-Mode Crash-Loop Guard + Monotonic Signed Directive Verifier"]
    end

    subgraph Plane["Autonomous Mobile Release Control Plane (Python 3.12+ Stdlib)"]
        NORM["1. TelemetryNormalizer\n(Cohort Aggregation + Compromised-Device Filtering)"]
        RISK["2. RiskScorer\n(Multi-Signal + Non-Compensatory Hard-SLO Floors + Wilson Bounds + Control Diffing)"]
        SEC["3. SecurityGate\n(OWASP MASVS v2.1 · NIST SSDF v1.1 · SLSA Provenance · Device Attestation)"]
        FLAG["4. FlagGovernanceValidator\n(SoD Ownership · Max TTL · 3-Color DFS Cycle Check · Config Schema · Reverse Cascade)"]
        AI["5. AgenticTriageAdvisor + AgentPolicyGuard\n(Prompt-Injection Defense · Advisory-Only · Closed ActionType · Circuit Breaker)"]
        REC["6. RecoveryController + ApprovalAuthenticator\n(3-Tier Bounded Recovery · HMAC SoD Quorum · Sticky Halt & Hysteresis)"]
        DIR["DirectiveIssuer + AntiReplayLedger\n(Monotonic Epoch/Seq Signed Directives)"]
        AUD["AuditLog\n(Domain-Separated HMAC-SHA256 Canonical JSON Hash Chain)"]
    end

    DEV --> NORM
    NORM --> RISK
    RISK --> AI
    SEC --> REC
    FLAG --> REC
    RISK --> REC
    AI -. "Advisory Hypothesis" .-> REC
    REC --> DIR
    REC --> AUD
    DIR --> GUARD
```

---

## Core Architecture (7 Pillars)

1. **Zero-Trust Telemetry Collection & Cohort Normalization (`TelemetryNormalizer`):** Separates single-device session event ingestion (`DeviceSessionEvent`) from server-side cohort aggregation across build version, OS/device tier, region, feature flag, and workflow sensitivity — automatically filtering devices marked `COMPROMISED` by Google Play Integrity or Apple App Attest.
2. **Non-Compensatory Multi-Signal Risk Assessment (`RiskScorer` in `[0, 1]`):** Combines weighted telemetry (crashes, transaction failures, API/auth errors, p95 latency, abandonment, support incidents, security severity) with:
   - **Non-compensatory single-metric hard-SLO guardrail floors** so a 100% startup crash or payment timeout can never be masked by healthy sibling signals.
   - **Wilson 95% lower-confidence-bound scoring** for under-sampled cohorts (`active_sessions < 50`), holding nominal small cohorts (`DecisionAction.HOLD`) while halting catastrophic early canary failures immediately.
   - **Control-cohort baseline diffing (`baseline_signal`)** to distinguish release-specific regressions from shared backend or payment-gateway brownouts.
3. **Stateful Progressive Delivery with Soak Windows & Dual-Threshold Hysteresis (`ReleaseControlPlane`):** Decouples binary deployment from feature activation (`INTERNAL_1_PCT` → `BETA_5_PCT` → `REGIONAL_15_PCT` → `STAGED_50_PCT` → `FULL_100_PCT`), enforces minimum healthy soak windows, prevents exposure expansion on `RESTRICTED` transitions, and requires dual-threshold hysteresis (`<= 0.18`) to prevent stage flapping.
4. **Feature Flag Governance & DAG Cascade (`FlagGovernanceValidator`):** Enforces Separation of Duties (`owner != approved_by`), maximum flag TTL bounds, 3-color DFS dependency-cycle detection, versioned remote-config schema validation, and transitive reverse-dependency closure so dependent child flags disable atomically on kill-switch actuation.
5. **Continuous Supply-Chain, MASVS v2.1 & Attestation Validation (`SecurityGate`):** Evaluates OWASP MASVS v2.1 findings fail-closed across **all** domains (`AUTH`, `PAYMENT`, `CLINICAL_PHI`, `TRANSPORT`, `DEPENDENCY`, `STORAGE`, `CRYPTO`, `PLATFORM`, `CODE`, `RESILIENCE`, `PRIVACY`, `ATTESTATION`), verifies SLSA build provenance / SBOM / NIST SSDF RV attestations (`ArtifactProvenance`), and enforces device-attestation integrity ratios (`AttestationSummary`).
6. **Bounded Agentic AI Triage & Blast-Radius Guardrails (`control_plane/agentic.py`):**
   - `AgenticTriageAdvisor` sanitizes untrusted crash/scanner strings (CWE-117 / Unicode bidi stripping), detects indirect prompt-injection payloads, attributes canary vs. control-group degradation, and emits strictly `advisory_only=True` structured hypotheses.
   - `AgentPolicyGuard` enforces a closed `ActionType` per-tier allowlist, configurable `AutonomyMode` (`OBSERVE_ONLY`, `MANUAL_APPROVAL`, `BOUNDED_AUTONOMOUS`), and a sliding-window mutation circuit breaker.
7. **Cryptographic 3-Tier Self-Healing Recovery & Tamper-Evident Audit Trail:**
   - **Tier 1 (Low Risk — Automatic):** Pause cohort expansion, disable canary feature flags, cascade-disable dependent flags, revert remote config.
   - **Tier 2 (Moderate Risk — Automatic Containment + Engineering Acknowledgment):** Redirect cohorts, disable faulty SDK integrations, adjust dependency parameters.
   - **Tier 3 (Regulated Commerce & Clinical — Immediate Canary Freeze + Multi-Role Human Quorum):** Immediately disables the unapproved canary flag (`PAUSED_PENDING_TIER3`) while requiring nonce-bound `ApprovalToken` signatures from three distinct human principals (`engineering`, `security`, `business`) before restricting core payment or clinical workflows — and enforcing sticky `HALTED` states until an explicit CAB `authorize_unhalt()` quorum.
   - **Audit & Directives:** `AuditLog` writes canonical JSON chained with domain-separated `HMAC-SHA256` (`mrcp.audit.v2`) and anti-truncation checkpoints; `DirectiveIssuer` signs monotonic `(epoch, seq)`, TTL-bounded `SignedClientDirective` envelopes verified via `AntiReplayLedger`.

---

## Repository Structure

- `control_plane/`
  - `models.py` — Strictly validated immutable domain models (`TelemetrySignal`, `DeviceSessionEvent`, `SecurityFinding`, `ArtifactProvenance`, `AttestationSummary`, `FeatureFlagPolicy`, `ApprovalToken`, `SignedClientDirective`, `AuditEntry`).
  - `validation.py` — Fail-closed numeric/rate bounds (`NaN`/`Inf` rejection), strict timezone-aware UTC ISO-8601 parsing, C0/C1/bidi log & prompt-injection sanitization, and versioned remote-config schema validation.
  - `security.py` — Canonical JSON serializer, domain-separated HMAC-SHA256 primitives, `DirectiveSigner` KMS/Ed25519 protocol seam, `AntiReplayLedger`, `ApprovalAuthenticator` (with Separation of Duties), and `DirectiveIssuer`.
  - `agentic.py` — `AgenticTriageAdvisor` (prompt-injection defense + control-cohort attribution) and `AgentPolicyGuard` (closed `ActionType` allowlists + sliding-window blast-radius circuit breaker).
  - `engine.py` — `TelemetryNormalizer`, `RiskScorer`, `SecurityGate`, `FlagGovernanceValidator`, `RecoveryController`, `AuditLog`, and stateful `ReleaseControlPlane`.
- `benchmarks/comparative_eval.py` — Seeded Monte Carlo comparative simulation (`N=50` trials/cell, 6-hour unified horizon, 10,000 global sessions/15m window, client config-poll propagation decay) comparing **Binary-Only Phased Rollout**, **Manual Alert + Kill-Switch Flag**, and **Autonomous Control Plane** across detection latency, canary vs. Tier-3 CAB containment latency, peak exposure, global crash-free/transaction rates, and false-positive rollback rate during shared backend brownouts.
- `clients/` — Wire-compatible cross-platform SDK contracts matching `SignedClientDirective.to_wire_dict()`:
  - **Android (Kotlin):** `clients/android/ReleaseControlPlaneClient.kt`
  - **iOS (Swift):** `clients/ios/ReleaseControlPlaneClient.swift`
  - **Flutter (Dart 3):** `clients/flutter/release_control_plane_client.dart`
  - **React Native (TypeScript):** `clients/react-native/releaseControlPlaneClient.ts`
- `docs/adr/` — Architecture Decision Records documenting non-compensatory risk scoring ([ADR-0001](docs/adr/0001-non-compensatory-risk-scoring-and-wilson-bounds.md)), zero-trust directives & HMAC audit chains ([ADR-0002](docs/adr/0002-zero-trust-directives-provenance-and-hmac-audit.md)), and bounded agentic AI governance ([ADR-0003](docs/adr/0003-bounded-agentic-triage-and-tier3-sod-governance.md)).
- `SECURITY.md` — Zero-trust threat model, cryptographic boundaries, and vulnerability disclosure policy.
- `tests/test_control_plane.py` — Unit and adversarial security regression test suite.
- `.github/workflows/ci.yml` — Least-privilege, SHA-pinned GitHub Actions workflow.

---

## Monte Carlo Comparative Evaluation Summary

Reproducible via `python3 benchmarks/comparative_eval.py` (`N=50` seeded trials per cell, 360-minute horizon, 10,000 global sessions per 15-minute window, 2-window stage soak, and client directive propagation decay):

| Scenario | Mode | MTTD (m) | Canary MTTC (m) | Tier-3 CAB MTTC (m) | Peak Exposure | Global Crash-Free | Global Tx Success | Binary-Free Contain | False-Positive Halt |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Android Checkout Payment Timeout | Binary-Only Phased Rollout | 45.3 | 360.0 | 360.0 | 5.2% | 99.759% | 99.455% | 0% | 0% |
| Android Checkout Payment Timeout | Manual Alert + Kill-Switch Flag | 30.3 | 60.3 | 60.3 | 15.0% | 99.857% | 99.700% | 100% | 0% |
| Android Checkout Payment Timeout | **Autonomous Control Plane** | **15.0** | **15.0** | **51.3** | **5.0%** | **99.893%** | **99.779%** | **100%** | **0%** |
| iOS Clinical Auth MASVS Critical | Binary-Only Phased Rollout | 354.0 | 360.0 | 360.0 | 98.1% | 99.844% | 99.692% | 0% | 0% |
| iOS Clinical Auth MASVS Critical | Manual Alert + Kill-Switch Flag | 353.7 | 354.3 | 354.3 | 98.3% | 99.844% | 99.692% | 2% | 0% |
| iOS Clinical Auth MASVS Critical | **Autonomous Control Plane** | **15.0** | **15.0** | **45.0** | **1.0%** | **99.899%** | **99.800%** | **100%** | **0%** |
| Flutter Cart Startup Crash Spike | Binary-Only Phased Rollout | 45.0 | 360.0 | 360.0 | 15.0% | 99.351% | 99.789% | 0% | 0% |
| Flutter Cart Startup Crash Spike | Manual Alert + Kill-Switch Flag | 30.0 | 60.0 | 60.0 | 15.0% | 99.816% | 99.799% | 100% | 0% |
| Flutter Cart Startup Crash Spike | **Autonomous Control Plane** | **15.0** | **15.0** | **51.3** | **5.0%** | **99.887%** | **99.801%** | **100%** | **0%** |
| React Native Shared Backend Brownout (FPR Test) | Binary-Only Phased Rollout | 67.2 | 360.0 | 360.0 | 5.0% | 99.900% | 99.302% | 0% | 94% |
| React Native Shared Backend Brownout (FPR Test) | Manual Alert + Kill-Switch Flag | 53.1 | 81.3 | 81.3 | 5.0% | 99.900% | 99.304% | 94% | 94% |
| React Native Shared Backend Brownout (FPR Test) | **Autonomous Control Plane** | **360.0** | **360.0** | **360.0** | **5.0%** | **99.900%** | **99.300%** | **0%** | **0%** |

> **Simulation Scope Note:** Metrics above are controlled Monte Carlo simulation measurements generated by `benchmarks/comparative_eval.py` under stated arrival, propagation-decay, and CAB-latency parameters — not observational production telemetry from a commercial deployment.

---

## Quick Start

Requires **Python 3.12+** (standard library only — zero external runtime dependencies).

```sh
git clone https://github.com/VamsiKrishna-Minnakanti/mobile-release-control-plane.git
cd mobile-release-control-plane
python3 -m unittest discover -s tests -v
python3 benchmarks/comparative_eval.py
```

## Companion Repositories

- [`verisync-kt`](https://github.com/VamsiKrishna-Minnakanti/verisync-kt) — Pure-Kotlin offline-first mobile sync & epistemic provenance SDK.
- [`foodrhythm-mobile`](https://github.com/VamsiKrishna-Minnakanti/foodrhythm-mobile) — Cross-platform Android & iOS Capacitor 8 mobile shell with native VeriSync bridge.
- [`foodrhythm`](https://github.com/VamsiKrishna-Minnakanti/foodrhythm) — Full-stack nutrition tracking web app & versioned mobile API backend.

## License

Released under the [Apache License 2.0](LICENSE).
