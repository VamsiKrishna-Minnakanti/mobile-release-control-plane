# Autonomous Mobile Release Control Plane

A cross-platform reference architecture, governance engine, and comparative evaluation harness for **mission-critical mobile releases** across **Android (Kotlin), iOS (Swift), Flutter (Dart), and React Native (TypeScript)** — spanning financial services, mobile commerce, healthcare, and enterprise mobile operations.

This repository serves as the open-source prototype implementation and empirical evaluation companion to the research work **"Autonomous Mobile Release Control Plane: Telemetry-Driven Risk, Progressive Delivery, and Self-Healing Recovery"** (implementing the prototype, risk-scoring calibration, and comparative evaluation directions).

## Core Architecture (6 Pillars)

1. **Telemetry Collection & Normalization:** Correlates production signals by build version, feature flag, exposure cohort, device/OS category, region, and workflow sensitivity (crashes, performance degradation, API/auth errors, transaction failures, security findings, and support incident spikes).
2. **Multi-Signal Risk Assessment (`[0, 1]`):** Computes a calibrated aggregate release-risk score factoring technical severity, business/clinical impact, exposure scope, security sensitivity, historical stability, and fallback availability — driving workflow-specific `CONTINUE`, `RESTRICT`, or `HALT` decisions.
3. **Progressive Delivery:** Decouples binary deployment from feature activation through targeted cohort rollout (`Internal` → `Beta` → `Regional / Device Cohort` → `SLO-Gated Expansion`) and risk-triggered pause.
4. **Feature Flag Governance:** Enforces flag ownership, approval history, expiration TTLs, dependency graphs, schema-validated versioned remote configuration, emergency kill switches, and immutable audit trails.
5. **Continuous Security & Compliance Validation:** Integrates release-time NIST SSDF, OWASP MASVS, and Zero-Trust enforcement — immediately halting rollout on critical findings (auth, payments, sensitive/clinical data) while allowing restricted exposure for lower-severity findings under remediation.
6. **Bounded 3-Tier Self-Healing Recovery with Human Oversight:**
   - **Tier 1 (Low Risk — Automatic + Audit Log):** Pause cohort expansion, disable feature flags, revert remote configuration.
   - **Tier 2 (Moderate Risk — Automatic Initiation + Owner Acknowledgment):** Redirect user cohorts, disable faulty SDK integrations, adjust dependency parameters.
   - **Tier 3 (High Risk — Explicit Human Governance):** Require engineering, security, and business sign-off before restricting payment-routing logic or regulated clinical workflows.

## Implemented Modules & Cross-Platform Contracts

- `control_plane/` (`models.py`, `engine.py`, `__init__.py`) — Platform-agnostic telemetry normalizer, `[0, 1]` `RiskScorer`, progressive delivery stage machine (`ReleaseControlPlane`), OWASP MASVS/NIST SSDF `SecurityGate`, `FlagGovernanceValidator`, bounded 3-tier `RecoveryController`, and SHA-256 hash-chained `AuditLog`.
- `benchmarks/comparative_eval.py` — Controlled comparative simulation harness measuring **Conventional Fixed-Schedule Staged Rollout** vs. **Autonomous Telemetry-Governed Control Plane** across:
  - Mean Time to Detect (**MTTD**)
  - Mean Time to Contain (**MTTC**)
  - **Exposure Before Containment** (% of user base affected prior to intervention)
  - **Crash-Free Session Rate**
  - **Transaction Success Rate**
  - **Binary-Free Rollback Effectiveness** (incidents contained without a new app-store submission)
- `tests/test_control_plane.py` — Unit test suite verifying progressive rollout, critical OWASP MASVS halts, Tier 3 multi-role approvals, feature-flag expiration governance, and audit-chain integrity.
- `clients/` — Cross-platform integration contracts for **Android (Kotlin)** (`clients/android/ReleaseControlPlaneClient.kt`), **iOS (Swift)** (`clients/ios/ReleaseControlPlaneClient.swift`), **Flutter (Dart)** (`clients/flutter/release_control_plane_client.dart`), and **React Native (TypeScript)** (`clients/react-native/releaseControlPlaneClient.ts`).
- `.github/workflows/ci.yml` — GitHub Actions CI running the unit test suite and comparative evaluation benchmark on every push and pull request.

## Quick Start

Requires Python 3.12+ (standard library only, zero external runtime dependencies).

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

## Status

Core control-plane engine (`control_plane/`), deterministic comparative benchmark harness (`benchmarks/comparative_eval.py`), unit test suite (`tests/test_control_plane.py`), cross-platform client contracts (`clients/` for Android, iOS, Flutter, and React Native), and GitHub Actions CI are implemented and active on `main`.
