# ADR-0002: Zero-Trust Signed Directives, SLSA/Attestation Gates, and Domain-Separated HMAC Audit Chains

**Date**: 2026-12-27
**Status**: accepted
**Deciders**: Mobile Platform Architecture & Security Engineering

## Context

Mobile clients operate in untrusted execution environments subject to binary extraction, MitM replay, stale offline caches, and rooted/emulated telemetry spoofing. Additionally, pipe-delimited unkeyed SHA-256 audit logs are vulnerable to delimiter injection, log-rewrite forgery, and tail truncation, while decoupling client contracts from server wire serialization causes cross-platform drift across Kotlin, Swift, Dart, and TypeScript.

## Decision

1. Separate **per-device session event ingestion** (`DeviceSessionEvent` + Play Integrity / App Attest envelope) from **cohort normalization** (`TelemetryNormalizer`) and **monotonic signed directives** (`SignedClientDirective` with `(epoch, seq)`, TTL expiry, and `AntiReplayLedger`).
2. Gate release progression on `ArtifactProvenance` (SLSA level + SBOM + signing certificate SHA-256 + NIST SSDF RV attestation), `AttestationSummary`, and fail-closed OWASP MASVS v2.1 severity ranking across **all** security domains (`TRANSPORT`, `DEPENDENCY`, `STORAGE`, `CRYPTO`, `AUTH`, `PAYMENT`, `CLINICAL_PHI`, etc.).
3. Upgrade `AuditLog` to canonical JSON (`allow_nan=False`, `sort_keys=True`) chained with domain-separated `HMAC-SHA256`, monotonic sequence numbers, and anti-truncation checkpoints, keeping runtime dependencies strictly at zero (Python 3.12+ stdlib) with an explicit `DirectiveSigner` protocol seam for KMS/Ed25519 asymmetric signing in production.

## Alternatives Considered

### Alternative 1: Client-Computed Cohort Rates & Unsigned Kill-Switch Booleans
- **Pros**: Minimal client SDK surface.
- **Cons**: A single spoofed request can poison cohort rates; startup crash loops never report cohort aggregates; unsigned responses allow replay of `CONTINUE` over `HALT`.
- **Why not**: Fundamentally unsafe for zero-trust mobile clients.

### Alternative 2: Hard Runtime Dependency on Third-Party Cryptography Packages
- **Pros**: Built-in Ed25519/X.509/CBOR parsing inside the reference repo.
- **Cons**: Breaks zero-dependency portability and reproducibility of the reference governance engine and CI benchmark harness.
- **Why not**: Using stdlib `hmac`/`hashlib`/`secrets` inside the service boundary plus a narrow `DirectiveSigner` protocol preserves zero-dependency execution without hand-rolling custom asymmetric math.

## Consequences

### Positive
- Byte-for-byte wire schema parity across Python, Android (Kotlin), iOS (Swift), Flutter (Dart), and React Native (TypeScript).
- Cryptographic protection against directive replay, audit delimiter collisions, and silent truncation.

### Negative
- Production deployments targeting untrusted mobile binaries must inject an asymmetric KMS/Ed25519 `DirectiveSigner` implementation rather than shipping the dev HMAC signer to clients.

### Risks
- Clock skew on mobile devices causing premature directive TTL expiry: mitigated by bounded skew tolerance (`60s`) and explicit LKG safe-mode defaults.
