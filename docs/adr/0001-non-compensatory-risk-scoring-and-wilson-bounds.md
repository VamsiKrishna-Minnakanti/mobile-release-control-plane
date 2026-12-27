# ADR-0001: Non-Compensatory Hard-SLO Guardrails, Wilson Low-Sample Bounds, and Control-Cohort Diffing

**Date**: 2026-12-27
**Status**: accepted
**Deciders**: Mobile Platform Architecture

## Context

Purely linear weighted-sum release risk models fail in two common production mobile scenarios:
1. **Single-metric masking:** A startup crash (`crash_rate = 1.0`) terminates the app before checkout or network calls execute, leaving `api_error_rate = 0.0` and `transaction_failure_rate = 0.0`. A weighted sum (`0.28 * 1.0 - 0.04 fallback`) evaluates below `0.28` and promotes a 100% crashing build to larger user cohorts.
2. **Small-sample canary ambiguity & shared brownouts:** Clamping risk scores below `0.28` when `active_sessions < 50` promotes catastrophic early canary failures, while scoring raw absolute API error rates without a control baseline causes false-positive rollbacks during backend-wide outages.

## Decision

We combine calibrated multi-signal composite scoring with **non-compensatory single-metric hard-SLO guardrail floors**, **Wilson 95% lower-confidence-bound** evaluation for cohorts under 50 sessions (holding clean low-sample stages via `DecisionAction.HOLD`), and optional **control-cohort baseline diffing** (`baseline_signal`).

## Alternatives Considered

### Alternative 1: Pure Linear Weighted Sum with Sample Floor Cap
- **Pros**: Simple single-equation implementation.
- **Cons**: Allows healthy sibling metrics to mask a 100% crash or payment failure; promotes under-sampled cohorts.
- **Why not**: Violates fail-closed safety in commerce and clinical mobile releases.

### Alternative 2: Independent Single-Metric Threshold Alerts Only
- **Pros**: Easy to reason about per metric.
- **Cons**: Misses compound multi-signal degradations (moderate latency + moderate abandonment + moderate API errors + moderate MASVS finding) and ignores workflow sensitivity multipliers.
- **Why not**: Multi-signal correlation remains essential for gray-failure detection once hard-SLO floors prevent masking.

## Consequences

### Positive
- Catastrophic single-metric regressions (`crash_rate >= 3%`, `tx_failure >= 7%`, or any `CRITICAL` security finding) deterministically breach the `0.70` halt floor regardless of healthy sibling metrics.
- Under-sampled canaries (`< 50` sessions) hold at current exposure when clean, yet halt immediately when the Wilson 95% lower bound proves severe failure.
- Shared backend brownouts hold expansion rather than falsely tripping feature kill switches.

### Negative
- Slightly higher calibration complexity (composite weights + guardrail floors + resume hysteresis threshold `0.18`).

### Risks
- Overly tight Wilson bounds on tiny cohorts (`< 5` sessions): mitigated by requiring multiple failures before the 95% lower bound crosses `3%`.
