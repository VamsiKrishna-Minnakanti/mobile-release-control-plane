# ADR-0003: Bounded Agentic AI Triage Guardrails, Separation-of-Duties Quorum, and Blast-Radius Circuit Breakers

**Date**: 2026-12-27
**Status**: accepted
**Deciders**: Mobile Platform Architecture & Release Governance

## Context

Modern release control planes increasingly integrate AI agents to triage multi-signal incidents and attribute regressions. However, giving an LLM or autonomous loop direct tool-execution authority over production feature flags introduces three severe hazards:
1. **Indirect prompt injection** via attacker-controlled crash messages, user-agent strings, or vulnerability summaries.
2. **Runaway blast radius** during shared backend outages where an autonomous agent disables dozens of production flags simultaneously.
3. **Governance contradiction** on regulated payment and clinical workflows when human approvals are unauthenticated or bypassed.

## Decision

1. Isolate AI incident analysis inside `AgenticTriageAdvisor` (`advisory_only=True`), stripping control/bidi characters, scanning untrusted strings for prompt-injection patterns, and comparing canary signals against control cohorts before attributing fault.
2. Gate every actuation through `AgentPolicyGuard`, which enforces a closed `ActionType` per-tier allowlist, `AutonomyMode` (`OBSERVE_ONLY`, `MANUAL_APPROVAL`, `BOUNDED_AUTONOMOUS`), and a sliding-window mutation circuit breaker.
3. Require nonce-bound `ApprovalToken` credentials with **Separation of Duties (Distinct Human Principals)** for Tier 3 regulated workflow restrictions and for exiting sticky `HALTED` states (`authorize_unhalt`), while immediately disabling the unapproved canary flag (`PAUSED_PENDING_TIER3`) during human sign-off latency.

## Alternatives Considered

### Alternative 1: Unconstrained LLM Tool-Calling Over Feature-Flag APIs
- **Pros**: Fastest end-to-end automation with flexible natural-language reasoning.
- **Cons**: Vulnerable to indirect prompt injection and non-deterministic blast radius in regulated commerce/clinical apps.
- **Why not**: Unacceptable operational and compliance risk.

### Alternative 2: Purely Manual Human Triage for All Tiers
- **Pros**: Maximum human oversight.
- **Cons**: Leaves bad canary flags active for 45–180+ minutes during on-call paging and CAB coordination.
- **Why not**: Decoupling Tier-1 immediate canary disablement (0m automation) from Tier-3 core workflow shutdown (human quorum) achieves rapid fault containment without sacrificing regulated oversight.

## Consequences

### Positive
- AI triage recommendations accelerate root-cause attribution without ever bypassing deterministic SLO or security gates.
- Immediate canary exposure containment paired with cryptographically verified multi-role human governance for high-impact payment and clinical routing changes.

### Negative
- Requires managing CAB signing keys and emergency break-glass rotation procedures.

### Risks
- Circuit breaker tripping during a genuine multi-flag release failure: mitigated by falling back to `PAUSE_COHORT_EXPANSION` + `ESCALATE_CIRCUIT_BREAKER_TO_HUMAN` so rollouts never expand while awaiting human review.
