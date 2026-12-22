# Principle: Handoff-First Optimisation

**Status:** Active
**Source:** Instinct Evolution v2 PRD, Section 5 (2026-04-03)
**Epic:** EP-008 — Instinct Evolution v2
**Insight:** INS-008 — Component-metric isolation creates false positives

---

## Statement

No autonomous optimisation may target a single-component metric without verifying system-level outcomes.

## Rationale

Optimising component metrics in isolation (e.g., instinct injection rate, individual instinct confidence) can degrade system-level outcomes. An instinct with a high application rate may still reduce session completion if it triggers in the wrong context. A pruning action that improves average confidence may remove a low-frequency instinct that prevents critical failures.

The handoff-first principle requires that every evolution operation — FIX, DERIVE, CAPTURE, PRUNE — considers the downstream impact on session outcomes, not just the local metric it targets.

## Rules

1. **Measure outcomes, not activity.** Session outcome (DONE/BLOCKED) is the simplest honest system-level signal. Injection count and applied count are useful diagnostics but never optimisation targets.
2. **Diagnose before acting.** When a metric degrades, check system-level outcomes first. If sessions still complete successfully, the component metric may be irrelevant.
3. **Proportional governance.** Low-risk operations (FIX, PRUNE) require verification only. High-risk operations (DERIVE, CAPTURE) require operator approval because they change the system's knowledge surface area.
4. **No autonomous loops without guardrails.** Any future system that modifies instincts without operator approval must prove that it improves system-level outcomes over a statistically significant window before earning autonomy.

## Enforcement

- CLAUDE.md DO NOT section prohibits component-metric-only optimisation
- Evolution commands (capture, fix, derive, prune) log lineage entries that include operation context
- Future `/health` and `/improve` commands will surface system-level outcomes alongside component metrics
- **Portfolio-scale outcome accountability (2026-05-31):** `scripts/outcome.cjs` records real, observed outcomes per feature to `.nomark/metrics/outcomes.jsonl` (never fabricated — CHARTER II; internal tooling honestly records `no_outcome_expected`). `outcome.cjs gap` reports DONE features carrying no outcome verdict — built with no proof they mattered. `method-selfcheck.cjs` emits an `OUTCOME_GAP` finding at session start when accountability is low. This extends the principle beyond instinct evolution to the whole method: the first honest reading was **60/61 DONE features with zero recorded outcome** — building optimised, system outcome unverified.

## Deferred

- Promotion to CHARTER Article II — deferred until continuous improvement loop (F-013) is operational and the constraint has been tested against real scenarios for 3+ months
- Handoff quality metrics (THINK-to-PLAN coverage, etc.) — deferred until computation method is proven
