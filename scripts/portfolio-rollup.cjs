#!/usr/bin/env node
/**
 * portfolio-rollup.cjs — the Composite Decision roll-up for the commitment
 * layer (F-067 US-010, EP-020). Extracted from portfolio-flow.cjs so that file
 * stays under its size ceiling; the roll-up is a cohesive unit with one job.
 *
 * A commitment is an NDO Composite Decision. This module derives the parent's
 * claim from its children and its adjudication, and nothing else, because the
 * one invariant that matters is that a parent may not claim more than its
 * children support (ontology/entities/composite-decision.md;
 * proofs/composite-decision.md).
 */

// A commitment's children are the KITT runs recorded by `spend --run`.
const COMPOSITION_RULE = "child_decision_ids are the KITT runs recorded by spend --run";
// Bounded by the least-evidenced child. Never averaged up — averaging is how
// child uncertainty collapses into false parent confidence.
const AGGREGATION_METHOD = "weakest-child";
// Decision.outcome_claim_status minus claimed_verified: this layer records a
// judgement, it verifies nothing, so it may never claim the verified state.
const ROLLUP_STATUSES = ["none", "pending", "claimed_unverified", "rejected"];
// Decision.risk_level, keyed by the claim's reversibility.
const ROLLUP_RISK = { reversible: "low", "costly-to-reverse": "medium", irreversible: "high" };

/**
 * The roll-up, derived from the children and the adjudication — never
 * hand-written.
 *
 * `none`: no child has run and nothing is claimed. `pending`: children exist
 * and the claim is unjudged, so the unresolved children are exposed in
 * rollup_evidence_ids rather than summarised away. `claimed_unverified`: the
 * owner judged sustain or redirect; this layer has not run the claim's
 * verification_path, so the status is never `claimed_verified`. `rejected`:
 * the owner judged halt.
 *
 * Confidence is null (unknown) unless the adjudication states one. An unknown
 * confidence is never 0, for the same reason an unranked commitment is never
 * rank-zero: a missing number and a measured zero are different facts.
 */
function rollup(commitment) {
  const children = commitment.child_decision_ids || [];
  const adj = commitment.adjudication;
  const rollup_status = adj
    ? adj.verdict === "halt"
      ? "rejected"
      : "claimed_unverified"
    : children.length === 0
      ? "none"
      : "pending";
  return {
    composition_rule: COMPOSITION_RULE,
    aggregation_method: AGGREGATION_METHOD,
    rollup_status,
    rollup_evidence_ids: [...children, ...(adj ? [`cm-${commitment.id}-outcome`] : [])],
    rollup_risk_level: ROLLUP_RISK[(commitment.claim || {}).reversibility] || null,
    rollup_confidence: adj && typeof adj.confidence === "number" ? adj.confidence : null,
  };
}

function refreshRollup(commitment) {
  return Object.assign(commitment, rollup(commitment));
}

module.exports = {
  COMPOSITION_RULE,
  AGGREGATION_METHOD,
  ROLLUP_STATUSES,
  ROLLUP_RISK,
  rollup,
  refreshRollup,
};
