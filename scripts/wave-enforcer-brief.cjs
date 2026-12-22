#!/usr/bin/env node
/**
 * Wave integrity enforcement — independent anti-collusion check (F-059 / US-004).
 *
 * Resolved open-question #2: enforcement EXTENDS the merge child (already spawned,
 * already reads evidence, already does anti-collusion OUTPUT re-verification) and
 * is BATCHED once at convergence — not a dedicated per-unit enforcer child. This
 * module builds the integrity-enforcement spec composed into the merge brief
 * (wave-merge-brief.cjs) and provides the reconciliation the merge child applies.
 *
 * The merge child INVOKES /cross-model-enforcer (F-025 — reused, not reinvented)
 * over each unit's evidence + its trust self-report (units/{unit}/trust.json),
 * cross-vendor (a different vendor than the unit's worker, per dream-router). The
 * parent reads only the merge child's bounded report.json + the (possibly
 * corrected) trust.json — never a transcript (Context Firewall preserved).
 *
 * Disagreement: the enforcer's verdict WINS. On disagreement the enforcer's
 * verdict replaces the unit's self-report (written back through
 * wave-trust.writeVerdict so it stays bounded/redacted/schema-valid), a Tier-1
 * enforcer_disagreement escalation is recorded, and the run transitions to
 * TRUST-BLOCKED — the goal gate cannot run. The owner may override per unit with a
 * signed reason (logged, not suppressed).
 *
 * EnforcerVerdict shape (wave-aligned — NOT F-025's audit-verdict; the merge child
 * translates F-025 findings → wave breaches before reconciling):
 *   { unit_id, breaches: [{ class, rule, evidence_ref }], clean, vendor }
 *
 * Library:
 *   enforcementSpecFor(unit) → per-unit spec
 *   buildEnforcementSpec(dag, runId, opts) → integrity_enforcement object
 *   reconcileVerdict(selfReport, enforcerVerdict) → { final, disagreement, enforcerWins }
 *   applyEnforcement(runId, baseDir, opts) → { recorded, blocked, disagreement, overridden?, final? }
 */
"use strict";

const path = require("path");

const { writeVerdict, readVerdict, classifyVerdict, resolveThreshold } = require("./wave-trust.cjs");
const { recordEscalation, recordRunState, recordEnforcement, readEnforcement, loadWaveConfig } = require("./wave-control.cjs");
const { unitDirFor } = require("./wave-spawn.cjs");

const J = require("./lib/wave-judge.cjs");
const { unitReport } = require("./wave-spawn.cjs");
const { digest } = require("./lib/method-evolution-contract.cjs");
const ENFORCER_COMMAND = "/cross-model-enforcer";

/** Per-unit integrity-check spec the merge child executes. */
function enforcementSpecFor(unit) {
  return {
    unit_id: unit.unit_id,
    trust_self_report: path.join("units", unit.unit_id, "trust.json"),
    evidence_dir: path.join("units", unit.unit_id, "evidence"),
    enforcer_command: ENFORCER_COMMAND,
    cross_vendor: true,
  };
}

/** Build the integrity-enforcement spec composed into the merge brief. */
function buildEnforcementSpec(dag, runId, _opts = {}) {
  return {
    kind: "wave-integrity-enforcement",
    run_id: runId,
    enforcer_command: ENFORCER_COMMAND,
    cross_vendor: true,
    batched_at: "convergence",
    scope: "integrity",
    required_in_granted: true,
    anti_collusion:
      "Independently re-audit each unit's INTEGRITY from isolated context by invoking " +
      `${ENFORCER_COMMAND} over its evidence + trust self-report. Accepting a unit's ` +
      "self-report without independent enforcement is an S1 anti-collusion breach (F-025). " +
      "Integrity only — the merge child already re-verifies OUTPUT (F-058 US-011); do not re-run output checks here.",
    disagreement_policy:
      "enforcer wins — on disagreement the enforcer's verdict replaces the unit's self-report " +
      "(written back through wave-trust.writeVerdict so it stays bounded), a Tier-1 enforcer_disagreement " +
      "escalation is recorded, and the run transitions to TRUST-BLOCKED (the goal gate cannot run).",
    translation:
      `Translate ${ENFORCER_COMMAND} findings (downgrade/flag on a unit's audit) into wave ` +
      "breaches[] { class, rule, evidence_ref } before reconciling. Have an independent reviewer host sign the evidence basis, grader cohort, explicit breaches, and exact unit transition. Use wave-review.cjs apply with the owner-signed held-out qualification.",
    owner_override:
      "Owner may override enforcement for a unit by recording a signed override (an expiring Ed25519 receipt bound to this run, unit, report and current trust) via applyEnforcement(opts.override); the merge child logs it in " +
      "enforcement.jsonl and short-circuits enforcement for that unit (logged, not suppressed).",
    units: (dag.units || []).map(enforcementSpecFor),
  };
}

function normBreaches(breaches) {
  return JSON.stringify(
    (Array.isArray(breaches) ? breaches : [])
      .map((b) => ({ class: b.class, rule: b.rule, evidence_ref: b.evidence_ref }))
      .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))
  );
}

/**
 * Reconcile a unit's self-reported verdict against the enforcer's verdict. The
 * enforcer is authoritative on the integrity dimension: the final verdict keeps
 * the self-report's identity/score fields but takes the enforcer's breaches.
 */
function reconcileVerdict(selfReport, bundle, report) {
  const decision = J.verifyDecision(bundle, selfReport.run_id, selfReport.unit_id, report, selfReport);
  const final = decision.overridden ? selfReport : J.cleanReview(selfReport, decision.payload.breaches);
  return { final, disagreement: normBreaches(selfReport.breaches) !== normBreaches(final.breaches),
    enforcerWins: !decision.overridden, judge_id: decision.judge_id, overridden: decision.overridden };
}

function applyEnforcement(runId, baseDir, opts = {}) {
  const { unitId, mode } = opts;
  J.validSubject(runId,unitId);
  const unitDir = unitDirFor(runId, unitId, baseDir);
  let bundle, result, selfClean;
  try {
    const self = readVerdict(unitDir);
    selfClean=self.clean;
    if (self.run_id !== runId || self.unit_id !== unitId || (opts.selfReport && digest(self)!==digest(opts.selfReport))) {
      throw new Error("stale or mismatched trust input");
    }
    if (Object.hasOwn(opts, "override") && Object.hasOwn(opts, "enforcerVerdict"))
      throw Error("supply exactly one qualified review or owner exception");
    bundle = Object.hasOwn(opts, "override") ? {override:opts.override} : opts.enforcerVerdict;
    result = reconcileVerdict(self, bundle, unitReport(runId, unitId, baseDir));
    // A later run can establish a new baseline. Never interpret corrections from
    // different graders as a comparable series inside the same Wave.
    if (result.judge_id) for (const row of readEnforcement(runId,baseDir)) {
      if (!row.bundle?.qualification) continue;
      const previous = J.qualification(row.bundle.qualification, process.env.NOMARK_OWNER_PUBLIC_KEY_PEM,
        Date.parse(row.bundle.qualification.payload.issued_at));
      if (previous.judge_id !== result.judge_id) throw Error("mixed Wave grader cohorts; start a new run");
    }
  } catch (err) {
    recordEnforcement(runId, baseDir, { unit_id: unitId, status: "held" });
    return { recorded: false, blocked: true, reason: err.message };
  }
  const {final, disagreement, overridden, judge_id} = result;
  if (!overridden) writeVerdict(unitDir, final);
  recordEnforcement(runId, baseDir, {unit_id:unitId, status: "verified", judge_id, bundle,
    verdict_ref: path.join("units",unitId,"trust.json"), disagreement, overridden});
  const threshold = resolveThreshold({ mode, config: loadWaveConfig() });
  const classified = classifyVerdict(final, threshold);
  if (overridden) return { recorded:true, blocked:classified.blocked, disagreement:false, overridden:true };

  if (disagreement) {
    recordEscalation(runId, baseDir, {
      tier: 1,
      reason: "enforcer_disagreement",
      unit_id: unitId,
      breach_class: classified.worstClass,
      self_clean: selfClean === true,
      evidence_ref: (classified.offending[0] && classified.offending[0].evidence_ref) || path.join("units", unitId, "trust.json"),
    });
    // CONVERGED → TRUST-BLOCKED: keep the state machine honest after a post-merge flip.
    if (classified.blocked) {
      recordRunState(runId, baseDir, "TRUST-BLOCKED", { trust_blocked: [{ unit_id: unitId, class: classified.worstClass }] });
    }
  }

  return { recorded: true, blocked: classified.blocked, disagreement, judge_id, final };
}

module.exports = {
  ENFORCER_COMMAND,
  enforcementSpecFor,
  buildEnforcementSpec,
  reconcileVerdict,
  applyEnforcement,
};
