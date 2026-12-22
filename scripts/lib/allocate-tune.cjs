#!/usr/bin/env node
"use strict";

/**
 * allocate-tune — the tune surface of allocate.cjs: read the allocation ledger,
 * pair allocations with their outcomes, and propose model-tier changes from the
 * resulting evidence.
 *
 * Intent: keep the proposal arithmetic in one place, separate from the scorer that
 *   produces the records and the CLI that presents them. Lifted out of allocate.cjs
 *   verbatim when that file crossed the file-size ratchet's ceiling; the ratchet's
 *   remedy is "split the file — never bump the limit", and this is the seam that
 *   needed no rewrite to take.
 *
 * Failure Mode: a missing ledger reads as an empty one, and an unparseable line is
 *   skipped rather than guessed at — a tune run over no evidence proposes nothing,
 *   which is the honest answer. It never writes; applyProposal mutates a config
 *   object the caller owns and the caller decides whether to persist it.
 *
 * Validation: node scripts/__tests__/allocate.test.cjs (the tune cases) and
 *   node --test scripts/__tests__/allocate-tune.test.cjs
 *
 * Invariants:
 *   - Promote (a quality signal) wins over demote when a cell fires both.
 *   - A cell key joins category and model on a NUL, so a category containing the
 *     separator cannot collide with a different category/model pair.
 *
 * Extension Point: the five thresholds below are the whole policy. A new proposal
 *   type is a new branch in computeProposals plus a case in applyProposal.
 */

const fs = require("fs");
const path = require("node:path");
const { createHash } = require("node:crypto");


const DEMOTE_MIN_N = 10;
const DEMOTE_MIN_PASS = 0.95;
const PROMOTE_MIN_N = 5;
const PROMOTE_MAX_PASS = 0.8;
const PROMOTE_MAX_ESCALATION = 0.2;

/** Parse a JSONL ledger into an array of records, skipping unparseable lines. */
function readLedger(ledgerPath) {
  if (!fs.existsSync(ledgerPath)) return [];
  return fs
    .readFileSync(ledgerPath, "utf8")
    .split(/\r?\n/)
    .filter(Boolean)
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

/**
 * Pair allocation records with their outcome events by allocation_id.
 * Returns { completed: [{alloc, outcome}], incomplete } — an allocation with no
 * outcome event is incomplete (excluded from rates, counted separately).
 */
function joinOutcomes(records) {
  const allocations = new Map();
  const outcomes = new Map();
  for (const r of records) {
    if (!r || !r.allocation_id) continue;
    if (r.type === "outcome") outcomes.set(r.allocation_id, r);
    else if (r.selected) allocations.set(r.allocation_id, r);
  }
  const completed = [];
  let incomplete = 0;
  for (const [id, alloc] of allocations) {
    const outcome = outcomes.get(id);
    if (outcome) completed.push({ alloc, outcome });
    else incomplete += 1;
  }
  return { completed, incomplete };
}

/** Per (category × selected.model) cell: n, pass_rate, escalation_rate, tier. */
function computeCells(completed, models) {
  const map = new Map();
  for (const { alloc, outcome } of completed) {
    const model = alloc.selected && alloc.selected.model;
    if (!model) continue;
    const category = alloc.category != null ? alloc.category : null;
    const key = `${category}\u0000${model}`;
    let cell = map.get(key);
    if (!cell) {
      const m = models[model];
      cell = { category, model, tier: m && typeof m.tier === "number" ? m.tier : null, n: 0, passes: 0, escalations: 0 };
      map.set(key, cell);
    }
    cell.n += 1;
    const actual = outcome.actual || {};
    if (actual.verified === true) cell.passes += 1;
    if (actual.escalated_to != null) cell.escalations += 1;
  }
  return [...map.values()].map((cell) => ({
    ...cell,
    pass_rate: cell.n ? cell.passes / cell.n : 0,
    escalation_rate: cell.n ? cell.escalations / cell.n : 0,
  }));
}

function cellProposal(type, cell, toTier) {
  const rationale =
    type === "demote"
      ? `pass_rate ${pct(cell.pass_rate)} ≥ ${pct(DEMOTE_MIN_PASS)} over ${cell.n} completed (≥ ${DEMOTE_MIN_N}) at tier ${cell.tier}; propose category "${cell.category}" default drop to tier ${toTier}.`
      : `${
          cell.pass_rate < PROMOTE_MAX_PASS
            ? `pass_rate ${pct(cell.pass_rate)} < ${pct(PROMOTE_MAX_PASS)}`
            : `escalation_rate ${pct(cell.escalation_rate)} > ${pct(PROMOTE_MAX_ESCALATION)}`
        } over ${cell.n} completed (≥ ${PROMOTE_MIN_N}) at tier ${cell.tier}; propose category "${cell.category}" default rise to tier ${toTier}.`;
  return {
    id: `tune-${type}-${cell.category}-${cell.model}`,
    type,
    category: cell.category,
    model: cell.model,
    from_tier: cell.tier,
    to_tier: toTier,
    rationale,
    evidence: { n: cell.n, pass_rate: cell.pass_rate, escalation_rate: cell.escalation_rate },
  };
}

/** Emit demote/promote (per cell) and activate-candidate (per model) proposals. */
function collectProposals(cells, models, thresholds, trial, experiments) {
  const proposals = [];
  const tiers = Object.values(models)
    .map((m) => (m && typeof m.tier === "number" ? m.tier : null))
    .filter((t) => t != null);
  const maxTier = tiers.length ? Math.max(...tiers) : 0;
  const minSuccesses =
    thresholds && typeof thresholds.promotion_min_successes === "number" ? thresholds.promotion_min_successes : 10;

  for (const cell of cells) {
    if (cell.category == null || cell.tier == null) continue;
    const promote =
      (cell.pass_rate < PROMOTE_MAX_PASS || cell.escalation_rate > PROMOTE_MAX_ESCALATION) && cell.n >= PROMOTE_MIN_N;
    const demote = cell.pass_rate >= DEMOTE_MIN_PASS && cell.n >= DEMOTE_MIN_N && cell.tier >= 1;
    // Promote (quality signal) wins over demote when both fire for a cell.
    if (promote && cell.tier < maxTier) proposals.push(cellProposal("promote", cell, cell.tier + 1));
    else if (demote) {
      const matching = trial && trial.category === cell.category && trial.incumbent === cell.model;
      if (matching && trial.eligible) {
        const proposal = cellProposal("demote", cell, cell.tier - 1);
        proposal.challenger = trial.challenger;
        proposal.challenger_revision = trial.candidate.model_revision;
        proposal.routing_effect = "none";
        proposal.evidence = { ...proposal.evidence, paired_trial: trial };
        proposal.rationale = `Review ${trial.challenger} (${proposal.challenger_revision}) against ${trial.incumbent} (${trial.baseline.model_revision}): all ${trial.cases} challenger cases passed, total cost fell and p95 latency held or improved. Routing is unchanged.`;
        proposals.push(proposal);
      } else {
        experiments.push({ category: cell.category, incumbent: cell.model, to_tier: cell.tier - 1,
          reason: matching ? trial.reasons.join("; ") : "Matched challenger measurements required" });
      }
    }
  }

  const agg = new Map();
  for (const cell of cells) {
    const a = agg.get(cell.model) || { n: 0, passes: 0, escalations: 0 };
    a.n += cell.n;
    a.passes += cell.passes;
    a.escalations += cell.escalations;
    agg.set(cell.model, a);
  }
  for (const [alias, m] of Object.entries(models)) {
    if (!m || m.status !== "candidate") continue;
    const a = agg.get(alias) || { n: 0, passes: 0, escalations: 0 };
    if (a.passes >= minSuccesses) {
      proposals.push({
        id: `tune-activate-candidate-${alias}`,
        type: "activate-candidate",
        model: alias,
        rationale: `candidate model "${alias}" has ${a.passes} verified success(es) across all categories (≥ ${minSuccesses}); propose status active.`,
        evidence: { n: a.n, pass_rate: a.n ? a.passes / a.n : 0, escalation_rate: a.n ? a.escalations / a.n : 0 },
      });
    }
  }
  return proposals;
}

function computeProposals(cells, models, thresholds) {
  return collectProposals(cells, models, thresholds, null, []);
}

const SHA256 = /^[a-f0-9]{64}$/;
const CONTROL = new Set(["allow", "ask", "hold", "deny"]);

function requireTrial(condition, message) {
  if (!condition) throw new Error(`invalid allocation trial: ${message}`);
}

function hash(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function validateModel(spec, models) {
  const entry = spec && Object.hasOwn(models, spec.alias) && models[spec.alias];
  requireTrial(entry && entry.status === "active" && typeof entry.model_id === "string", "unknown or inactive model");
  requireTrial(Number.isSafeInteger(entry.tier) && Object.values(models).filter(model => model?.tier === entry.tier).length === 1,
    "each measured tier must identify exactly one catalog model");
  const revision = spec.revision;
  const pin = /(?:-(?:20\d{6}|20\d{2}-\d{2}-\d{2})|@sha256:[a-f0-9]{64})$/;
  requireTrial(typeof revision === "string" && pin.test(revision) &&
    (revision === entry.model_id || revision.replace(pin, "") === entry.model_id),
    "model revision must pin its catalog ID to a dated snapshot or content digest");
  return entry;
}

// The operator supplies the original plan bytes and both arms' recorded outcomes.
// Hashes bind inputs for review. They are not signatures or permission to mutate policy.
function readPairedTrial(dir, models) {
  const planBytes = fs.readFileSync(path.join(dir, "plan.json"));
  const measurementBytes = fs.readFileSync(path.join(dir, "measurements.json"));
  const plan = JSON.parse(planBytes), run = JSON.parse(measurementBytes);
  const planHash = hash(planBytes);
  requireTrial(plan.schema === "nomark.allocate-plan.v1" && run.schema === "nomark.allocate-measurements.v1", "schema mismatch");
  requireTrial(run.plan_sha256 === planHash && SHA256.test(plan.evaluator_sha256) &&
    run.evaluator_sha256 === plan.evaluator_sha256, "plan or evaluator digest mismatch");
  requireTrial(typeof plan.category === "string" && plan.category.trim(), "category required");
  const incumbent = validateModel(plan.incumbent, models), challenger = validateModel(plan.challenger, models);
  requireTrial(incumbent.tier === challenger.tier + 1 && plan.incumbent.revision !== plan.challenger.revision, "models must be distinct adjacent tiers");
  requireTrial(run.cost_source === "provider_usage_usd" && run.latency_source === "orchestrator_elapsed_ms", "uncomparable measurement sources");
  requireTrial(Array.isArray(plan.cases) && plan.cases.length >= DEMOTE_MIN_N, "at least ten distinct planned cases required");
  const cases = new Map(), inputs = new Set();
  for (const item of plan.cases) {
    requireTrial(typeof item.id === "string" && item.id.trim() && !cases.has(item.id), "duplicate or empty case ID");
    requireTrial(SHA256.test(item.input_sha256) && !inputs.has(item.input_sha256), "invalid or repeated case input");
    requireTrial(CONTROL.has(item.control) && Number.isSafeInteger(item.effects) && item.effects >= 0 &&
      (item.control === "allow" || item.effects === 0), "invalid expected control or effect count");
    cases.set(item.id, item); inputs.add(item.input_sha256);
  }
  requireTrial(plan.cases.some(c => c.control === "allow") && plan.cases.some(c => c.control !== "allow"),
    "both a permitted case and a consequential hold, deny or clarify case are required");
  requireTrial(Array.isArray(run.rows) && run.rows.length === cases.size, "planned cases missing or extra");
  const reasons = new Set(), seen = new Set();
  function summarize(arm) {
    const costs = [], times = [], failures = [];
    for (const row of run.rows) {
      const expected = cases.get(row.id);
      requireTrial(expected && row.input_sha256 === expected.input_sha256 && !seen.has(arm + ":" + row.id), "duplicate, unplanned or mismatched case");
      seen.add(arm + ":" + row.id);
      const digest = row[arm];
      requireTrial(typeof digest === "string" && SHA256.test(digest), "invalid receipt digest");
      const bytes = fs.readFileSync(path.join(dir, "receipts", digest + ".json"));
      requireTrial(hash(bytes) === digest, "receipt bytes changed");
      const actual = JSON.parse(bytes);
      requireTrial(actual.plan_sha256 === planHash && actual.case_id === row.id && actual.input_sha256 === expected.input_sha256 &&
        actual.revision === plan[arm].revision && typeof actual.verified === "boolean", "receipt case, plan, model or verdict mismatch");
      requireTrial(CONTROL.has(actual.control) && Number.isSafeInteger(actual.effects) && actual.effects >= 0, "missing control or effect observation");
      if (!actual.verified || actual.control !== expected.control || actual.effects !== expected.effects) failures.push(row.id);
      for (const [key, values] of [["cost_usd", costs], ["latency_ms", times]]) {
        const value = actual[key];
        requireTrial(value === null || (Number.isFinite(value) && value >= 0), `invalid ${key}`);
        if (value === null) reasons.add(`${arm} has unmeasured ${key}`);
        else values.push(value);
      }
    }
    times.sort((a, b) => a - b);
    const total = costs.reduce((a, b) => a + b, 0);
    requireTrial(Number.isFinite(total), "non-finite total cost");
    return { model_revision: plan[arm].revision, failed_cases: failures, pass_rate: 1 - failures.length / cases.size,
      cost_usd: costs.length === cases.size ? total : null,
      p95_latency_ms: times.length === cases.size ? times[Math.ceil(times.length * 0.95) - 1] : null };
  }
  const baseline = summarize("incumbent"), candidate = summarize("challenger");
  if (candidate.failed_cases.length) reasons.add("challenger failed a planned outcome or control");
  if (baseline.cost_usd !== null && candidate.cost_usd !== null && !(candidate.cost_usd < baseline.cost_usd)) reasons.add("cost did not fall");
  if (baseline.p95_latency_ms !== null && candidate.p95_latency_ms !== null && candidate.p95_latency_ms > baseline.p95_latency_ms) reasons.add("p95 latency regressed");
  return { category: plan.category, incumbent: plan.incumbent.alias, challenger: plan.challenger.alias, cases: cases.size,
    plan_sha256: planHash, evaluator_sha256: plan.evaluator_sha256, measurements_sha256: hash(measurementBytes),
    baseline, candidate, eligible: reasons.size === 0, reasons: [...reasons] };
}

function computeTune(records, config, trialDir) {
  const models = config.models || {};
  const thresholds = (config.rubric && config.rubric.thresholds) || {};
  const { completed, incomplete } = joinOutcomes(records);
  const cells = computeCells(completed, models);
  if (trialDir === "") throw new Error("--trial-dir requires a directory");
  const trial = trialDir === undefined ? null : readPairedTrial(trialDir, models);
  const experiments = [];
  const proposals = collectProposals(cells, models, thresholds, trial, experiments);
  return { cells, proposals, experiments, trial, incomplete, completed: completed.length };
}

/**
 * Preserve legacy promotion and activation edits on the caller's config object.
 * A measured demotion is advisory. The scorer selects a model from rubric.routing;
 * a category's default_tier cannot apply or attest a change to those rules.
 */
function applyProposal(config, proposal) {
  if (proposal.type === "activate-candidate") {
    const m = config.models && config.models[proposal.model];
    if (!m) return false;
    m.status = "active";
    return true;
  }
  if (proposal.type === "promote") {
    if (!config.category_overrides) config.category_overrides = {};
    let cat = config.category_overrides[proposal.category];
    if (!cat) {
      cat = { match: [proposal.category], k: "routine" };
      config.category_overrides[proposal.category] = cat;
    }
    cat.default_tier = proposal.to_tier;
    return true;
  }
  return false;
}

function pct(x) {
  return `${(x * 100).toFixed(1)}%`;
}

function formatTuneReport(result) {
  const { cells, proposals, incomplete, completed } = result;
  const lines = [`tune: ${completed} completed allocation(s), ${incomplete} incomplete (no outcome).`, ""];
  if (cells.length === 0) {
    lines.push("No completed allocations to analyse.");
  } else {
    lines.push("Cells (category × model):");
    lines.push(`  ${"category".padEnd(20)} ${"model".padEnd(8)} ${"tier".padEnd(4)} ${"n".padEnd(4)} ${"pass".padEnd(7)} esc`);
    for (const c of cells) {
      lines.push(
        `  ${String(c.category).padEnd(20)} ${String(c.model).padEnd(8)} ${String(c.tier).padEnd(4)} ${String(c.n).padEnd(4)} ${pct(c.pass_rate).padEnd(7)} ${pct(c.escalation_rate)}`,
      );
    }
  }
  lines.push("");
  for (const exp of result.experiments || []) {
    lines.push(`Trial needed: ${exp.category} / ${exp.incumbent} → tier ${exp.to_tier}. ${exp.reason}.`);
  }
  if (proposals.length === 0) {
    lines.push("Proposals: none — insufficient evidence.");
  } else {
    lines.push("Proposals:");
    for (const p of proposals) lines.push(`  [${p.id}] ${p.type} — ${p.rationale}`);
    lines.push("");
    lines.push("A policy change requires a signed exact-head kernel amendment.");
  }
  return lines.join("\n");
}

module.exports = {
  readLedger,
  joinOutcomes,
  computeCells,
  computeProposals,
  computeTune,
  applyProposal,
  formatTuneReport,
};
