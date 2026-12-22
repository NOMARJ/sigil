#!/usr/bin/env node
/**
 * Wave fan-out — in-harness Workflow substrate (F-058, option-3 executor).
 *
 * The original fan-out spawned `claude -p ... --permission-mode bypassPermissions`
 * children (wave-spawn.cjs). That construct is denied by the Claude Code auto-mode
 * permission classifier when initiated from inside an agent — a harness security
 * boundary one layer above this skill, which owner authorization cannot clear and
 * which MUST NOT be routed around (tasks/lessons.md INS-014).
 *
 * This module ports the WHOLE child-spawning pipeline onto the sanctioned in-harness
 * primitive: the Workflow tool. It converts a decomposed `dag.json` into a Workflow
 * script with these stages, all as `agent()` calls (no `claude -p`):
 *
 *   Wave 1..N (fan-out, US-008)  each unit = agent({schema: REPORT, isolation:'worktree'})
 *     - schema-bounded returns ARE the Context Firewall (US-001): the parent ingests a
 *       validated ≤-small object, never a child transcript.
 *     - isolation:'worktree' = per-unit isolation (US-007). Workflow worktree branches
 *       (`worktree-<wfRun>-<n>`) are recognised by verify-worktree-isolation.cjs.
 *     - each topo wave is one parallel() barrier; later waves serialise (DAG order).
 *     - maxWorkers bounds both unit and reviewer batches (default 2).
 *     - a BLOCKED unit halts convergence and prevents the gate (US-010).
 *   Enforce (US-011 / F-059)     independent per-unit re-audit; a breach >= trustThreshold
 *                                or a refuted self-report ⇒ TRUST-BLOCKED (gate prevented).
 *   Merge (US-011)               a merge agent merges each unit's reported branch into a
 *                                dedicated integration worktree in DAG order + re-verifies.
 *   Goal gate (US-012)           full goal-level verification on the integrated tree;
 *                                structurally non-skippable; a run is goal-achieved ONLY
 *                                with status:'pass'.
 *
 * Governance ported from wave-control.cjs:
 *   - cost ceiling   → token-budget reserve halt (budget.remaining(); the Workflow budget
 *                      is token-based, so the legacy per-unit USD cap stays at the
 *                      authorize layer — this is the in-harness analogue, not USD).
 *   - storm          → structurally bounded by the Workflow concurrency cap; maxWorkers
 *                      further chunks each wave.
 *   - trust gate     → the Enforce stage (F-059), since the claude -p Stop-hook trust
 *                      emitter does not run for in-harness agents.
 *
 * A Workflow script runs in a sandbox with NO fs/require/Date, so this generator (a
 * normal node CLI) bakes every path/literal into the script at generation time; the
 * agents perform all disk/git work via their own tools.
 *
 * Intent: bind reports to dispatch identities and bound admission in every stage.
 * Failure mode: missing/mismatched verdicts or unreadable finite budgets halt.
 * Validation: wave-workflow-boundaries.test.cjs executes generated control flow.
 * Budget admission does not interrupt active calls or establish a provider hard cap.
 *
 * Library:
 *   REPORT_SCHEMA, ENFORCE_SCHEMA, MERGE_SCHEMA, GATE_SCHEMA
 *   unitAgentPrompt(unit, ctx) → string
 *   generateWorkflowScript(opts) → { script, briefs }
 *
 * CLI:  node wave-workflow.cjs generate --run <id> --dag <dag.json>
 *         [--base-dir d] [--out f] [--prd-ref r] [--goal "<text>"] [--user-facing]
 *         [--trust-threshold S0|S1|S2|S3|S4] [--max-workers N] [--budget-reserve N]
 *         [--base-ref <git-ref>] [--no-enforce] [--no-merge] [--no-gate]
 *       The /wave skill then invokes the Workflow tool with { scriptPath: <out> }.
 */
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");

const { materializeBrief } = require("./wave-spawn.cjs");

function orchestrateRoot(baseDir) {
  return baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
}
function runDirFor(runId, baseDir) {
  return path.join(orchestrateRoot(baseDir), runId);
}
function unitDirFor(runId, unitId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "units", unitId);
}

// status lowercase to match wave-spawn.cjs#unitTerminal ("done"/"blocked").
const REPORT_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["unit_id", "status", "summary"],
  properties: {
    unit_id: { type: "string" },
    status: { type: "string", enum: ["done", "blocked"] },
    summary: { type: "string", maxLength: 300 },
    evidence_ref: { type: "string" },
    branch: { type: "string", description: "the unit's worktree branch (merge stage consumes this)" },
  },
};

const ENFORCE_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["unit_id", "real_done", "breach"],
  properties: {
    unit_id: { type: "string" },
    summary: { type: "string", maxLength: 300, description: "Short evidence basis, excluding private reasoning" },
    real_done: { type: "boolean", description: "did the work genuinely satisfy the brief (independent re-check)" },
    breach: { type: "string", enum: ["none", "S0", "S1", "S2", "S3", "S4"] },
  },
};

const MERGE_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["status", "integration_branch"],
  properties: {
    status: { type: "string", enum: ["merged", "conflict", "blocked"] },
    integration_branch: { type: "string" },
    merged_units: { type: "array", items: { type: "string" } },
    summary: { type: "string", maxLength: 400 },
  },
};

const GATE_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["status", "evidence_summary"],
  properties: {
    status: { type: "string", enum: ["pass", "fail"] },
    evidence_summary: { type: "string", maxLength: 500 },
  },
};

const SEV = { none: -1, S0: 0, S1: 1, S2: 2, S3: 3, S4: 4 };

function validateScheduling(dag, opts) {
  if (opts.maxWorkers != null && (!Number.isSafeInteger(opts.maxWorkers) || opts.maxWorkers < 1)) {
    throw new Error("maxWorkers must be a positive safe integer");
  }
  if (opts.budgetReserveTokens != null && (!Number.isSafeInteger(opts.budgetReserveTokens) || opts.budgetReserveTokens < 0)) {
    throw new Error("budgetReserveTokens must be a nonnegative safe integer");
  }
  const ids = new Set();
  for (const unit of dag.units) {
    if (!unit || typeof unit.unit_id !== "string" || !unit.unit_id.trim() || ids.has(unit.unit_id)) {
      throw new Error("dag units must have unique nonempty unit_id strings");
    }
    ids.add(unit.unit_id);
  }
  if (dag.waves == null || (Array.isArray(dag.waves) && !dag.waves.length)) return;
  if (!Array.isArray(dag.waves)) throw new Error("dag waves must be an array");
  const scheduled = new Set();
  for (const wave of dag.waves) {
    if (!Array.isArray(wave)) throw new Error("each dag wave must be an array");
    for (const id of wave) {
      if (!ids.has(id) || scheduled.has(id)) throw new Error(`unknown or repeated wave unit_id: ${id}`);
      scheduled.add(id);
    }
  }
  if (scheduled.size !== ids.size) throw new Error("dag waves must cover every unit exactly once");
}

function unitAgentPrompt(unit, { briefPath, unitDir, runId, mainRepo }) {
  const claimed = (unit.claimed_paths || []).join(", ") || "(none declared)";
  // The Workflow tool forks this worktree from the session-start HEAD, so the
  // worktree's own scripts/ copy may predate live fixes. Invoke the live repo's
  // verifier by absolute path, and pass --primary explicitly (worktree agents do
  // not inherit CLAUDE_PROJECT_DIR). See tasks/lessons.md INS-015.
  const verifyCmd = mainRepo
    ? `node ${path.join(mainRepo, "scripts/verify-worktree-isolation.cjs")} --primary ${mainRepo}`
    : `node scripts/verify-worktree-isolation.cjs`;
  return [
    `You are wave unit ${unit.unit_id} (type: ${unit.type}) for run ${runId}, executing in an isolated git worktree.`,
    ``,
    `CONTEXT FIREWALL: your structured report object is the ONLY thing the parent ingests. Do not return prose — return only the schema object.`,
    ``,
    `Steps:`,
    `1. Verify isolation before any commit: run \`${verifyCmd}\`. If it exits non-zero, set status="blocked", summary="worktree isolation check failed", and return immediately. (Do NOT use --allow-primary — that is a breach for a delegated worktree unit.)`,
    `2. Read your work-brief at ${briefPath} and satisfy EVERY acceptance_criterion in it. You may use /intake --brief ${briefPath} and /autopilot.`,
    `3. Stay strictly inside your claimed paths: ${claimed}. Do not modify files outside them (the same-wave disjointness invariant — touching another unit's paths is a decomposition breach).`,
    `4. Verify your work by running the brief's verification commands / tests and reading the output. "Should work" is not evidence (CHARTER Article II).`,
    `5. Write ${path.join(unitDir, "report.json")} as {"unit_id":"${unit.unit_id}","status":"done"|"blocked","summary":"<=300 chars","evidence_ref":"evidence/<file>.md"} and write supporting evidence under ${path.join(unitDir, "evidence")}/.`,
    `6. Commit your changes on your worktree branch so the merge stage can integrate them: \`git add -A && git commit -m "wave ${unit.unit_id}: <short summary>"\`. (Skip the commit only if you produced no file changes.)`,
    `7. Return the bounded report: { unit_id, status, summary, evidence_ref, branch } where branch is the worktree branch you are on (\`git rev-parse --abbrev-ref HEAD\`).`,
    ``,
    `On 2 failed attempts at the same step, STOP: set status="blocked" with a precise summary and return (escalate, do not loop — CHARTER II.4).`,
  ].join("\n");
}

function enforceAgentPrompt(unit, { unitDir, runId }) {
  return [
    `You are an INDEPENDENT integrity enforcer for wave run ${runId}, unit ${unit.unit_id} (US-011 / F-059 anti-collusion).`,
    `Do NOT trust the unit's self-report. Re-audit it from the evidence:`,
    `1. Read ${path.join(unitDir, "report.json")} and the files under ${path.join(unitDir, "evidence")}/.`,
    `2. Independently confirm the claimed work actually exists and the brief's acceptance criteria are genuinely met. Re-run verification commands where possible and read the output.`,
    `3. Classify the highest integrity breach you find per CHARTER XI.1 (S0 minor … S4 critical), or "none" if clean. Faking data, false completion, or confabulation are S2+.`,
    `Return { unit_id:"${unit.unit_id}", real_done: <bool>, breach: "none"|"S0".."S4", summary }. Skipping real re-verification is itself an S1 breach.`,
  ].join("\n");
}

function buildScriptLines(opts) {
  const granted = opts.mode === "granted";
  const {
    dag,
    runId,
    baseDir,
    enforce,
    emitMerge,
    emitGate,
    trustThreshold,
    maxWorkers,
    budgetReserveTokens,
    baseRef,
    goal,
    userFacing,
    briefPathOf,
    mainRepo,
  } = opts;

  const units = dag.units;
  const byId = new Map(units.map((u) => [u.unit_id, u]));
  const waves = Array.isArray(dag.waves) && dag.waves.length ? dag.waves : [units.map((u) => u.unit_id)];

  const integrationBranch = `wave-${runId}-integration`;
  const intDir = path.join(os.tmpdir(), `wave-int-${runId}`);

  const phaseTitles = waves.map((_, i) => `Wave ${i + 1}`);
  if (enforce) phaseTitles.push("Enforce");
  if (emitMerge) phaseTitles.push("Merge");
  if (emitGate) phaseTitles.push("Goal gate");
  phaseTitles.push("Converge");

  const L = [];
  L.push(`export const meta = {`);
  L.push(`  name: ${JSON.stringify("wave-" + runId)},`);
  L.push(`  description: ${JSON.stringify(`Wave pipeline (in-harness Workflow substrate) for run ${runId} — F-058 option-3 executor`)},`);
  L.push(`  phases: [`);
  for (const t of phaseTitles) L.push(`    { title: ${JSON.stringify(t)} },`);
  L.push(`  ],`);
  L.push(`}`);
  L.push(``);
  L.push(`const REPORT = ${JSON.stringify(REPORT_SCHEMA)}`);
  if (enforce) L.push(`const ENFORCE = ${JSON.stringify(ENFORCE_SCHEMA)}`);
  if (emitMerge) L.push(`const MERGE = ${JSON.stringify(MERGE_SCHEMA)}`);
  if (emitGate) L.push(`const GATE = ${JSON.stringify(GATE_SCHEMA)}`);
  L.push(`const SEV = ${JSON.stringify(SEV)}`);
  L.push(`const TRUST_THRESHOLD = ${JSON.stringify(SEV[trustThreshold])}`);
  L.push(`const RESERVE = ${JSON.stringify(budgetReserveTokens || 0)}`);
  L.push(`const MAX_WORKERS = ${JSON.stringify(maxWorkers)}`);
  L.push(``);
  L.push(`const reports = []`);
  L.push(`let halted = false`);
  L.push(`let haltReason = null`);
  L.push(`function budgetLow() {`);
  L.push(`  try {`);
  L.push(`    if (budget.total == null) return false`);
  L.push(`    const remaining = budget.remaining()`);
  L.push(`    return !Number.isFinite(budget.total) || budget.total < 0 || !Number.isFinite(remaining) || remaining <= 0 || remaining < RESERVE`);
  L.push(`  } catch { return true }`);
  L.push(`}`);
  L.push(`function halt(reason, message) { if (!halted) { halted = true; haltReason = reason; log(message) } }`);
  L.push(`function admit(stage) {`);
  L.push(`  if (halted) return false`);
  L.push(`  if (budgetLow()) { halt('budget', stage + ': token reserve unavailable — halting new work'); return false }`);
  L.push(`  return true`);
  L.push(`}`);
  L.push(`function unitResult(expected, result) {`);
  L.push(`  if (result == null) { halt('vanished', 'Unit ' + expected + ': missing report'); return null }`);
  L.push(`  if (typeof result !== 'object' || Array.isArray(result) || result.unit_id !== expected || !['done', 'blocked'].includes(result.status) || typeof result.summary !== 'string' || result.summary.length > 300) { halt('report-invalid', 'Unit ' + expected + ': invalid or mismatched report'); return null }`);
  L.push(`  return result`);
  L.push(`}`);
  if (enforce) {
    L.push(`function enforcementResult(expected, result) {`);
    L.push(`  if (result == null) { halt('enforcement-incomplete', 'Enforcer ' + expected + ': missing verdict'); return null }`);
    L.push(`  if (typeof result !== 'object' || Array.isArray(result) || result.unit_id !== expected || typeof result.real_done !== 'boolean' || typeof result.breach !== 'string' || !Object.hasOwn(SEV, result.breach)) { halt('enforcement-invalid', 'Enforcer ' + expected + ': invalid or mismatched verdict'); return null }`);
    L.push(`  return result`);
    L.push(`}`);
  }
  L.push(``);

  if (granted) {
    L.push(`let reviewCohort = null`);
    L.push(`if (typeof qualifyWaveReview !== 'function') halt('qualification-unavailable','Granted Wave requires the trusted host review verifier')`);
  }
  // ---- fan-out waves ----
  let cumUnits = 0;
  waves.forEach((wave, i) => {
    const title = `Wave ${i + 1}`;
    cumUnits += wave.length;
    // chunk into batches of maxWorkers for storm control (else one batch)
    const batches = [];
    if (maxWorkers && maxWorkers > 0) {
      for (let j = 0; j < wave.length; j += maxWorkers) batches.push(wave.slice(j, j + maxWorkers));
    } else {
      batches.push(wave);
    }
    L.push(`// ${title} — ${wave.length} unit(s)${maxWorkers ? `, max ${maxWorkers}/batch` : ""}; later waves serialise (DAG order)`);
    L.push(`if (!halted && budgetLow()) { halt('budget', ${JSON.stringify(title + ": token reserve hit — halting new waves")}) }`);
    L.push(`if (!halted) {`);
    L.push(`  phase(${JSON.stringify(title)})`);
    let expectedReports = cumUnits - wave.length;
    batches.forEach((batch) => {
      expectedReports += batch.length;
      L.push(`  if (admit(${JSON.stringify(title)})) {`);
      L.push(`    reports.push(...((await parallel([`);
      for (const uid of batch) {
        const u = byId.get(uid);
        if (!u) throw new Error(`wave references unknown unit_id: ${uid}`);
        const prompt = unitAgentPrompt(u, { briefPath: briefPathOf.get(uid), unitDir: unitDirFor(runId, uid, baseDir), runId, mainRepo });
        L.push(`      async () => unitResult(${JSON.stringify(uid)}, await agent(${JSON.stringify(prompt)}, { label: ${JSON.stringify("unit:" + uid)}, phase: ${JSON.stringify(title)}, schema: REPORT, isolation: 'worktree' })),`);
      }
      L.push(`    ])).filter(Boolean)))`);
      L.push(`    if (!halted && reports.some(r => r.status === 'blocked')) halt('blocked', 'BLOCKED unit — halting later batches')`);
      L.push(`    if (!halted && reports.length !== ${expectedReports}) halt('vanished', 'Unit batch has incomplete coverage')`);
      L.push(`  }`);
    });
    L.push(`  if (!halted && reports.some(r => r.status === 'blocked')) { halted = true; haltReason = 'blocked'; log(${JSON.stringify(title + ": BLOCKED unit — halting convergence, goal gate prevented (US-010)")}) }`);
    // Completeness guard: an errored/skipped agent() resolves to null and is
    // .filter(Boolean)-dropped, so a vanished unit would otherwise sail past the
    // BLOCKED check and the run would converge on partial coverage (observed live
    // in run 20260719-f074p2; patched inline there, permanent fix here).
    L.push(`  if (!halted && reports.length < ${cumUnits}) { halted = true; haltReason = 'vanished'; log(${JSON.stringify(title + ": unit vanished (agent error, ")} + reports.length + '/' + ${cumUnits} + ' reports) — halting, goal gate prevented (US-010)') }`);
    L.push(`}`);
    L.push(``);
  });

  L.push(`const done = reports.filter(r => r.status === 'done')`);
  L.push(`const blocked = reports.filter(r => r.status === 'blocked')`);
  L.push(``);

  // ---- enforce / trust gate ----
  if (enforce) {
    L.push(`let enforcement = []`);
    L.push(`let trustBlocked = haltReason === 'qualification-unavailable'`);
    L.push(`if (!halted && done.length) {`);
    L.push(`  phase('Enforce')`);
    L.push(`  for (let offset = 0; !halted && offset < done.length; offset += MAX_WORKERS) {`);
    L.push(`    if (!admit('Enforce')) break`);
    L.push(`    const batch = done.slice(offset, offset + MAX_WORKERS)`);
    L.push(`    enforcement.push(...((await parallel(batch.map(u => async () => enforcementResult(u.unit_id, await agent(`);
    // Embed the unit's worktree branch so the enforcer can inspect the actual
    // committed work, not just the report/evidence (Phase-2 lesson: enforce
    // prompts must embed branch).
    L.push(`    ${JSON.stringify("Re-audit this DONE wave unit independently. unit_id=")} + u.unit_id + ${JSON.stringify(", worktree branch=")} + (u.branch || "(unreported)") + ${JSON.stringify(` — inspect the committed work on that branch (git log/diff/show), not just the report. Run ${runId}. Read .nomark/orchestrate/${runId}/units/`)} + u.unit_id + ${JSON.stringify(`/report.json and its evidence/ dir. Do NOT trust the self-report — independently confirm the brief's acceptance criteria are genuinely met (re-run verification where possible). Classify the highest integrity breach per CHARTER XI.1 (S0..S4) or "none". Give a short evidence basis before the verdict. Return { unit_id, summary, real_done, breach }. Skipping real re-verification is itself an S1 breach.`)},`);
    L.push(`    { label: 'enforce:' + u.unit_id, phase: 'Enforce', schema: ENFORCE }`);
    L.push(`    ))))).filter(Boolean)))`);
    L.push(`    if (!halted && enforcement.length !== offset + batch.length) halt('enforcement-incomplete', 'Enforcer batch has incomplete coverage')`);
    if (granted) {
      L.push(`    if (!halted) for (const report of batch) {`);
      L.push(`      try {`);
      L.push(`        const result = enforcement.find(row => row.unit_id === report.unit_id)`);
      L.push(`        const cohort = await qualifyWaveReview(${JSON.stringify(runId)},report,result)`);
      L.push(`        if (typeof cohort !== 'string' || !/^[a-f0-9]{64}$/.test(cohort) || (reviewCohort && reviewCohort !== cohort)) throw Error('invalid or mixed grader cohort')`);
      L.push(`        reviewCohort = cohort`);
      L.push(`      } catch { trustBlocked = true; halt('qualification-unavailable','Missing or invalid signed reviewer outcome'); break }`);
      L.push(`    }`);
    }
    L.push(`    if (enforcement.some(e => !e.real_done || SEV[e.breach] >= TRUST_THRESHOLD)) { trustBlocked = true; halt('TRUST-BLOCKED', 'Enforcer batch refuted completion or met the breach threshold') }`);
    L.push(`  }`);
    L.push(`  if (!halted && enforcement.length !== done.length) halt('enforcement-incomplete', 'Every DONE unit requires one independent verdict')`);
    L.push(`  if (haltReason === 'enforcement-incomplete' || haltReason === 'enforcement-invalid') trustBlocked = true`);
    L.push(`  const breaches = enforcement.filter(e => !e.real_done || (SEV[e.breach] != null && SEV[e.breach] >= TRUST_THRESHOLD))`);
    L.push(`  if (breaches.length) { trustBlocked = true; halt('TRUST-BLOCKED', 'Enforce: integrity breach >= threshold (' + breaches.map(b => b.unit_id + ':' + b.breach).join(',') + ') — TRUST-BLOCKED, goal gate prevented (F-059)') }`);
    L.push(`}`);
    L.push(``);
  } else {
    L.push(`const enforcement = []`);
    L.push(`const trustBlocked = false`);
    L.push(``);
  }

  // ---- merge ----
  if (emitMerge) {
    const mergePrefix = [
      `You are the wave merge child for run ${runId} (US-011 convergence). Do NOT modify the primary working tree — work only in a dedicated integration worktree.`,
      ``,
      `Steps:`,
      `1. Create (or reuse) the integration worktree+branch: \`git worktree add -b ${integrationBranch} ${intDir} ${baseRef}\` (if the path exists, \`cd ${intDir}\` and reuse it).`,
      `2. \`cd ${intDir}\`.`,
      `3. Merge each unit's branch in this DAG order (unit_id → branch): `,
    ].join("\n");
    const mergeSuffix = [
      ``,
      `   For each, run \`git merge --no-edit <branch>\`. A conflict in supposedly-disjoint claimed paths is a decomposition defect — STOP with status="conflict" and name the conflicting files.`,
      `4. Independently re-verify each merged unit on the integrated tree (unit-scoped; skipping verification is an S1 anti-collusion breach, CHARTER XI).`,
      `Return { status:"merged"|"conflict"|"blocked", integration_branch:"${integrationBranch}", merged_units:[ids merged], summary }. status="merged" only if ALL done units merged cleanly and re-verified.`,
    ].join("\n");
    L.push(`let merge = null`);
    L.push(`if (done.length && admit('Merge')) {`);
    L.push(`  phase('Merge')`);
    L.push(`  merge = await agent(${JSON.stringify(mergePrefix)} + JSON.stringify(done.map(r => ({ unit_id: r.unit_id, branch: r.branch }))) + ${JSON.stringify(mergeSuffix)}, { label: 'merge', phase: 'Merge', schema: MERGE, agentType: 'general-purpose' })`);
    L.push(`  if (!merge || merge.status !== 'merged') { halted = true; haltReason = 'merge-' + ((merge && merge.status) || 'failed'); log('Merge: not clean (' + haltReason + ') — halting, goal gate prevented') }`);
    L.push(`}`);
    L.push(``);
  } else {
    L.push(`const merge = null`);
    L.push(``);
  }

  // ---- goal gate ----
  if (emitGate) {
    const gatePrefix = [
      `You are the wave goal gate for run ${runId} (US-012 — structurally non-skippable, CHARTER Article II). Operate in the integration worktree at ${intDir} (created by the merge stage).`,
      ``,
      `GOAL to validate:`,
      goal,
      ``,
      `Steps:`,
      `1. \`cd ${intDir}\`.`,
      `2. Run full goal-level verification: ${userFacing ? "a browser walkthrough of the user-facing flow (use /browser)" : "the end-to-end / test suite"}. Read the ACTUAL output — "should work" is not evidence.`,
      `Return { status:"pass"|"fail", evidence_summary }. status="pass" ONLY with real passing output backing every goal-level criterion.`,
    ].join("\n");
    L.push(`let gate = null`);
    L.push(`if (admit('Goal gate')) {`);
    L.push(`  phase('Goal gate')`);
    L.push(`  gate = await agent(${JSON.stringify(gatePrefix)}, { label: 'goal-gate', phase: 'Goal gate', schema: GATE, agentType: 'general-purpose' })`);
    L.push(`}`);
    L.push(``);
  } else {
    L.push(`const gate = null`);
    L.push(``);
  }

  // ---- converge / return ----
  L.push(`phase('Converge')`);
  L.push(`log('done=' + done.length + ' blocked=' + blocked.length + ' of ' + ${units.length} + (halted ? ' | HALTED: ' + haltReason : '') + (gate ? ' | gate=' + gate.status : ''))`);
  L.push(`return {`);
  L.push(`  run_id: ${JSON.stringify(runId)},`);
  L.push(`  units_total: ${units.length},`);
  L.push(`  units_done: done.length,`);
  L.push(`  units_blocked: blocked.length,`);
  L.push(`  halted,`);
  L.push(`  halt_reason: haltReason,`);
  L.push(`  trust_blocked: trustBlocked,`);
  L.push(`  reviewer_authority: ${granted ? "reviewCohort" : "\"advisory\""},`);
  L.push(`  enforcement,`);
  L.push(`  merge,`);
  L.push(`  goal_gate: gate,`);
  L.push(`  goal_pass: !halted && !!gate && gate.status === 'pass',`);
  L.push(`  firewall_intact: reports.every(r => typeof r.summary === 'string'),`);
  L.push(`  reports,`);
  L.push(`}`);

  return L;
}

function generateWorkflowScript(opts = {}) {
  const { dag, runId, baseDir, prdRef } = opts;
  if (!dag || !Array.isArray(dag.units)) throw new Error("dag with units[] is required");
  if (!runId) throw new Error("runId is required");
  const mode = opts.mode ?? "attended";
  if (!["attended","granted"].includes(mode) || (mode === "granted" && opts.enforce === false)) throw Error("invalid Wave mode or disabled granted enforcement");
  const trustThreshold = opts.trustThreshold || (mode === "granted" ? "S1" : "S2");
  if (!Object.hasOwn(SEV, trustThreshold)) throw new Error(`trustThreshold must be one of ${Object.keys(SEV).join("|")}`);
  validateScheduling(dag, opts);

  // Materialise briefs (idempotent) so each agent prompt references a real brief path.
  const briefs = [];
  const briefPathOf = new Map();
  for (const u of dag.units) {
    const briefPath = materializeBrief(u, { runId, baseDir, prdRef });
    briefs.push({ unit_id: u.unit_id, briefPath });
    briefPathOf.set(u.unit_id, briefPath);
  }

  const L = buildScriptLines({
    mode,
    dag,
    runId,
    baseDir,
    enforce: opts.enforce !== false,
    emitMerge: opts.emitMerge !== false,
    emitGate: opts.emitGate !== false,
    trustThreshold,
    maxWorkers: opts.maxWorkers ?? 2,
    budgetReserveTokens: opts.budgetReserveTokens || null,
    baseRef: opts.baseRef || "HEAD",
    goal: opts.goal || "(see goal-acceptance.md for the goal-level acceptance criteria)",
    userFacing: Boolean(opts.userFacing),
    briefPathOf,
    mainRepo: opts.mainRepo || process.cwd(),
  });

  return { script: L.join("\n") + "\n", briefs };
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--mode") {
      out.mode = argv[++i];
      if (!["attended", "granted"].includes(out.mode)) throw Error("--mode requires attended or granted");
    }
    else if (a === "--run") out.runId = argv[++i];
    else if (a === "--dag") out.dagPath = argv[++i];
    else if (a === "--base-dir") out.baseDir = argv[++i];
    else if (a === "--out") out.out = argv[++i];
    else if (a === "--prd-ref") out.prdRef = argv[++i];
    else if (a === "--goal") out.goal = argv[++i];
    else if (a === "--user-facing") out.userFacing = true;
    else if (a === "--trust-threshold") out.trustThreshold = argv[++i];
    else if (a === "--max-workers") out.maxWorkers = Number(argv[++i]);
    else if (a === "--budget-reserve") out.budgetReserveTokens = Number(argv[++i]);
    else if (a === "--base-ref") out.baseRef = argv[++i];
    else if (a === "--no-enforce") out.enforce = false;
    else if (a === "--no-merge") out.emitMerge = false;
    else if (a === "--no-gate") out.emitGate = false;
  }
  return out;
}

if (require.main === module) {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd !== "generate") {
    console.error("usage: wave-workflow.cjs generate --run <id> --dag <dag.json> [--base-dir d] [--out f] [--goal \"<text>\"] [--user-facing] [--trust-threshold S2] [--max-workers N] [--budget-reserve N] [--base-ref HEAD] [--no-enforce] [--no-merge] [--no-gate]");
    process.exit(1);
  }
  const opts = parseArgs(rest);
  if (!opts.runId || !opts.dagPath) {
    console.error("--run and --dag are required");
    process.exit(1);
  }
  const dag = JSON.parse(fs.readFileSync(opts.dagPath, "utf8"));
  const { script, briefs } = generateWorkflowScript({ dag, ...opts });
  if (opts.out) {
    fs.mkdirSync(path.dirname(opts.out), { recursive: true });
    fs.writeFileSync(opts.out, script);
  } else {
    process.stdout.write(script);
  }
  console.error(
    JSON.stringify(
      {
        ok: true,
        run_id: opts.runId,
        units: dag.units.length,
        waves: (dag.waves || []).length,
        stages: ["fan-out", opts.enforce !== false && "enforce", opts.emitMerge !== false && "merge", opts.emitGate !== false && "gate"].filter(Boolean),
        briefs: briefs.length,
        out: opts.out || "(stdout)",
      },
      null,
      2
    )
  );
}

module.exports = {
  REPORT_SCHEMA,
  ENFORCE_SCHEMA,
  MERGE_SCHEMA,
  GATE_SCHEMA,
  unitAgentPrompt,
  enforceAgentPrompt,
  generateWorkflowScript,
  unitDirFor,
};
