#!/usr/bin/env node
/**
 * Wave merge-child convergence + anti-collusion re-verification (F-058 / US-011).
 *
 * The parent does NO integration work. When all units are DONE it spawns a
 * dedicated merge child whose brief (constructed here) tells it to:
 *   1. merge the wave-{run}-{unit} branches into an integration branch in DAG
 *      order (same-wave units are file-disjoint per US-004 → no intra-wave
 *      conflict; any conflict is a DECOMPOSITION DEFECT → escalate, do not
 *      hand-resolve),
 *   2. INDEPENDENTLY re-verify each unit (unit-scoped: typecheck + lint +
 *      targeted tests on claimed_paths + the unit's own acceptance verification)
 *      — it must NOT trust the unit's report.json. Accepting DONE without
 *      re-verification is an S1 breach (anti-collusion, F-025).
 * The merge child emits its own heartbeats + report.json; the parent reads only
 * those (firewall preserved). Full 5-layer /verify runs once at the goal gate
 * (US-012), not per unit here — that would blow the cost ceiling on large waves.
 *
 * Library:
 *   integrationBranchFor(runId) → "wave-{runId}-integration"
 *   mergeOrder(dag, runId) → [{ unit_id, branch }]  (DAG wave order)
 *   reverifySpecFor(unit, opts) → { unit_id, claimed_paths, checks, acceptance }
 *   buildMergeBrief(dag, runId, opts) → { path, brief }
 *   mergeBranches(dag, runId, opts) → { ok, integration, merged, conflict? }
 *
 * CLI:  node wave-merge-brief.cjs build --run <id> --dag <dag.json>
 *       node wave-merge-brief.cjs merge --run <id> --dag <dag.json>
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const { recordEscalation } = require("./wave-control.cjs");
const { buildEnforcementSpec } = require("./wave-enforcer-brief.cjs");

function orchestrateRoot(baseDir) {
  return baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
}
function runDirFor(runId, baseDir) {
  return path.join(orchestrateRoot(baseDir), runId);
}

function integrationBranchFor(runId) {
  return `wave-${runId}-integration`;
}

/** Flatten the DAG into merge order: wave 0 (sorted), then wave 1, … */
function mergeOrder(dag, runId) {
  const waves = Array.isArray(dag.waves) && dag.waves.length ? dag.waves : [(dag.units || []).map((u) => u.unit_id)];
  const order = [];
  for (const wave of waves) {
    for (const unitId of [...wave].sort()) {
      order.push({ unit_id: unitId, branch: `wave-${runId}-${unitId}` });
    }
  }
  return order;
}

/** Read a unit's acceptance verification strings from its materialised brief, if present. */
function unitAcceptance(unit, runId, baseDir) {
  const briefPath = path.join(runDirFor(runId, baseDir), "units", unit.unit_id, "brief.json");
  if (!fs.existsSync(briefPath)) return [];
  try {
    const brief = JSON.parse(fs.readFileSync(briefPath, "utf8"));
    return (brief.acceptance_criteria || []).map((c) => c.verification).filter(Boolean);
  } catch {
    return [];
  }
}

/** Unit-scoped re-verification spec — NOT a full 5-layer /verify (that's the gate). */
function reverifySpecFor(unit, opts = {}) {
  return {
    unit_id: unit.unit_id,
    claimed_paths: unit.claimed_paths || [],
    checks: ["typecheck", "lint", "targeted-tests", "ac-verification"],
    acceptance: unitAcceptance(unit, opts.runId, opts.baseDir),
  };
}

function buildMergeBrief(dag, runId, opts = {}) {
  const merges = mergeOrder(dag, runId);
  const reverify = (dag.units || []).map((u) => reverifySpecFor(u, { runId, baseDir: opts.baseDir }));
  const brief = {
    kind: "wave-merge-child",
    run_id: runId,
    integration_branch: integrationBranchFor(runId),
    base: opts.base || "HEAD",
    merges,
    reverify,
    anti_collusion:
      "Independently re-verify each unit yourself. Do NOT trust the unit's report.json. " +
      "Accepting a DONE claim without re-running its verification is an S1 breach (F-025).",
    // F-059 US-004: the merge child also runs INDEPENDENT INTEGRITY enforcement
    // (distinct from output re-verification above) — invoke /cross-model-enforcer
    // over each unit's evidence + trust self-report; enforcer wins on disagreement.
    integrity_enforcement: buildEnforcementSpec(dag, runId, { baseDir: opts.baseDir }),
    conflict_policy:
      "Same-wave units are file-disjoint (US-004), so intra-wave merges must NOT conflict. " +
      "Treat ANY merge conflict as a decomposition defect: abort the merge and escalate Tier-1. Do not hand-resolve.",
    firewall:
      "Emit your own heartbeats (wave-heartbeat.cjs) + a report.json. The parent reads only those — never your transcript.",
  };
  const outPath = path.join(runDirFor(runId, opts.baseDir), "merge-brief.json");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(brief, null, 2) + "\n");
  return { path: outPath, brief };
}

function git(args, cwd) {
  return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

/**
 * Perform the merges (this is what the merge child executes). Merges branches in
 * DAG order into the integration branch. On conflict: abort + escalate, return
 * { ok:false, conflict }. The independent per-unit re-verification is carried out
 * by the merge child following the brief; this function handles the integration
 * mechanics + conflict-as-decomposition-defect detection.
 */
function mergeBranches(dag, runId, opts = {}) {
  const repo = opts.repo || process.cwd();
  const baseDir = opts.baseDir;
  const integration = opts.integrationBranch || integrationBranchFor(runId);
  const base = opts.base || "HEAD";

  git(["checkout", "-q", "-B", integration, base], repo);
  const merged = [];
  for (const { unit_id, branch } of mergeOrder(dag, runId)) {
    try {
      git(["merge", "--no-edit", "-q", branch], repo);
      merged.push(unit_id);
    } catch {
      try {
        git(["merge", "--abort"], repo);
      } catch {
        /* nothing to abort */
      }
      if (baseDir) {
        recordEscalation(runId, baseDir, {
          tier: 1,
          reason: "merge_conflict_decomposition_defect",
          unit_id,
          detail: `branch ${branch} conflicts on the integration branch — same-wave units must be file-disjoint`,
        });
      }
      return { ok: false, integration, merged, conflict: { unit_id, branch } };
    }
  }
  return { ok: true, integration, merged };
}

module.exports = {
  integrationBranchFor,
  mergeOrder,
  reverifySpecFor,
  unitAcceptance,
  buildMergeBrief,
  mergeBranches,
};

if (require.main === module) {
  const [cmd, ...rest] = process.argv.slice(2);
  const flag = (n) => {
    const i = rest.indexOf(`--${n}`);
    return i !== -1 && rest[i + 1] && !rest[i + 1].startsWith("--") ? rest[i + 1] : undefined;
  };
  try {
    const dag = JSON.parse(fs.readFileSync(flag("dag"), "utf8"));
    const runId = flag("run") || dag.run_id;
    if (cmd === "build") {
      const { path: p } = buildMergeBrief(dag, runId, {});
      console.log(JSON.stringify({ ok: true, path: p }));
    } else if (cmd === "merge") {
      const res = mergeBranches(dag, runId, {});
      console.log(JSON.stringify(res));
      process.exit(res.ok ? 0 : 1);
    } else {
      console.error("usage: wave-merge-brief.cjs <build|merge> --run <id> --dag <dag.json>");
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
