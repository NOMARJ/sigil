#!/usr/bin/env node
/**
 * Wave report, manifest citation, and cleanup (F-058 / US-013).
 *
 * Final auditable summary of a run + workspace hygiene:
 *   - buildReport: goal-level result, DAG outcome, per-unit evidence pointers,
 *     total cost vs. ceiling, and the gate result.
 *   - citeManifest: granted-mode runs cite the authorization manifest
 *     (authorize.cjs cite) for the orchestration action.
 *   - cleanupRunIfPassed: remove the run's wave-{run}-* worktrees + branches ONLY
 *     after a PASS gate (kept on failure for inspection). Reuses
 *     wave-worktree.cleanupRun (already scoped to the run).
 *   - detectOrphans: list stale wave-* worktrees from aborted runs.
 *
 * Portfolio sync is handled by the existing graph-portfolio-sync hook on commit.
 *
 * CLI:  node wave-report.cjs --run <id> --dag <dag.json> [--ceiling N] [--cleanup]
 */
"use strict";

const fs = require("fs");
const path = require("path");

const authorize = require("./authorize.cjs");
const { cleanupRun, listRunWorktrees, primaryRepo } = require("./wave-worktree.cjs");
const { isGoalAchieved, goalEvidencePathFor } = require("./wave-goal-gate.cjs");
const { integrationBranchFor } = require("./wave-merge-brief.cjs");
const { unitCost } = require("./wave-board.cjs");

function orchestrateRoot(baseDir) {
  return baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
}
function runDirFor(runId, baseDir) {
  return path.join(orchestrateRoot(baseDir), runId);
}

function readJsonIfExists(p) {
  if (!fs.existsSync(p)) return null;
  try {
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    return null;
  }
}

function buildReport(dag, runId, opts = {}) {
  const baseDir = opts.baseDir;
  const runDir = runDirFor(runId, baseDir);
  const gate = readJsonIfExists(path.join(runDir, "goal-gate.json"));
  const runState = readJsonIfExists(path.join(runDir, "run-state.json"));

  const units = (dag.units || []).map((u) => {
    const report = readJsonIfExists(path.join(runDir, "units", u.unit_id, "report.json"));
    return {
      unit_id: u.unit_id,
      type: u.type || null,
      status: report ? report.status : "unknown",
      cost_usd: unitCost(runId, u.unit_id, baseDir),
      evidence_ref: path.join("units", u.unit_id, "report.json"),
      evidence_dir: path.join("units", u.unit_id, "evidence"),
    };
  });
  const usedUsd = units.reduce((acc, u) => acc + (u.cost_usd || 0), 0);

  const report = {
    run_id: runId,
    generated_at: new Date().toISOString(),
    goal_achieved: isGoalAchieved(runId, baseDir),
    run_state: runState ? runState.state : null,
    dag_outcome: {
      waves: dag.waves || [],
      done: units.filter((u) => u.status === "done").map((u) => u.unit_id),
      blocked: units.filter((u) => u.status === "blocked").map((u) => u.unit_id),
      not_done: units.filter((u) => u.status !== "done").map((u) => u.unit_id),
    },
    units,
    cost: { used_usd: usedUsd, ceiling_usd: typeof opts.ceilingUsd === "number" ? opts.ceilingUsd : null },
    gate: gate ? { passed: gate.passed, steps: gate.steps || [] } : null,
    goal_evidence_ref: fs.existsSync(goalEvidencePathFor(runId, baseDir)) ? "goal-evidence.md" : null,
  };

  const outPath = path.join(runDir, "wave-report.json");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
  return { report, path: outPath };
}

/** Granted mode cites the authorization manifest for the orchestration action. */
function citeManifest(runId, opts = {}) {
  if (opts.mode !== "granted" || !opts.manifestId) {
    return { cited: false, reason: "attended mode or no manifest — citation not required" };
  }
  const result = authorize.cite(
    opts.manifestId,
    { worker_id: opts.worker || `wave:${runId}`, action: opts.action || "orchestrate", cost_usd: opts.costUsd },
    opts
  );
  return { cited: result.ok === true, result };
}

/**
 * Remove the run's unit worktrees + branches ONLY after a PASS gate (kept on
 * failure for inspection). The `wave-{run}-integration` branch is RETAINED — it
 * holds the integrated deliverable, which autopilot does not auto-merge to the
 * base branch. The caller (or owner) decides its fate: merge-to-base, open a PR,
 * or explicit delete. It is reported here (not silently leaked) and is also
 * excluded from `detectOrphans`.
 */
function cleanupRunIfPassed(dag, runId, opts = {}) {
  const baseDir = opts.baseDir;
  if (!isGoalAchieved(runId, baseDir)) {
    return { cleaned: false, reason: "gate did not pass — worktrees held intact for inspection", removed: [] };
  }
  const res = cleanupRun(runId, opts);
  return {
    cleaned: true,
    removed: res.removed,
    preserved: res.preserved,
    retained_integration_branch: integrationBranchFor(runId),
    retention_note: "integration branch holds the deliverable — owner: merge-to-base / open PR / delete",
  };
}

/** List ALL wave-* worktrees (orphan candidates from aborted/abandoned runs). */
function detectOrphans(opts = {}) {
  const repo = primaryRepo(opts);
  const { execFileSync } = require("child_process");
  const porcelain = execFileSync("git", ["worktree", "list", "--porcelain"], { cwd: repo, encoding: "utf8" });
  const orphans = [];
  let cur = {};
  for (const line of porcelain.split("\n")) {
    if (line.startsWith("worktree ")) cur = { worktree: line.slice("worktree ".length) };
    else if (line.startsWith("branch ")) {
      const branch = line.slice("branch ".length).replace("refs/heads/", "");
      if (/^wave-/.test(branch) && !/-integration$/.test(branch)) orphans.push({ branch, worktree: cur.worktree });
    } else if (line === "") cur = {};
  }
  return orphans;
}

module.exports = { buildReport, citeManifest, cleanupRunIfPassed, detectOrphans, listRunWorktrees };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => {
    const i = argv.indexOf(`--${n}`);
    return i !== -1 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : undefined;
  };
  try {
    const dag = JSON.parse(fs.readFileSync(flag("dag"), "utf8"));
    const runId = flag("run") || dag.run_id;
    const { report, path: p } = buildReport(dag, runId, { ceilingUsd: flag("ceiling") ? Number(flag("ceiling")) : undefined });
    let cleanup = null;
    if (argv.includes("--cleanup")) cleanup = cleanupRunIfPassed(dag, runId, {});
    console.log(JSON.stringify({ ok: true, report_path: p, goal_achieved: report.goal_achieved, cleanup }));
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
