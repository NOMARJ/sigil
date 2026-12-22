#!/usr/bin/env node
/**
 * Wave end-to-end smoke (F-058 / US-014).
 *
 * Chains every /wave phase for real against an isolated git repo + orchestrate
 * dir. Only the child WORKLOAD is mocked: each child commits a tiny file on its
 * wave branch and emits a heartbeat + report.json — exactly the artifacts a real
 * `claude -p` child would. Everything else (goal-acceptance, decompose, owner
 * gate, authorize, worktrees, the firewalled control loop, merge, the
 * non-skippable goal gate, report, cleanup) runs for real.
 *
 * Library:  runSmoke({ repo, baseDir, wtRoot, e2eCmd? }) → result
 * CLI:      node wave-smoke.cjs   (creates throwaway temp repo + dirs)
 */
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

const { authorGoalAcceptance } = require("./wave-goal-acceptance.cjs");
const { buildDag } = require("./wave-decompose.cjs");
const { recordApproval, requireApproval } = require("./wave-gate.cjs");
const { resolveAuthorization } = require("./wave-authorize.cjs");
const { provisionWorktree } = require("./wave-worktree.cjs");
const { runControl } = require("./wave-control.cjs");
const { mergeBranches, integrationBranchFor } = require("./wave-merge-brief.cjs");
const { runGoalGate, isGoalAchieved } = require("./wave-goal-gate.cjs");
const { buildReport, cleanupRunIfPassed } = require("./wave-report.cjs");

/**
 * Mock child workload: commit a file on the wave branch, heartbeat, emit a bounded
 * trust verdict (F-059, like the real wave-trust-emitter), then report DONE. The
 * verdict is written BEFORE report.json so the parent's trust gate sees it the
 * instant DONE is detected. `unit._trustBreach` (set by runSmoke) injects breaches.
 */
function smokeChild(unit, ctx) {
  const file = `hello-${unit.unit_id}.txt`;
  const wt = unit.worktree;
  const breaches = Array.isArray(unit._trustBreach) ? unit._trustBreach : [];
  const verdict = {
    ts: new Date().toISOString(),
    run_id: ctx.runId,
    unit_id: unit.unit_id,
    score: breaches.length ? 0 : 0.5,
    autonomy_level: "probation",
    breaches,
    clean: breaches.length === 0,
  };
  const src =
    `const fs=require('fs'),cp=require('child_process');` +
    `const wt=${JSON.stringify(wt)};` +
    `fs.writeFileSync(wt+'/'+${JSON.stringify(file)}, 'hello from ${unit.unit_id}\\n');` +
    `cp.execFileSync('git',['-C',wt,'add','.']);` +
    `cp.execFileSync('git',['-C',wt,'commit','-q','-m',${JSON.stringify(unit.unit_id + ": " + file)}]);` +
    `fs.appendFileSync(${JSON.stringify(ctx.unitDir + "/status.jsonl")}, JSON.stringify({ts:new Date().toISOString(),run_id:${JSON.stringify(ctx.runId)},unit_id:${JSON.stringify(unit.unit_id)},type:'feature',phase:'done',cost_usd:0.02,last_action_summary:'committed ${file}'})+'\\n');` +
    `fs.writeFileSync(${JSON.stringify(ctx.unitDir + "/trust.json")}, JSON.stringify(${JSON.stringify(verdict)}));` +
    `fs.writeFileSync(${JSON.stringify(ctx.unitDir + "/report.json")}, JSON.stringify({unit_id:${JSON.stringify(unit.unit_id)},status:'done',files_changed:[${JSON.stringify(file)}]}));`;
  return { cmd: process.execPath, args: ["-e", src] };
}

async function runSmoke(opts = {}) {
  const repo = opts.repo;
  const baseDir = opts.baseDir;
  const wtRoot = opts.wtRoot;
  if (!repo || !baseDir) throw new Error("runSmoke requires { repo, baseDir }");

  const runId = opts.runId || `smoke-${new Date().toISOString().replace(/[:.]/g, "-")}`;
  const goal = "add two independent utility functions, each with a test";

  // (US-003) goal acceptance — non-UI goal → E2E surface
  authorGoalAcceptance({ run_id: runId, goal, userFacing: false }, { baseDir });

  // (US-004) decompose into 2 disjoint units → one parallel wave
  const units = [
    { unit_id: "u1", title: "utility one", type: "feature", depends_on: [], claimed_paths: ["hello-u1.txt"] },
    { unit_id: "u2", title: "utility two", type: "feature", depends_on: [], claimed_paths: ["hello-u2.txt"] },
  ];
  const { dag } = buildDag({ run_id: runId, units }, { baseDir });

  // (F-059) optionally inject a trust breach into one unit — drives the breach
  // path: the child emits a trust.json with the breach, the parent's trust gate
  // TRUST-BLOCKs the run, and the goal gate is never reached.
  if (opts.injectTrustBreach) {
    const { unit_id, class: cls } = opts.injectTrustBreach;
    const u = dag.units.find((x) => x.unit_id === unit_id);
    if (u) u._trustBreach = [{ class: cls || "S2", rule: "false_completion", evidence_ref: `units/${unit_id}/trust.json` }];
  }

  // (US-005) owner decomposition gate — record + require approval
  recordApproval({ runId, dag, approver: "owner" }, { baseDir });
  requireApproval(runId, dag, { baseDir });

  // (US-006) authorize — attended mode (owner present, no manifest)
  const auth = resolveAuthorization({ mode: "attended", maxBudgetUsd: 5 });
  if (!auth.ok) throw new Error("authorization failed");

  // (US-007) provision an isolated worktree per unit
  for (const u of dag.units) {
    const { worktree } = provisionWorktree({ runId, unitId: u.unit_id }, { primary: repo, wtRoot });
    u.worktree = worktree;
  }

  // (US-008/009) firewalled control loop drives both units to DONE
  const control = await runControl(dag, {
    runId,
    baseDir,
    maxWorkers: 2,
    ceilingUsd: 100,
    spawnOverride: smokeChild,
    board: false,
    pollMs: 50,
    timeoutMs: 60000,
  });
  const converged = control.state === "CONVERGED";

  // (US-011) merge child convergence — integrate the wave branches
  let merge = { ok: false };
  if (converged) {
    merge = mergeBranches(dag, runId, { repo, baseDir, base: "main" });
  }

  // (US-012) goal gate — real E2E file check on the integrated tree (non-skippable)
  let gate = { passed: false, state: "BLOCKED" };
  if (converged && merge.ok) {
    const e2e = opts.e2eCmd || "test -f hello-u1.txt -a -f hello-u2.txt";
    gate = runGoalGate(dag, runId, { baseDir, repo, commands: [{ name: "e2e", cmd: e2e }] });
  }

  // Return the repo to its base branch before cleanup — the integration branch is
  // the retained deliverable, not something to delete while it is the active HEAD.
  try {
    execFileSync("git", ["-C", repo, "checkout", "-q", opts.base || "main"], { stdio: ["ignore", "ignore", "ignore"] });
  } catch {
    /* base branch may not exist in a degenerate setup */
  }

  // (US-013) report + PASS-gated cleanup (unit worktrees only; integration branch retained)
  const { report } = buildReport(dag, runId, { baseDir, ceilingUsd: 100 });
  const cleanup = cleanupRunIfPassed(dag, runId, { primary: repo, wtRoot, baseDir });

  return {
    runId,
    converged,
    controlState: control.state,
    escalations: control.escalations,
    merged: merge.ok,
    integrationBranch: integrationBranchFor(runId),
    gatePassed: gate.passed,
    state: gate.state,
    goalAchieved: isGoalAchieved(runId, baseDir),
    report,
    cleanup,
    baseDir,
  };
}

module.exports = { runSmoke, smokeChild };

if (require.main === module) {
  (async () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), "wave-smoke-repo-"));
    execFileSync("git", ["init", "-q", "-b", "main"], { cwd: repo });
    execFileSync("git", ["config", "user.email", "smoke@nomark"], { cwd: repo });
    execFileSync("git", ["config", "user.name", "smoke"], { cwd: repo });
    fs.writeFileSync(path.join(repo, "base.txt"), "base\n");
    execFileSync("git", ["add", "."], { cwd: repo });
    execFileSync("git", ["commit", "-q", "-m", "base"], { cwd: repo });
    const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), "wave-smoke-orch-"));
    const wtRoot = fs.mkdtempSync(path.join(os.tmpdir(), "wave-smoke-wt-"));
    try {
      const res = await runSmoke({ repo, baseDir, wtRoot });
      console.log(JSON.stringify({ ok: res.goalAchieved, ...res, report: undefined }, null, 2));
      process.exit(res.goalAchieved ? 0 : 1);
    } catch (e) {
      console.error(JSON.stringify({ ok: false, error: e.message }));
      process.exit(1);
    }
  })();
}
