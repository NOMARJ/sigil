#!/usr/bin/env node
/**
 * Wave goal gate — verify + browser/E2E, mandatory & non-skippable (F-058 / US-012).
 *
 * The final proof that the ORIGINAL goal (not just the parts) was achieved, run
 * on the fully integrated tree. It is structurally non-skippable: there is no
 * flag or autonomy mode that bypasses it, and a run cannot be marked
 * goal-achieved without a PASS gate record (CHARTER Article II — no false
 * completion). A failing gate marks the run GOAL-FAILED and escalates Tier-1; it
 * never silently passes.
 *
 * Flow:
 *   1. requireConvergence (US-010) — refuse to run while ANY unit is not DONE.
 *   2. Read goal-acceptance.md (user_facing + goal-level ACs).
 *   3. Run full /verify (5 layers) on the integration branch + the surface step
 *      (browser walkthrough if user_facing, else the E2E command).
 *   4. Write goal-evidence.md (commands + full output).
 *   5. PASS → GOAL-ACHIEVED + goal-gate.json{passed:true}; FAIL → GOAL-FAILED +
 *      Tier-1 escalation.
 *
 * Library:
 *   buildGateBrief(dag, runId, opts) → { path, brief }
 *   runGoalGate(dag, runId, opts) → { passed, state, steps }
 *   isGoalAchieved(runId, baseDir) → boolean
 *
 * CLI:  node wave-goal-gate.cjs build --run <id> --dag <dag.json>
 *       node wave-goal-gate.cjs run   --run <id> --dag <dag.json>
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");

const { requireConvergence, recordEscalation, recordRunState } = require("./wave-control.cjs");
const { readGoalAcceptance } = require("./wave-goal-acceptance.cjs");
const { integrationBranchFor } = require("./wave-merge-brief.cjs");

function orchestrateRoot(baseDir) {
  return baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
}
function runDirFor(runId, baseDir) {
  return path.join(orchestrateRoot(baseDir), runId);
}
function goalEvidencePathFor(runId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "goal-evidence.md");
}
function goalGateRecordPathFor(runId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "goal-gate.json");
}

function readUserFacing(runId, baseDir) {
  try {
    return readGoalAcceptance(runId, { baseDir }).userFacing === true;
  } catch {
    return false;
  }
}

function buildGateBrief(dag, runId, opts = {}) {
  const baseDir = opts.baseDir;
  const userFacing = readUserFacing(runId, baseDir);
  const integration = integrationBranchFor(runId);
  const surface = userFacing
    ? {
        kind: "browser",
        directive:
          `Run \`/browser do "<walkthrough that exercises the goal-level acceptance criteria end to end>"\` ` +
          `against the integrated tree and capture screenshots as evidence.`,
      }
    : {
        kind: "e2e",
        directive:
          `Run the end-to-end behavioral command from goal-acceptance.md that asserts the goal's behavior ` +
          `(integration test or CLI invocation). No browser needed.`,
      };
  const brief = {
    kind: "wave-goal-gate-child",
    run_id: runId,
    integration_branch: integration,
    user_facing: userFacing,
    steps: [
      `Check out the integration branch ${integration}.`,
      `Run full /verify (5 layers) on the integrated tree.`,
      surface.directive,
      `Validate the GOAL-LEVEL acceptance criteria from goal-acceptance.md (NOT per-unit ACs).`,
    ],
    surface,
    goal_acceptance_ref: `goal-acceptance.md`,
    non_skippable:
      "This gate is mandatory. There is no flag or autonomy mode that bypasses it. The run cannot be marked " +
      "goal-achieved without a PASS gate record (CHARTER Article II — no false completion). A failing gate marks " +
      "the run GOAL-FAILED and escalates Tier-1; it never silently passes.",
    firewall: "Emit your own heartbeats + report.json; the parent reads only those.",
  };
  const outPath = path.join(runDirFor(runId, baseDir), "goal-gate-brief.json");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(brief, null, 2) + "\n");
  return { path: outPath, brief };
}

/** Default gate commands when none injected: full verify + the surface step. */
function defaultGateCommands(runId, baseDir, opts) {
  const userFacing = readUserFacing(runId, baseDir);
  const cmds = [];
  if (opts.verifyCmd) cmds.push({ name: "verify", cmd: opts.verifyCmd });
  if (userFacing && opts.browserCmd) cmds.push({ name: "browser", cmd: opts.browserCmd });
  else if (!userFacing && opts.e2eCmd) cmds.push({ name: "e2e", cmd: opts.e2eCmd });
  return cmds;
}

function runStep(step, repo) {
  try {
    const output = execSync(step.cmd, { cwd: repo || process.cwd(), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    return { name: step.name, cmd: step.cmd, exitCode: 0, ok: true, output };
  } catch (e) {
    const output = `${e.stdout || ""}${e.stderr || ""}` || String(e.message);
    return { name: step.name, cmd: step.cmd, exitCode: e.status == null ? 1 : e.status, ok: false, output };
  }
}

function writeGoalEvidence(runId, baseDir, { passed, userFacing, steps }) {
  const lines = [
    `# Goal Gate Evidence — ${runId}`,
    ``,
    `**Result:** ${passed ? "PASS — GOAL-ACHIEVED" : "FAIL — GOAL-FAILED"}`,
    `**Surface:** ${userFacing ? "user_facing (browser walkthrough)" : "non-UI (E2E behavioral)"}`,
    `**Date:** ${new Date().toISOString()}`,
    ``,
    `Run on the integration branch. Validates the goal-level acceptance criteria from goal-acceptance.md.`,
    ``,
    `## Gate steps`,
    ``,
  ];
  for (const s of steps) {
    lines.push(`### ${s.name} — ${s.ok ? "PASS" : `FAIL (exit ${s.exitCode})`}`);
    lines.push("```");
    lines.push(`$ ${s.cmd}`);
    lines.push(String(s.output || "").slice(0, 8000).trimEnd());
    lines.push("```");
    lines.push("");
  }
  const p = goalEvidencePathFor(runId, baseDir);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, lines.join("\n"));
  return p;
}

/**
 * Run the goal gate. NON-SKIPPABLE: requireConvergence first (throws if any unit
 * not DONE), then run every gate command, write evidence, and record the verdict.
 * A PASS gate record (goal-gate.json{passed:true} + run-state GOAL-ACHIEVED) is
 * the ONLY way a run becomes goal-achieved.
 */
function runGoalGate(dag, runId, opts = {}) {
  const baseDir = opts.baseDir;

  // (1) structural non-skippable precondition — convergence (incl. the F-059
  // trust gate: an unresolved integrity breach >= threshold blocks the gate).
  requireConvergence(dag, runId, baseDir, { mode: opts.mode, trustThreshold: opts.trustThreshold });

  const userFacing = readUserFacing(runId, baseDir);
  const commands = Array.isArray(opts.commands) && opts.commands.length ? opts.commands : defaultGateCommands(runId, baseDir, opts);
  if (!commands.length) {
    throw new Error("goal gate has no verification commands — refusing to pass a gate with nothing to verify");
  }

  const steps = commands.map((c) => runStep(c, opts.repo));
  const passed = steps.every((s) => s.ok);

  writeGoalEvidence(runId, baseDir, { passed, userFacing, steps });

  const gateRecord = {
    ts: new Date().toISOString(),
    run_id: runId,
    passed,
    user_facing: userFacing,
    steps: steps.map((s) => ({ name: s.name, ok: s.ok, exitCode: s.exitCode })),
  };
  fs.writeFileSync(goalGateRecordPathFor(runId, baseDir), JSON.stringify(gateRecord, null, 2) + "\n");

  const state = passed ? "GOAL-ACHIEVED" : "GOAL-FAILED";
  recordRunState(runId, baseDir, state, { gate: gateRecord.steps });
  if (!passed) {
    recordEscalation(runId, baseDir, {
      tier: 1,
      reason: "goal_failed",
      unit_id: null,
      detail: `goal gate failed: ${steps.filter((s) => !s.ok).map((s) => s.name).join(", ")}`,
      evidence_ref: "goal-evidence.md",
    });
  }
  return { passed, state, steps };
}

/** A run is goal-achieved ONLY if a PASS gate record exists. */
function isGoalAchieved(runId, baseDir) {
  const p = goalGateRecordPathFor(runId, baseDir);
  if (!fs.existsSync(p)) return false;
  try {
    return JSON.parse(fs.readFileSync(p, "utf8")).passed === true;
  } catch {
    return false;
  }
}

module.exports = {
  buildGateBrief,
  runGoalGate,
  isGoalAchieved,
  goalEvidencePathFor,
  goalGateRecordPathFor,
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
      const { path: p } = buildGateBrief(dag, runId, {});
      console.log(JSON.stringify({ ok: true, path: p }));
    } else if (cmd === "run") {
      const res = runGoalGate(dag, runId, { verifyCmd: flag("verify-cmd"), e2eCmd: flag("e2e-cmd"), browserCmd: flag("browser-cmd") });
      console.log(JSON.stringify(res));
      process.exit(res.passed ? 0 : 1);
    } else {
      console.error("usage: wave-goal-gate.cjs <build|run> --run <id> --dag <dag.json>");
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
