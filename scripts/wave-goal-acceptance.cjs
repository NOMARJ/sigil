#!/usr/bin/env node
/**
 * Wave goal-acceptance authoring (F-058 / US-003).
 *
 * Captures the goal's acceptance criteria and final verification plan BEFORE
 * decomposition, so the goal gate (US-012) verifies the goal — not just the
 * parts. Writes an immutable .nomark/orchestrate/{run_id}/goal-acceptance.md
 * with a machine-readable `user_facing` decision the gate reads later.
 *
 * Library:  authorGoalAcceptance(input, opts) → { path, userFacing }
 *           readGoalAcceptance(runId, opts)   → { runId, userFacing, createdAt }
 *           inferUserFacing(goalText)         → boolean
 * CLI:      node wave-goal-acceptance.cjs --run <id> --goal "<text>" [--user-facing true|false]
 */
"use strict";

const fs = require("fs");
const path = require("path");

// Keywords that signal the goal has a human-facing surface. Conservative: a
// single hit flips it true; the owner confirms/overrides at the US-005 gate.
const UI_KEYWORDS = [
  "ui",
  "page",
  "screen",
  "button",
  "form",
  "login",
  "signup",
  "dashboard",
  "frontend",
  "front-end",
  "browser",
  "css",
  "component",
  "layout",
  "render",
  "click",
  "navbar",
  "modal",
  "menu",
  "checkout",
  "landing",
  "responsive",
  "styling",
  "view",
  "screenshot",
];

function inferUserFacing(goalText) {
  const t = String(goalText || "").toLowerCase();
  return UI_KEYWORDS.some((k) => new RegExp(`\\b${k}\\b`).test(t));
}

function acceptancePathFor(runId, baseDir) {
  const root = baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
  return path.join(root, runId, "goal-acceptance.md");
}

function buildMarkdown({ runId, goal, userFacing, acceptanceCriteria, verifyCommands, createdAt }) {
  const acLines = acceptanceCriteria.length
    ? acceptanceCriteria.map((c) => `- [ ] ${c}`).join("\n")
    : "- [ ] (to be filled before fan-out)";
  const verifyLines = verifyCommands.length
    ? verifyCommands.map((c) => `- \`${c}\``).join("\n")
    : "- (to be filled before fan-out)";
  const surface = userFacing
    ? `### Browser walkthrough (\`user_facing: true\`)\n\nThe goal has a user-facing surface. The goal gate (US-012) runs:\n\n\`\`\`\n/browser do "<walkthrough that exercises the goal's acceptance criteria end to end>"\n\`\`\`\n\nScreenshots are captured as evidence.`
    : `### End-to-end behavioral test (\`user_facing: false\`)\n\nThe goal has no user-facing surface. The goal gate (US-012) runs an equivalent end-to-end behavioral check instead of a browser walkthrough:\n\n\`\`\`\n<end-to-end command that asserts the goal's behavior, e.g. an integration test or a CLI invocation>\n\`\`\``;

  return (
    `---\n` +
    `run_id: ${runId}\n` +
    `user_facing: ${userFacing}\n` +
    `created_at: ${createdAt}\n` +
    `immutable: true\n` +
    `---\n\n` +
    `# Goal Acceptance — ${runId}\n\n` +
    `> Authored before decomposition. Forward-only: this file is the contract the goal gate checks. Do not edit; create a new run if the goal changes.\n\n` +
    `## Goal (verbatim)\n\n${goal}\n\n` +
    `## Goal-level acceptance criteria\n\nThese describe the WHOLE goal, validated by the gate on the integrated tree — not per-unit ACs.\n\n${acLines}\n\n` +
    `## Final verification\n\nFull \`/verify\` (5 layers) on the integration branch, then:\n\n${verifyLines}\n\n` +
    `## Surface validation\n\n${surface}\n`
  );
}

function authorGoalAcceptance(input, opts = {}) {
  const runId = input.run_id ?? input.runId;
  if (!runId) throw new Error("runId is required");
  const goal = String(input.goal ?? "").trim();
  if (!goal) throw new Error("goal is required");

  const userFacing = typeof input.userFacing === "boolean" ? input.userFacing : inferUserFacing(goal);
  const outPath = acceptancePathFor(runId, opts.baseDir);

  if (fs.existsSync(outPath) && !opts.force) {
    throw new Error(`goal-acceptance.md already exists for run ${runId} (forward-only; pass force to overwrite)`);
  }

  const md = buildMarkdown({
    runId,
    goal,
    userFacing,
    acceptanceCriteria: Array.isArray(input.acceptanceCriteria) ? input.acceptanceCriteria : [],
    verifyCommands: Array.isArray(input.verifyCommands) ? input.verifyCommands : [],
    createdAt: input.createdAt || new Date().toISOString(),
  });

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, md);
  return { path: outPath, userFacing, runId, goal };
}

function readGoalAcceptance(runId, opts = {}) {
  const p = acceptancePathFor(runId, opts.baseDir);
  const text = fs.readFileSync(p, "utf8");
  const fm = {};
  const m = text.match(/^---\n([\s\S]*?)\n---/);
  if (m) {
    for (const line of m[1].split("\n")) {
      const kv = line.match(/^(\w+):\s*(.*)$/);
      if (kv) fm[kv[1]] = kv[2];
    }
  }
  return {
    runId,
    userFacing: fm.user_facing === "true",
    createdAt: fm.created_at,
    path: p,
  };
}

module.exports = { authorGoalAcceptance, readGoalAcceptance, inferUserFacing, acceptancePathFor };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => {
    const i = argv.indexOf(`--${n}`);
    return i !== -1 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : undefined;
  };
  try {
    const uf = flag("user-facing");
    const res = authorGoalAcceptance({
      run_id: flag("run") || process.env.WAVE_RUN_ID,
      goal: flag("goal"),
      userFacing: uf === undefined ? undefined : uf === "true",
    });
    console.log(JSON.stringify({ ok: true, ...res }));
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
