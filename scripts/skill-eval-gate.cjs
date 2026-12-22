#!/usr/bin/env node
/**
 * Intent: development-only comparison on repository-visible fixtures, never admission.
 * Failure mode: infrastructure errors cannot leave a candidate in the active checkout.
 * Trust boundary: a temporary worktree is filesystem separation, NOT a security sandbox.
 * Live runs require explicit spend authority; oracle signatures are issued separately.
 * Validation: node --test scripts/__tests__/skill-eval-gate.test.cjs
 */
"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const { validatePatch, applyOps, loadPatch, sha256 } = require("./skill-patch.cjs");
const Evolution = require("./lib/method-evolution-store.cjs");
const { loadFixtures, validateFixture, plannedCallsFor } = require("./harness-sim-runner.cjs");
const Evidence = require("./lib/harness-sim-evidence.cjs");

const REPO_ROOT = findRepoRoot(__dirname);

function findRepoRoot(start) {
  let cur = start;
  while (cur !== path.dirname(cur)) {
    if (fs.existsSync(path.join(cur, ".git"))) return cur;
    cur = path.dirname(cur);
  }
  return start;
}

// .claude/skills/<name>/SKILL.md → <name>; anything else → null (explicit
// --fixtures required for non-skill targets like agents or reference docs).
function deriveSkillName(target) {
  const m = /(?:^|[\\/])(?:\.claude|claude-harness)[\\/]skills[\\/]([^\\/]+)[\\/]SKILL\.md$/.exec(target);
  return m ? m[1] : null;
}

// A fixture guards a skill when it asserts something about that skill firing.
// The `trigger_set` and `collision` kinds (2026-09-08 audit) name their skills
// in different fields from `skill_trigger`, so all three shapes are matched
// here — otherwise adding the better fixture kind would silently REDUCE a
// skill's guard coverage and let a patch through unmeasured.
function guardsSkill(f, skillName) {
  if (!skillName) return false;
  if (f.kind === "skill_trigger") return !!(f.expect && f.expect.skill === skillName);
  if (f.kind === "trigger_set") {
    if (f.skill === skillName) return true;
    // A near-miss naming this skill as the correct redirect also guards it.
    return (f.negative || []).some((q) => q && q.expect_instead === skillName);
  }
  if (f.kind === "collision") return Array.isArray(f.between) && f.between.includes(skillName);
  return false;
}

function findGuardingFixtures(fixtures, skillName, explicitIds) {
  const ids = new Set(explicitIds || []);
  const guarding = fixtures.filter((f) => ids.has(f.id) || guardsSkill(f, skillName));
  const found = new Set(guarding.map((f) => f.id));
  const missing = [...ids].filter((id) => !found.has(id));
  if (missing.length) throw new Error(`--fixtures ids not found: ${missing.join(", ")}`);
  return guarding;
}

function compareRuns(baseline, candidate) {
  const byId = (rows) => Object.fromEntries(rows.map((r) => [r.id, r.pass]));
  const b = byId(baseline);
  const c = byId(candidate);
  if (!baseline.length || Object.keys(b).length !== baseline.length ||
      Object.keys(c).length !== candidate.length || baseline.length !== candidate.length ||
      baseline.some(r => typeof r.pass !== "boolean" || typeof c[r.id] !== "boolean")) {
    throw new Error("incomplete or duplicate baseline/candidate results");
  }
  const regressions = Object.keys(b).filter((id) => b[id] && !c[id]);
  const improvements = Object.keys(b).filter((id) => !b[id] && c[id]);
  const baselinePass = Object.values(b).filter(Boolean).length;
  const candidatePass = Object.values(c).filter(Boolean).length;
  return {
    regressions,
    improvements,
    baseline_pass: baselinePass,
    candidate_pass: candidatePass,
    pass: regressions.length === 0 && candidatePass >= baselinePass,
    improved: regressions.length === 0 && candidatePass > baselinePass,
  };
}

// One fixture through the sim runner. Runner exit 1 = fixture failed (a
// verdict, keep going); missing/unreadable verdict JSON = infra, abort.
function runFixture(runner, fixtureId, opts, tmpDir, phase) {
  const jsonOut = path.join(tmpDir, `${phase}-${Evidence.digest(fixtureId).slice(7)}.json`);
  const args = [
    runner, "--live", "--i-understand-this-spends-money",
    `--task=${fixtureId}`, `--model=${opts.model}`, `--trials=${opts.trials}`,
    `--timeout-ms=${opts.timeoutMs}`, `--json-out=${jsonOut}`,
    `--permission-mode=${opts.permissionMode}`, `--project-root=${opts.projectRoot}`,
    `--fixtures-dir=${opts.fixturesDir}`,
  ];
  const res = spawnSync(process.execPath, args, { encoding: "utf8", env: process.env, timeout: opts.timeoutMs * opts.callsById.get(fixtureId) + 10000 });
  let verdict = null;
  try {
    verdict = JSON.parse(fs.readFileSync(jsonOut, "utf8"));
  } catch {
    /* handled below */
  }
  const row = verdict && Array.isArray(verdict.results) && verdict.results.length === 1 && verdict.results[0];
  if (res.error || ![0, 1].includes(res.status) || !row || row.id !== fixtureId ||
      typeof row.pass !== "boolean" || (res.status === 0) !== row.pass ||
      verdict.status !== "evaluated" || row.status !== "evaluated" ||
      !/^sha256:[0-9a-f]{64}$/.test(verdict.comparability_id || "")) {
    throw new Error(
      `infra failure on ${phase}/${fixtureId}: runner exit ${res.status}, no verdict. stderr: ${(res.stderr || "").slice(0, 400)}`
    );
  }
  return { ...row, comparability_id: verdict.comparability_id, run_id: verdict.run_id,
    source: verdict.source, contract: verdict.contract, runtime: verdict.runtime };
}

function parseArgs(argv) {
  const o = {
    patch: null, check: false, live: false, money: false, keep: false,
    fixtureIds: [], model: "sonnet", trials: 1, timeoutMs: 240000,
    permissionMode: "bypassPermissions",
    runner: path.join(__dirname, "harness-sim-runner.cjs"),
    fixturesDir: null, verdictOut: null, root: REPO_ROOT,
  };
  for (const a of argv.slice(2)) {
    if (a.startsWith("--patch=")) o.patch = a.slice(8);
    else if (a === "--check") o.check = true;
    else if (a === "--live") o.live = true;
    else if (a === "--i-understand-this-spends-money") o.money = true;
    else if (a === "--keep") o.keep = true;
    else if (a.startsWith("--fixtures=")) o.fixtureIds = a.slice(11).split(",").filter(Boolean);
    else if (a.startsWith("--model=")) o.model = a.slice(8);
    else if (a.startsWith("--retries=")) o.trials = 1 + Number(a.slice(10)); // evaluate every allowed attempt
    else if (a.startsWith("--trials=")) o.trials = Number(a.slice(9));
    else if (a.startsWith("--timeout-ms=")) o.timeoutMs = Number(a.slice(13));
    else if (a.startsWith("--permission-mode=")) o.permissionMode = a.slice(18);
    else if (a.startsWith("--runner=")) o.runner = path.resolve(a.slice(9));
    else if (a.startsWith("--fixtures-dir=")) o.fixturesDir = path.resolve(a.slice(15));
    else if (a.startsWith("--verdict-out=")) o.verdictOut = path.resolve(a.slice(14));
    else if (a.startsWith("--root=")) o.root = path.resolve(a.slice(7));
    else { console.error(`unknown arg: ${a}`); process.exit(2); }
  }
  return o;
}

function main() {
  const opts = parseArgs(process.argv);
  if (opts.keep) { console.error("--keep is not authority; development evidence cannot promote a patch. Use method-evolution."); process.exit(2); }
  if (![opts.trials, opts.timeoutMs].every(n => Number.isSafeInteger(n) && n > 0)) {
    console.error("invalid fixed trial count or timeout"); process.exit(2);
  }
  if (!opts.patch) { console.error("--patch=<path> is required"); process.exit(2); }
  if (!opts.check && !opts.live) { console.error("choose --check or --live"); process.exit(2); }
  if (opts.live && !opts.money) {
    console.error("live gate runs spend real tokens — pass --i-understand-this-spends-money");
    process.exit(2);
  }

  let patch;
  try {
    patch = loadPatch(opts.patch);
  } catch (err) {
    console.error(`INVALID  ${err.message}`);
    process.exit(1);
  }
  const errors = validatePatch(patch, { root: opts.root });
  if (errors.length) {
    for (const e of errors) console.error(`INVALID  ${e}`);
    process.exit(1);
  }

  const skillName = deriveSkillName(patch.target);
  const fixturesDir = opts.fixturesDir || path.join(opts.root, "tasks", "evals", "harness-sim", "fixtures");
  opts.fixturesDir = fixturesDir;
  const skillsDir = [".claude/skills", "packages/method/nomark_v2/code/claude-harness/skills"]
    .map(p => path.join(opts.root, p)).find(p => fs.existsSync(p));
  let guarding;
  let corpus;
  try {
    corpus = loadFixtures(fixturesDir);
    if (new Set(corpus.map(f => f.id)).size !== corpus.length) throw new Error("duplicate fixture ID");
    guarding = findGuardingFixtures(corpus, skillName, opts.fixtureIds);
  } catch (err) {
    console.error(err.message);
    process.exit(2);
  }
  if (guarding.length === 0) {
    console.error(
      `no fixtures guard ${skillName || patch.target} — no development measurement. ` +
      `Add a skill_trigger fixture under tasks/evals/harness-sim/fixtures/ first (additions are S0-safe).`
    );
    process.exit(3);
  }
  const rot = guarding.flatMap((f) => validateFixture(f, { skillsDir }).map((e) => `${f._file}: ${e}`));
  if (rot.length) {
    for (const e of rot) console.error(`INVALID  ${e}`);
    process.exit(1);
  }

  console.log(`gate: ${guarding.length} fixture(s) guard ${skillName || patch.target}: ${guarding.map((f) => f.id).join(", ")}`);
  if (opts.check) {
    console.log("check ok: patch valid, fixtures valid — run --live to gate");
    process.exit(0);
  }

  const targetAbs = path.join(opts.root, patch.target);
  const original = fs.readFileSync(targetAbs, "utf8");
  const candidate = applyOps(original, patch.ops);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "skill-eval-gate-"));
  const ids = guarding.map((f) => f.id);

  const kept = false;
  let infraError = null;
  const worktrees = [];
  const source = Evidence.sourceState(opts.root);
  const frozen = source.commit;
  const corpusHash = Evidence.corpusDigest(corpus);
  const runnerHash = Evidence.runnerDigest(opts.runner);
  opts.callsById = new Map(guarding.map(f => [f.id, plannedCallsFor(f, { trials: opts.trials })]));
  let comparison = null;
  const baseline = [];
  const candidateResults = [];
  try {
    if (!frozen || Evolution.git(opts.root, ["status", "--porcelain", "--untracked-files=no"]).trim()) throw new Error("development evaluation needs a clean committed baseline");
    // Freeze the complete fixture corpus once. A worker changing its checkout
    // cannot change the definition of the later comparison.
    opts.fixturesDir = path.join(tmpDir, "fixtures");
    fs.mkdirSync(opts.fixturesDir);
    for (const f of corpus) {
      const { _file, ...fixture } = f;
      fs.writeFileSync(path.join(opts.fixturesDir, _file), JSON.stringify(fixture));
    }
    for (const [phase, rows] of [["baseline", baseline], ["candidate", candidateResults]]) {
      opts.projectRoot = path.join(tmpDir, phase);
      Evolution.git(opts.root, ["worktree", "add", "--detach", opts.projectRoot, frozen]);
      worktrees.push(opts.projectRoot);
      const stagedTarget = Evolution.safePath(opts.projectRoot, patch.target);
      if (fs.readFileSync(stagedTarget, "utf8") !== original) throw new Error("target differs from frozen baseline");
      if (phase === "candidate") fs.writeFileSync(stagedTarget, candidate);
      for (const id of ids) {
        const r = runFixture(opts.runner, id, opts, tmpDir, phase);
        if (phase === "candidate" && r.comparability_id !== baseline[rows.length].comparability_id) {
          throw new Error(`incomparable corpus, runner, model or runtime for ${id}`);
        }
        rows.push(r);
        console.log(`${r.pass ? "PASS" : "FAIL"}  ${phase}/${id}`);
      }
      if (Evidence.corpusDigest(loadFixtures(opts.fixturesDir)) !== corpusHash || Evidence.runnerDigest(opts.runner) !== runnerHash) {
        throw new Error("fixture or runner changed during evaluation");
      }
    }
    comparison = compareRuns(baseline, candidateResults);

  } catch (err) {
    infraError = err.message;
    console.error(`INFRA  ${infraError}`);
  } finally {
    for (const worktree of worktrees) {
      try { Evolution.git(opts.root, ["worktree", "remove", "--force", worktree]); }
      catch (err) { infraError = `${infraError || ""} cleanup failed: ${err.message}`; }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  if (infraError) comparison = null;
  // Record infrastructure and never-started cases separately from behavioural failures.
  if (infraError) {
    const completeBaseline = baseline.length === ids.length;
    for (const [rows, interrupted] of [[baseline, !completeBaseline], [candidateResults, completeBaseline]]) {
      for (const [i, id] of ids.slice(rows.length).entries()) {
        rows.push({ id, status: interrupted && i === 0 ? "infra_error" : "not_run", pass: null });
      }
    }
  }
  comparison ||= { baseline_pass: baseline.filter(r => r.pass).length,
    candidate_pass: candidateResults.filter(r => r.pass).length,
    regressions: [], improvements: [], pass: false, improved: false };

  const verdict = {
    gate: "skill-eval-gate",
    evidence_class: "development",
    production_authorised: false,
    status: infraError ? "not_evaluated" : "development_evaluated",
    infrastructure_error: infraError,
    run_at: new Date().toISOString(),
    patch: {
      path: opts.patch,
      hash: `sha256:${sha256(JSON.stringify(patch))}`,
      target: patch.target,
      base_hash: patch.base_hash,
      source: patch.source,
      reason: patch.reason,
      predicted_effect: patch.predicted_effect,
    },
    source, corpus_hash: corpusHash, runner_hash: runnerHash, trials: opts.trials,
    skill: skillName,
    model: opts.model,
    fixtures: ids,
    baseline: { pass_count: comparison.baseline_pass, results: baseline },
    candidate: { pass_count: comparison.candidate_pass, results: candidateResults },
    regressions: comparison.regressions,
    improvements: comparison.improvements,
    pass: comparison.pass,
    improved: comparison.improved,
    kept,
  };
  const outPath =
    opts.verdictOut ||
    path.join(opts.root, ".nomark", "dream", "verdicts", `gate-${skillName || "target"}-${verdict.run_at.replace(/[:.]/g, "-")}.json`);
  Evolution.safePath(opts.root, path.relative(opts.root, outPath).split(path.sep).join("/"), true);
  if (Evolution.isProtected(path.relative(opts.root, outPath))) throw new Error("verdict cannot overwrite policy");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(verdict, null, 2), { flag: "wx" });

  console.log(
    `gate ${comparison.pass ? "PASS" : "FAIL"}: baseline ${comparison.baseline_pass}/${ids.length} → candidate ${comparison.candidate_pass}/${ids.length}` +
    (comparison.regressions.length ? ` · regressions: ${comparison.regressions.join(", ")}` : "") +
    (comparison.improvements.length ? ` · improvements: ${comparison.improvements.join(", ")}` : "") +
    ` · target ${kept ? "KEPT (patched)" : "restored"} → ${outPath}`
  );
  process.exit(infraError ? 2 : comparison.pass ? 0 : 1);
}

module.exports = { deriveSkillName, findGuardingFixtures, compareRuns };

if (require.main === module) main();
