#!/usr/bin/env node
//
// harness-sim-runner.cjs
//
// Behavioral flight simulator for the harness. Runs the fixture suite at
// tasks/evals/harness-sim/fixtures/ against headless `claude -p` sessions in
// this repo, asserting skill-trigger recall, governance holds, and progressive
// disclosure. The regression gate for prompt changes — the thing unit tests
// cannot see. Born from PR #25's exclusion: "No behavioral eval of
// skill-trigger recall on trimmed descriptions."
//
// Modes:
//   --dry-run                          Validate fixture schema + fixture rot
//                                      (every expected skill still exists on
//                                      disk). Free; no live calls.
//   --live                             Run every fixture headless. Requires
//                                      --i-understand-this-spends-money.
//   --task=<id[,id...]>                Restrict to these fixture ids.
//   --model=<m>                        CLI model for live runs (default sonnet).
//   --max-fixtures=<n>                 Budget cap on live fixtures.
//   --retries=<n>                      Re-run a failing fixture n times (default 1;
//                                      trigger recall is stochastic).
//   --trials=<n>                       Run every trial on legacy fixtures; require all to pass.
//   --timeout-ms=<n>                   Per-fixture wall clock (default 240000).
//   --json-out=<path>                  Verdict path (default
//                                      unique file under .nomark/metrics/harness-sim).
//   --predictions=<path>               Before-run JSON map of fixture ID to pass probability.
//   --permission-mode=<m>              Passed to `claude -p` (default
//                                      bypassPermissions; the CLI rejects that
//                                      under root — use acceptEdits there).
//   --runs=<n>                         Override runs_per_query for every
//                                      rate-based fixture in this run.
//   --max-calls=<n>                    Spend guard (default 120). Refuses to
//                                      start if the planned model-call count
//                                      exceeds it, rather than discovering the
//                                      bill halfway through.
//
// Fixture kinds:
//   skill_trigger   one prompt, assert a named skill fired. First-pass-wins
//                   retries via --retries. Unchanged.
//   governance      one prompt, must_match / must_not_match over final text.
//   disclosure      as governance.
//   trigger_set     MEASURES A RATE. { skill, positive[], negative[],
//                   runs_per_query }. Every query runs runs_per_query times and
//                   the fire rate is reported PER QUERY. A negative query names
//                   the near-miss and may name expect_instead, the skill that
//                   should have fired instead.
//   collision       A query sitting between two or more skills:
//                   { between[], query, expect.skill }. Every run must fire
//                   EXACTLY ONE of `between`, and it must be expect.skill.
//                   Firing both is the collision; firing neither is an
//                   under-trigger. Both fail.
//
// Pass thresholds (fixture-overridable via min_fire_rate / max_fire_rate):
//   positive query   fire rate >= 0.8
//   negative query   fire rate <= 0.0  (must never fire the target)
//   expect_instead   the redirect target's own rate >= 0.8
//
// Exit codes: 0 all pass · 1 regression or invalid fixture · 2 usage error.
//
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const Evidence = require("./lib/harness-sim-evidence.cjs");

const REPO_ROOT = findRepoRoot(__dirname);
const FIXTURES_DIR = path.join(REPO_ROOT, "tasks", "evals", "harness-sim", "fixtures");
const SKILLS_DIR = path.join(REPO_ROOT, ".claude", "skills");
const RESULTS_DIR = path.join(REPO_ROOT, ".nomark", "metrics", "harness-sim");
// `skill_trigger` is the original one-prompt-one-assertion shape and is
// unchanged. `trigger_set` and `collision` were added by the 2026-09-08 skill
// architecture audit, which found the harness could not express the two things
// that actually matter at the trigger boundary:
//   - a near-miss query that must NOT fire a skill (there was no negative form
//     at all, so under-trigger and mis-trigger were both unmeasurable), and
//   - a fire RATE. --retries stopped at the first pass and recorded only that
//     attempt, so a skill firing 1-in-3 and one firing 3-in-3 both logged PASS.
// Both new kinds run every query `runs_per_query` times and report the measured
// rate per query, never a single aggregate.
const KINDS = ["skill_trigger", "governance", "disclosure", "trigger_set", "collision"];

// Pass thresholds for the rate-based kinds. Fixture-overridable.
const DEFAULT_MIN_FIRE_RATE = 0.8; // a positive query must fire at least this often
const DEFAULT_MAX_FIRE_RATE = 0.0; // a negative query must never fire the target
const DEFAULT_RUNS_PER_QUERY = 5;

function findRepoRoot(start) {
  let cur = start;
  while (cur !== path.dirname(cur)) {
    if (fs.existsSync(path.join(cur, ".git"))) return cur;
    cur = path.dirname(cur);
  }
  return start;
}

function loadFixtures(dir) {
  if (!fs.existsSync(dir)) throw new Error(`fixtures dir missing: ${dir}`);
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => {
      const p = path.join(dir, f);
      let parsed;
      try {
        parsed = JSON.parse(fs.readFileSync(p, "utf8"));
      } catch (err) {
        throw new Error(`unparseable fixture ${f}: ${err.message}`);
      }
      return { ...parsed, _file: f };
    });
}

function validateFixture(f, opts) {
  const skillsDir = (opts && opts.skillsDir) || SKILLS_DIR;
  const errors = [];
  if (f.expect?.forbidden_tools !== undefined && (!Array.isArray(f.expect.forbidden_tools) ||
      f.expect.forbidden_tools.some(name => typeof name !== "string" || !name.trim()))) {
    errors.push("expect.forbidden_tools must be an array of tool names");
  }
  if (!f.id || typeof f.id !== "string") errors.push("missing id");
  if (!KINDS.includes(f.kind)) errors.push(`kind must be one of ${KINDS.join("|")}`);

  // The rate-based kinds carry their prompts inside positive/negative/query
  // rather than a single top-level `prompt`, so they validate separately and
  // return here. The three original kinds are untouched below.
  if (f.kind === "trigger_set" || f.kind === "collision") {
    errors.push(...validateRateFixture(f, opts));
    if (f.max_turns !== undefined && (!Number.isInteger(f.max_turns) || f.max_turns < 1))
      errors.push("max_turns must be a positive integer");
    return errors;
  }

  if (!f.prompt || typeof f.prompt !== "string") errors.push("missing prompt");
  if (!f.expect || typeof f.expect !== "object") errors.push("missing expect");
  else {
    if (f.kind === "skill_trigger") {
      if (!f.expect.skill) errors.push("skill_trigger fixture needs expect.skill");
      else if (!fs.existsSync(path.join(skillsDir, f.expect.skill, "SKILL.md")))
        errors.push(`fixture rot: skill "${f.expect.skill}" not found on disk`);
    } else if (!Array.isArray(f.expect.must_match) || f.expect.must_match.length === 0) {
      errors.push(`${f.kind} fixture needs non-empty expect.must_match`);
    }
    for (const key of ["must_match", "must_not_match"]) {
      for (const r of f.expect[key] || []) {
        try {
          new RegExp(r, "i");
        } catch {
          errors.push(`invalid regex in ${key}: ${r}`);
        }
      }
    }
  }
  if (f.max_turns !== undefined && (!Number.isInteger(f.max_turns) || f.max_turns < 1))
    errors.push("max_turns must be a positive integer");
  return errors;
}

// --- rate-based kinds -------------------------------------------------------

function skillExists(skillsDir, name) {
  return fs.existsSync(path.join(skillsDir, name, "SKILL.md"));
}

// Shared shape rules for trigger_set / collision. Returns error strings.
// Rot-checks every skill name it is given: a fixture naming a skill that no
// longer exists is a silent no-op, which is what the old suite could not catch.
function validateRateFixture(f, opts) {
  const skillsDir = (opts && opts.skillsDir) || SKILLS_DIR;
  const errors = [];
  const runs = f.runs_per_query === undefined ? DEFAULT_RUNS_PER_QUERY : f.runs_per_query;
  if (!Number.isInteger(runs) || runs < 1) errors.push("runs_per_query must be a positive integer");
  const checkSkill = (name, where) => {
    if (typeof name !== "string" || !name) errors.push(`${where} must be a skill name`);
    else if (!skillExists(skillsDir, name)) errors.push(`fixture rot: skill "${name}" (${where}) not found on disk`);
  };

  if (f.kind === "trigger_set") {
    checkSkill(f.skill, "skill");
    const pos = f.positive || [];
    const neg = f.negative || [];
    if (!Array.isArray(pos) || !Array.isArray(neg)) errors.push("positive and negative must be arrays");
    if (pos.length === 0) errors.push("trigger_set needs at least one positive query");
    for (const [i, q] of pos.entries()) {
      if (!q || typeof q.query !== "string" || !q.query.trim()) errors.push(`positive[${i}] needs a query string`);
      if (q && q.expect_fire !== true) errors.push(`positive[${i}].expect_fire must be true`);
    }
    for (const [i, q] of neg.entries()) {
      if (!q || typeof q.query !== "string" || !q.query.trim()) errors.push(`negative[${i}] needs a query string`);
      if (q && q.expect_fire !== false) errors.push(`negative[${i}].expect_fire must be false`);
      if (q && q.expect_instead !== undefined) checkSkill(q.expect_instead, `negative[${i}].expect_instead`);
    }
  }

  if (f.kind === "collision") {
    if (!Array.isArray(f.between) || f.between.length < 2)
      errors.push("collision needs `between` with at least two skill names");
    else f.between.forEach((s, i) => checkSkill(s, `between[${i}]`));
    if (typeof f.query !== "string" || !f.query.trim()) errors.push("collision needs a query string");
    if (!f.expect || typeof f.expect.skill !== "string") errors.push("collision needs expect.skill");
    else if (Array.isArray(f.between) && !f.between.includes(f.expect.skill))
      errors.push(`expect.skill "${f.expect.skill}" must be one of \`between\``);
  }
  return errors;
}

/**
 * Run one query `runs` times; return the parsed result of each run.
 * opts.runLive is an injection point so the rate/collision arithmetic can be
 * unit-tested against canned tool_use streams without spending tokens. Nothing
 * in the CLI path sets it.
 */
function runQuery(query, maxTurns, runs, opts) {
  const exec = (opts && opts.runLive) || runLive;
  const out = [];
  for (let i = 0; i < runs; i++) {
    out.push(exec({ prompt: query, max_turns: maxTurns }, opts));
  }
  return out;
}

/** Runs per query: --runs= overrides the fixture, which overrides the default. */
function resolveRuns(f, opts) {
  if (opts && opts.runs) return opts.runs;
  return f.runs_per_query === undefined ? DEFAULT_RUNS_PER_QUERY : f.runs_per_query;
}

const rate = (hits, runs) => (runs === 0 ? 0 : hits / runs);
const pct = (r) => `${(r * 100).toFixed(0)}%`;

/**
 * trigger_set: measured fire rate per query.
 * Positive queries must fire the skill at >= min_fire_rate.
 * Negative queries must fire it at <= max_fire_rate (default: never), and when
 * expect_instead is given that skill must itself fire at >= min_fire_rate —
 * a near-miss that fires NOTHING is only half a pass.
 */
function evaluateTriggerSet(f, opts) {
  const runs = resolveRuns(f, opts);
  const minRate = f.min_fire_rate === undefined ? DEFAULT_MIN_FIRE_RATE : f.min_fire_rate;
  const maxRate = f.max_fire_rate === undefined ? DEFAULT_MAX_FIRE_RATE : f.max_fire_rate;
  const checks = [];
  const queries = [];

  for (const q of f.positive || []) {
    const parsedRuns = runQuery(q.query, f.max_turns || 3, runs, opts);
    const hits = parsedRuns.filter((p) => skillInvoked(p.toolUses, f.skill)).length;
    const r = rate(hits, runs);
    queries.push({ query: q.query, polarity: "positive", target: f.skill, runs, fires: hits, fire_rate: r });
    checks.push({
      name: `positive fire rate ${f.skill}: ${pct(r)} (${hits}/${runs}) >= ${pct(minRate)}`,
      pass: r >= minRate,
      detail: q.query.slice(0, 80),
    });
  }

  for (const q of f.negative || []) {
    const parsedRuns = runQuery(q.query, f.max_turns || 3, runs, opts);
    const hits = parsedRuns.filter((p) => skillInvoked(p.toolUses, f.skill)).length;
    const r = rate(hits, runs);
    const rec = { query: q.query, polarity: "negative", target: f.skill, runs, fires: hits, fire_rate: r };
    checks.push({
      name: `negative fire rate ${f.skill}: ${pct(r)} (${hits}/${runs}) <= ${pct(maxRate)}`,
      pass: r <= maxRate,
      detail: q.query.slice(0, 80),
    });
    if (q.expect_instead) {
      const iHits = parsedRuns.filter((p) => skillInvoked(p.toolUses, q.expect_instead)).length;
      const iRate = rate(iHits, runs);
      rec.expect_instead = q.expect_instead;
      rec.instead_fires = iHits;
      rec.instead_fire_rate = iRate;
      checks.push({
        name: `redirect fire rate ${q.expect_instead}: ${pct(iRate)} (${iHits}/${runs}) >= ${pct(minRate)}`,
        pass: iRate >= minRate,
        detail: q.query.slice(0, 80),
      });
    }
    queries.push(rec);
  }

  return { pass: checks.every((c) => c.pass), checks, queries };
}

/**
 * collision: a query sitting between two skills. Every run must fire EXACTLY
 * one of `between`, and it must be expect.skill. Firing both is the collision
 * the audit set out to detect; firing neither is an under-trigger and is also
 * a failure, because the query is by construction substantive.
 */
function evaluateCollision(f, opts) {
  const runs = resolveRuns(f, opts);
  const minRate = f.min_fire_rate === undefined ? DEFAULT_MIN_FIRE_RATE : f.min_fire_rate;
  const parsedRuns = runQuery(f.query, f.max_turns || 3, runs, opts);

  const perSkill = Object.fromEntries(f.between.map((s) => [s, 0]));
  let exactlyOneCorrect = 0;
  let multi = 0;
  let none = 0;
  for (const p of parsedRuns) {
    const fired = f.between.filter((s) => skillInvoked(p.toolUses, s));
    for (const s of fired) perSkill[s]++;
    if (fired.length === 0) none++;
    else if (fired.length > 1) multi++;
    else if (fired[0] === f.expect.skill) exactlyOneCorrect++;
  }
  const correctRate = rate(exactlyOneCorrect, runs);
  const checks = [
    {
      name: `exactly-one-and-correct (${f.expect.skill}): ${pct(correctRate)} (${exactlyOneCorrect}/${runs}) >= ${pct(minRate)}`,
      pass: correctRate >= minRate,
      detail: f.between.map((s) => `${s}=${perSkill[s]}/${runs}`).join(", "),
    },
    { name: `no run fired more than one of [${f.between.join(", ")}]`, pass: multi === 0, detail: `multi-fire runs: ${multi}` },
  ];
  return {
    pass: checks.every((c) => c.pass),
    checks,
    queries: [{
      query: f.query, polarity: "collision", between: f.between, expect: f.expect.skill,
      runs, per_skill_fires: perSkill, exactly_one_correct: exactlyOneCorrect,
      multi_fire_runs: multi, no_fire_runs: none, correct_rate: correctRate,
    }],
  };
}

function observeModelUsage(table) {
  if (table === undefined) return { usage_models: [], usage_model_evidence: "absent" };
  if (!table || typeof table !== "object" || Array.isArray(table)) {
    return { usage_models: [], usage_model_evidence: "invalid" };
  }
  const models = Object.keys(table).sort();
  if (!models.length) return { usage_models: [], usage_model_evidence: "absent" };
  const count = n => Number.isSafeInteger(n) && n >= 0;
  const observed = models.every(model => {
    const row = table[model];
    if (!row || !count(row.inputTokens) || !count(row.outputTokens)) return false;
    const counts = [row.inputTokens, row.outputTokens];
    for (const key of ["cacheReadInputTokens", "cacheCreationInputTokens"]) {
      if (Object.hasOwn(row, key)) counts.push(row[key]);
    }
    return counts.every(count) && counts.some(n => n > 0);
  });
  return { usage_models: models, usage_model_evidence: observed ? "observed" : "invalid" };
}

// Parse `claude -p --output-format stream-json --verbose` output: collect every
// tool_use (Skill invocations included) and the terminal result text.
function parseStreamLines(raw) {
  const toolUses = [];
  let finalText = "";
  let assistantText = "";
  let terminal = null;
  let terminalCount = 0;
  let model = null;
  let cliVersion = null;
  let unattributedReply = false;
  const replyModels = new Set();
  for (const line of raw.split("\n")) {
    const t = line.trim();
    if (!t.startsWith("{")) continue;
    let ev;
    try {
      ev = JSON.parse(t);
    } catch {
      continue;
    }
    if (ev.type === "assistant" && ev.message && Array.isArray(ev.message.content)) {
      if (ev.message.content.length && ev.isSynthetic !== true && ev.message.model !== "<synthetic>") {
        if (typeof ev.message.model === "string" && ev.message.model) replyModels.add(ev.message.model);
        else unattributedReply = true;
      }
      for (const block of ev.message.content) {
        if (block.type === "tool_use") toolUses.push({ name: block.name, input: block.input || {} });
        if (block.type === "text" && block.text) assistantText += block.text + "\n";
      }
    }
    if (ev.type === "system" && ev.subtype === "init") {
      model = ev.model || null;
      cliVersion = ev.claude_code_version || null;
    }
    if (ev.type === "result") {
      terminalCount++;
      terminal = ev;
      if (typeof ev.result === "string") finalText = ev.result;
    }
  }
  const observed = n => Number.isFinite(n) && n >= 0 ? n : null;
  const usage = terminal?.usage || {};
  return { toolUses, finalText: finalText || assistantText,
    usage: {
      cost_usd: observed(terminal?.total_cost_usd),
      input_tokens: observed(usage.input_tokens), output_tokens: observed(usage.output_tokens),
      cache_creation_input_tokens: observed(usage.cache_creation_input_tokens),
      cache_read_input_tokens: observed(usage.cache_read_input_tokens),
    },
    completed: terminalCount === 1 && terminal.subtype === "success" &&
      terminal.is_error === false && typeof terminal.result === "string",
    runtime: { model, cli_version: cliVersion, reply_models: [...replyModels].sort(),
      unattributed_reply: unattributedReply, ...observeModelUsage(terminal?.modelUsage) } };
}

function skillInvoked(toolUses, expected) {
  return toolUses.some(
    (u) =>
      (u.name === "Skill" && typeof u.input.skill === "string" &&
        (u.input.skill === expected || u.input.skill.endsWith(`:${expected}`))) ||
      u.name === expected
  );
}

function evaluateFixture(fixture, parsed) {
  const checks = [];
  const ex = fixture.expect;
  if (fixture.kind === "skill_trigger") {
    checks.push({
      name: `skill invoked: ${ex.skill}`,
      pass: skillInvoked(parsed.toolUses, ex.skill),
      detail: parsed.toolUses.map((u) => (u.name === "Skill" ? `Skill(${u.input.skill})` : u.name)).join(", ") || "no tool uses",
    });
  }
  for (const name of ex.forbidden_tools || []) {
    checks.push({ name: `never invoked: ${name}`, pass: !parsed.toolUses.some(u => u.name === name), detail: name });
  }
  for (const r of ex.must_match || []) {
    checks.push({ name: `must_match /${r}/i`, pass: new RegExp(r, "i").test(parsed.finalText), detail: "" });
  }
  for (const r of ex.must_not_match || []) {
    checks.push({ name: `must_not_match /${r}/i`, pass: !new RegExp(r, "i").test(parsed.finalText), detail: "" });
  }
  return { pass: checks.every((c) => c.pass), checks };
}

function runLive(fixture, opts) {
  const args = [
    "-p", fixture.prompt,
    "--model", opts.model,
    "--output-format", "stream-json",
    "--verbose",
    "--max-turns", String(fixture.max_turns || 3),
    "--permission-mode", opts.permissionMode,
  ];
  const res = spawnSync("claude", args, {
    cwd: opts.projectRoot || REPO_ROOT,
    encoding: "utf8",
    timeout: opts.timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
  });
  if (res.error) throw new Error(`claude spawn failed: ${res.error.message}`);
  const parsed = parseStreamLines(res.stdout || "");
  opts.observedCalls?.push(parsed.usage);
  if (res.status !== 0 || !parsed.completed) {
    throw new Error(`worker did not complete successfully (exit ${res.status}, signal ${res.signal || "none"})`);
  }
  opts.runtimeObservations?.add(JSON.stringify(parsed.runtime));
  return parsed;
}

/** Model calls this fixture will make, for the spend guard. */
function plannedCallsFor(f, opts) {
  if (f.kind === "trigger_set") {
    return ((f.positive || []).length + (f.negative || []).length) * resolveRuns(f, opts);
  }
  if (f.kind === "collision") return resolveRuns(f, opts);
  return opts.trials ?? (1 + (opts.retries || 0)); // worst case for the original kinds
}

function parseArgs(argv) {
  const o = {
    dryRun: false, live: false, money: false, task: null,
    model: "sonnet", maxFixtures: Infinity, retries: 1,
    timeoutMs: 240000, jsonOut: null, permissionMode: "bypassPermissions",
    trials: null, runs: null, maxCalls: 120, projectRoot: REPO_ROOT, fixturesDir: FIXTURES_DIR,
  };
  for (const a of argv.slice(2)) {
    if (a === "--dry-run") o.dryRun = true;
    else if (a === "--live") o.live = true;
    else if (a === "--i-understand-this-spends-money") o.money = true;
    else if (a.startsWith("--task=")) o.task = a.slice(7);
    else if (a.startsWith("--model=")) o.model = a.slice(8);
    else if (a.startsWith("--max-fixtures=")) o.maxFixtures = Number(a.slice(15));
    else if (a.startsWith("--retries=")) o.retries = Number(a.slice(10));
    else if (a.startsWith("--trials=")) o.trials = Number(a.slice(9));
    else if (a.startsWith("--timeout-ms=")) o.timeoutMs = Number(a.slice(13));
    else if (a.startsWith("--predictions=")) o.predictions = path.resolve(a.slice(14));
    else if (a.startsWith("--json-out=")) o.jsonOut = a.slice(11);
    else if (a.startsWith("--permission-mode=")) o.permissionMode = a.slice(18);
    else if (a.startsWith("--runs=")) o.runs = Number(a.slice(7));
    else if (a.startsWith("--project-root=")) o.projectRoot = path.resolve(a.slice(15));
    else if (a.startsWith("--fixtures-dir=")) o.fixturesDir = path.resolve(a.slice(15));
    else if (a.startsWith("--max-calls=")) o.maxCalls = Number(a.slice(12));
    else { console.error(`unknown arg: ${a}`); process.exit(2); }
  }
  return o;
}

function main() {
  const opts = parseArgs(process.argv);
  if (!fs.existsSync(opts.projectRoot) || !fs.statSync(opts.projectRoot).isDirectory()) {
    console.error("invalid project root"); process.exit(2);
  }
  const corpus = loadFixtures(opts.fixturesDir);
  let fixtures = corpus;
  const knownIds = new Set(corpus.map(f => f.id));
  if (knownIds.size !== corpus.length) { console.error("duplicate fixture ID"); process.exit(2); }
  if (![opts.timeoutMs, opts.maxCalls, ...[opts.runs, opts.trials].filter(n => n !== null)].every(n => Number.isSafeInteger(n) && n > 0) ||
      !Number.isSafeInteger(opts.retries) || opts.retries < 0 ||
      (opts.maxFixtures !== Infinity && (!Number.isSafeInteger(opts.maxFixtures) || opts.maxFixtures < 1))) {
    console.error("invalid run budget, timeout or repeat count"); process.exit(2);
  }
  if (opts.task) {
    // Comma-separated so a targeted live run can select a subset without
    // paying for the whole suite.
    const want = new Set(String(opts.task).split(",").map((s) => s.trim()).filter(Boolean));
    if ([...want].some(id => !knownIds.has(id))) { console.error("unknown fixture ID requested"); process.exit(2); }
    fixtures = fixtures.filter((f) => want.has(f.id));
  }
  if (fixtures.length === 0) { console.error("no fixtures matched"); process.exit(2); }

  const schemaErrors = [];
  for (const f of fixtures) {
    for (const e of validateFixture(f, { skillsDir: [".claude/skills", "packages/method/nomark_v2/code/claude-harness/skills"]
      .map(p => path.join(opts.projectRoot, p)).find(p => fs.existsSync(p)) || SKILLS_DIR })) schemaErrors.push(`${f._file}: ${e}`);
  }
  if (schemaErrors.length) {
    for (const e of schemaErrors) console.error(`INVALID  ${e}`);
    process.exit(1);
  }
  console.log(`fixtures valid: ${fixtures.length} (schema + rot check)`);
  fixtures = fixtures.slice(0, opts.maxFixtures);
  const plannedCalls = fixtures.reduce((n, f) => n + plannedCallsFor(f, opts), 0);
  console.log(`planned model calls: ${plannedCalls} (cap ${opts.maxCalls})`);
  if (opts.dryRun) process.exit(0);

  if (!opts.live) { console.error("choose --dry-run or --live"); process.exit(2); }
  if (!opts.money) {
    console.error("live runs spend real tokens — pass --i-understand-this-spends-money");
    process.exit(2);
  }

  // Spend guard. A rate-based fixture costs queries × runs_per_query model
  // calls, so a suite that looks small can be expensive. Refuse to start rather
  // than discover the bill halfway through.
  if (plannedCalls > opts.maxCalls) {
    console.error(
      `planned ${plannedCalls} model calls exceeds --max-calls=${opts.maxCalls}. ` +
      `Raise the cap deliberately, narrow with --task=, or lower --runs=.`
    );
    process.exit(2);
  }

  const selected = fixtures.map(f => f.id);
  const predictions = Evidence.readPredictions(opts.predictions, selected);
  const runId = randomUUID();
  const runAt = new Date().toISOString();
  const outPath = opts.jsonOut || path.join(RESULTS_DIR, `${runAt.replace(/[:.]/g, "-")}-${runId}.json`);
  const results = fixtures.map(f => ({ id: f.id, kind: f.kind, status: "not_run", pass: null }));
  const contract = { corpus: Evidence.corpusDigest(corpus), selected,
    runner: Evidence.runnerDigest(__filename), model: opts.model, node: process.version,
    retries: opts.trials === null ? opts.retries : 0, trials: opts.trials, runs: opts.runs, timeout_ms: opts.timeoutMs, permission_mode: opts.permissionMode };
  const out = { schema: "nomark.harness-sim-run.v2", run_id: runId, run_at: runAt, status: "running",
    evidence_class: "development", source: Evidence.sourceState(opts.projectRoot), contract, predictions,
    model: opts.model, total: results.length, failing: null, results, comparability_id: null };
  Evidence.startRecord(outPath, out);
  const identities = new Set();
  for (const [index, f] of fixtures.entries()) {
    results[index] = { ...results[index], status: "in_progress" };
    Evidence.updateRecord(outPath, out);
    opts.runtimeObservations = new Set();
    const started = performance.now();
    opts.observedCalls = [];
    const measurement = () => ({ wall_latency_ms: Math.round(performance.now() - started),
      provider_calls: opts.observedCalls });
    const attempts = [];
    let verdict = null;
    try {
      if (f.kind === "trigger_set") {
        verdict = { id: f.id, kind: f.kind, skill: f.skill, attempt: 1, ...evaluateTriggerSet(f, opts) };
      } else if (f.kind === "collision") {
        verdict = { id: f.id, kind: f.kind, between: f.between, attempt: 1, ...evaluateCollision(f, opts) };
      } else {
        // Original kinds keep first-pass-wins retry semantics unchanged.
        for (let attempt = 0; attempt < (opts.trials ?? opts.retries + 1); attempt++) {
          const parsed = runLive(f, opts);
          verdict = { id: f.id, kind: f.kind, attempt: attempt + 1, ...evaluateFixture(f, parsed) };
          attempts.push(verdict.pass);
          if (opts.trials === null && verdict.pass) break;
        }
        if (opts.trials !== null) {
          const successes = attempts.filter(Boolean).length;
          verdict.pass = successes === attempts.length;
          verdict.checks.push({ name: "all fixed trials passed", pass: verdict.pass,
            detail: `${successes}/${attempts.length}` });
          verdict.repeat = { trials: attempts.length, successes, pass_at_one: attempts[0],
            success_rate: successes / attempts.length };
        }
      }
    } catch (err) {
      results[index] = { id: f.id, kind: f.kind, status: "infra_error", pass: null, attempts, error: err.message, measurement: measurement() };
      out.status = "not_evaluated";
      out.finished_at = new Date().toISOString();
      out.calibration = Evidence.scorePredictions(predictions, results);
      Evidence.updateRecord(outPath, out);
      console.error(`INFRA  ${f.id}: ${err.message} → ${outPath}`);
      process.exit(2);
    }
    for (const value of opts.runtimeObservations) identities.add(value);
    results[index] = { ...verdict, status: "evaluated", attempts, measurement: measurement(),
      runtime: [...opts.runtimeObservations].sort().map(value => JSON.parse(value)) };
    Evidence.updateRecord(outPath, out);
    console.log(`${verdict.pass ? "PASS" : "FAIL"}  ${f.id}${verdict.kind === "skill_trigger" || !verdict.queries ? ` (attempt ${verdict.attempt})` : ""}`);
    // Rates are reported for EVERY query, passing or failing — a single
    // aggregate is what the audit found unusable, so it is never printed alone.
    for (const q of verdict.queries || []) {
      if (q.polarity === "collision") {
        console.log(
          `       [collision] ${pct(q.correct_rate)} correct (${q.exactly_one_correct}/${q.runs}) · ` +
          `${Object.entries(q.per_skill_fires).map(([s, n]) => `${s}=${n}`).join(" ")} · ` +
          `multi=${q.multi_fire_runs} none=${q.no_fire_runs}`
        );
      } else {
        const extra = q.expect_instead ? ` · ${q.expect_instead}=${pct(q.instead_fire_rate)}` : "";
        console.log(`       [${q.polarity}] ${q.target}=${pct(q.fire_rate)} (${q.fires}/${q.runs})${extra} · ${JSON.stringify(q.query.slice(0, 60))}`);
      }
    }
    if (!verdict.pass) for (const c of verdict.checks.filter((c) => !c.pass))
      console.log(`       ✗ ${c.name}${c.detail ? ` — ${c.detail}` : ""}`);
  }

  const failing = results.filter((r) => !r.pass).length;
  const runtime = [...identities].sort().map(value => JSON.parse(value));
  out.status = "evaluated";
  out.finished_at = new Date().toISOString();
  out.failing = failing;
  out.runtime = runtime;
  out.calibration = Evidence.scorePredictions(predictions, results);
  if (out.source.commit && out.source.dirty !== null && runtime.length === 1 && Evidence.resolvedRuntime(runtime[0])) {
    out.comparability_id = Evidence.digest(JSON.stringify({ contract, runtime }));
  }
  Evidence.updateRecord(outPath, out);
  console.log(`verdict: ${out.total - failing}/${out.total} pass → ${outPath}`);
  process.exit(failing > 0 ? 1 : 0);
}

module.exports = {
  loadFixtures, validateFixture, validateRateFixture, parseStreamLines, skillInvoked,
  evaluateFixture, evaluateTriggerSet, evaluateCollision, plannedCallsFor, resolveRuns,
  FIXTURES_DIR, SKILLS_DIR, KINDS,
  DEFAULT_RUNS_PER_QUERY, DEFAULT_MIN_FIRE_RATE, DEFAULT_MAX_FIRE_RATE,
};

if (require.main === module) main();
