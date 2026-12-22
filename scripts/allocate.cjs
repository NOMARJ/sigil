#!/usr/bin/env node
/**
 * allocate.cjs — Cost-tiered model delegation (F-065).
 *
 * US-001: model catalog + rubric config validation (`config-check`).
 * Later stories add `score`, `verify`, `tune` subcommands on the same
 * catalog at .nomark/config/model-allocation.json.
 *
 * Run tests: node scripts/__tests__/allocate.test.cjs
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { hasVerificationSignal, countMarkers } = require("./analyze-consistency.cjs");

const DEFAULT_CONFIG_PATH = path.join(".nomark", "config", "model-allocation.json");
const DEFAULT_PROGRESS_PATH = "progress.md";
// Allocation records live in their own module (file-size ratchet): the ledger,
// the FR-004 open/reconcile pair and calibration emission are a separable
// concern. Re-exported below unchanged, so every caller keeps its surface.
const {
  DEFAULT_LEDGER_PATH,
  appendLine,
  recordOutcome,
  openAllocations,
  reconcileOpen,
  buildCalibrationEvent,
  emitCalibrationForOutcome,
} = require("./lib/allocate-ledger.cjs");
// Config validation likewise — the `config-check` surface, re-exported unchanged.
const {
  validateModels,
  validateRubric,
  validateCategoryOverrides,
  checkRoutingLimitations,
  validateConfig,
} = require("./lib/allocate-config.cjs");

// Difficulty ordering — d_hint may only lower a defaulted D, never raise it.
const D_RANK = { trivial: 0, moderate: 1, complex: 2 };
const KNOWN_SCOPES = new Set(["trivial", "moderate", "complex"]);

// Rough cost model: a "moderate" story is assumed to consume this many tokens;
// D scales it. Documented assumption, not a measurement (PRD Technical Considerations).
const BASELINE_INPUT_TOKENS = 300_000;
const BASELINE_OUTPUT_TOKENS = 80_000;
const D_COST_SCALE = { trivial: 0.5, moderate: 1, complex: 2 };

// Allocation confidence (F-068): the matched (category × model) cell's verified
// pass-rate, shrunk toward a neutral prior by sample size. An allocation is a
// prediction ("this task verifies at <model>"); its confidence must be evidence-
// derived, never a hardcoded constant (NDO allocation.md confidence invariant).
const CONFIDENCE_PRIOR = 0.7;
const CONFIDENCE_SHRINK_K = 5;

// ─────────────────────────── Scorer ────────────────────────────

function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Extract the value after a `- **Label:**` bullet in a story block. */
function extractBullet(blockLines, labelPattern) {
  const re = new RegExp(`\\*\\*\\s*${labelPattern}\\s*:?\\s*\\*\\*\\s*(.*)$`, "i");
  for (const line of blockLines) {
    const m = line.match(re);
    if (m) return m[1].trim();
  }
  return null;
}

function normalizeScope(raw) {
  if (!raw) return null;
  const v = String(raw).trim().toLowerCase();
  return KNOWN_SCOPES.has(v) ? v : null;
}

/**
 * An unrecognised --scope used to be discarded by normalizeScope, leaving D to
 * default to "moderate" and explaining itself as "D=moderate (default)" —
 * indistinguishable from passing no --scope at all. A silently wrong answer is
 * worse than a loud failure (CHARTER Article II), so reject it.
 */
function assertKnownScope(scopeFlag) {
  if (scopeFlag == null) return;
  if (normalizeScope(scopeFlag) === null) {
    throw new Error(`--scope "${scopeFlag}" is not one of ${[...KNOWN_SCOPES].join("|")}`);
  }
}

/**
 * resolveCategory returns an explicit --category verbatim, and computeK reads an
 * unrecognised one as NO category — which the novelty proxy turns into
 * K=critical-or-novel, routing a typo to the most expensive model. Reject it.
 */
function assertKnownCategory(categoryFlag, overrides) {
  if (categoryFlag == null) return;
  const legal = Object.keys(overrides || {});
  if (!legal.includes(String(categoryFlag))) {
    throw new Error(
      `--category "${categoryFlag}" is not a known category; legal values: ${legal.join(", ") || "none"}`,
    );
  }
}

/**
 * Parse a single story block out of progress.md text.
 * Returns { id, title, blockText, doneWhen, scope, titleScope, markerCount } or null.
 */
function parseStoryBlock(progressText, storyId) {
  const lines = String(progressText || "").split(/\r?\n/);
  const headRe = new RegExp(`^#{2,4}\\s+${escapeRe(storyId)}\\b`);
  let start = -1;
  for (let i = 0; i < lines.length; i += 1) {
    if (headRe.test(lines[i])) {
      start = i;
      break;
    }
  }
  if (start === -1) return null;

  const block = [lines[start]];
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^#{1,4}\s/.test(lines[i])) break;
    block.push(lines[i]);
  }
  const blockText = block.join("\n");
  const title = lines[start];
  const titleScopeMatch = title.match(/\[(trivial|moderate|complex)\]/i);
  return {
    id: storyId,
    title,
    blockText,
    doneWhen: extractBullet(block, "Done[\\s-]?when"),
    scope: normalizeScope(extractBullet(block, "Scope")),
    titleScope: titleScopeMatch ? titleScopeMatch[1].toLowerCase() : null,
    markerCount: countMarkers(blockText),
  };
}

/** S axis for a story: full | partial | vague. */
function computeSFromStory(story, specMarkers) {
  if (!story.doneWhen) return "vague";
  const markers = story.markerCount + (specMarkers || 0);
  if (hasVerificationSignal(story.doneWhen) && markers === 0) return "full";
  return "partial";
}

/** S axis for free task text: full | partial | vague. */
function computeSFromTask(taskText, specText) {
  if (!hasVerificationSignal(taskText)) return "vague";
  if (specText != null && specText.trim().length > 0 && countMarkers(specText) === 0) return "full";
  return "partial";
}

/** D axis with provenance. `source` ∈ flag | field | title | default. */
function computeD(scopeFlag, story) {
  const flag = normalizeScope(scopeFlag);
  if (flag) return { D: flag, defaulted: false, source: "flag" };
  if (story && story.scope) return { D: story.scope, defaulted: false, source: "field" };
  if (story && story.titleScope) return { D: story.titleScope, defaulted: false, source: "title" };
  return { D: "moderate", defaulted: true, source: "default" };
}

// Anti-weakening (fail-closed-evaluation.md item 6): a cheap category may never
// de-escalate an expensive one. Matching is case-insensitive substring, so a
// security or infrastructure task that happens to also contain a routine keyword
// matches both — and the elevated match must win regardless of insertion order.
// The rubric's K axis defines THREE values; config-check rejects a category k
// outside elevated|routine (BAD_K), but matchCategory reads the config at score
// time and config-check is a separate command, so a hand-edited config would
// otherwise floor "critical-or-novel" to routine and let any elevated keyword
// de-escalate it — the same defect one rank up. Ranked here as defence in depth;
// KNOWN_OVERRIDE_K is deliberately NOT widened, so the value stays rejected.
// A Map, not an object literal: k is config-supplied, and a plain object lookup
// resolves "constructor"/"toString"/"__proto__" up the prototype chain to a
// truthy non-number. An unrecognised k sits at the routine floor via ?? 0, so it
// can never out-rank elevated.
const K_RANK = new Map([["routine", 0], ["elevated", 1], ["critical-or-novel", 2]]);

/**
 * Highest-stakes category whose match keywords appear (case-insensitive substring)
 * in text. Insertion order breaks ties only within one stakes rank, so a single
 * match — and a multi-match confined to one rank — resolves exactly as first-key-wins.
 */
function matchCategory(text, overrides) {
  const lower = String(text || "").toLowerCase();
  let best = null;
  let bestRank = -1;
  for (const [name, cat] of Object.entries(overrides || {})) {
    const keys = Array.isArray(cat.match) ? cat.match : [];
    if (!keys.some((k) => lower.includes(String(k).toLowerCase()))) continue;
    const rank = K_RANK.get(cat.k) ?? 0;
    if (rank > bestRank) {
      best = name;
      bestRank = rank;
    }
  }
  return best;
}

/** Explicit --category wins over keyword matching. */
function resolveCategory(categoryFlag, text, overrides) {
  if (categoryFlag) return categoryFlag;
  return matchCategory(text, overrides);
}

/** K axis: critical-or-novel | elevated | routine. */
function computeK(novel, category, overrides) {
  if (novel) return "critical-or-novel";
  if (!category || !overrides || !overrides[category]) return "critical-or-novel";
  return overrides[category].k;
}

/** Walk rubric.routing in order; first rule whose `when` fully matches wins. */
function resolveRoute(axes, rubric) {
  const routing = Array.isArray(rubric.routing) ? rubric.routing : [];
  for (let i = 0; i < routing.length; i += 1) {
    const rule = routing[i];
    if (!rule || !rule.when || typeof rule.when !== "object") continue;
    if (Object.keys(rule.when).every((k) => axes[k] === rule.when[k])) {
      return { rule, index: i, isDefault: false };
    }
  }
  return { rule: rubric.default, index: -1, isDefault: true };
}

/** Escalation ladder: aliases one tier up, two tiers up, … to fable, in order. */
function escalationFallbacks(alias, models) {
  const self = models && models[alias];
  if (!self || typeof self.tier !== "number") return [];
  return Object.entries(models)
    .filter(([, m]) => typeof m.tier === "number" && m.tier > self.tier)
    .sort((a, b) => a[1].tier - b[1].tier)
    .map(([name]) => name);
}

/** Rough expected cost in USD from catalog pricing, scaled by difficulty. */
function expectedCost(alias, D, models) {
  const m = models && models[alias];
  if (!m) return null;
  const scale = D_COST_SCALE[D] ?? 1;
  const usd =
    scale *
    ((BASELINE_INPUT_TOKENS / 1e6) * m.input_per_mtok + (BASELINE_OUTPUT_TOKENS / 1e6) * m.output_per_mtok);
  return Math.round(usd * 10000) / 10000;
}

/**
 * Evidence-derived confidence for a (category × model) cell: the cell's verified
 * pass-rate shrunk toward CONFIDENCE_PRIOR by sample size —
 *   (passes + PRIOR·K) / (n + K).
 * With no matching completed outcomes (n=0) this is exactly the prior; as evidence
 * accrues it converges on the observed pass-rate. Documented formula, never a
 * returned constant (F-068).
 */
function confidenceFromCell(passes, n) {
  const conf = (passes + CONFIDENCE_PRIOR * CONFIDENCE_SHRINK_K) / (n + CONFIDENCE_SHRINK_K);
  return Math.round(conf * 10000) / 10000;
}

/** passes/n for the completed (category × model) cell matching this allocation. */
function cellStats(records, category, model, models) {
  const { completed } = joinOutcomes(Array.isArray(records) ? records : []);
  const cells = computeCells(completed, models || {});
  const cat = category == null ? null : category;
  const cell = cells.find((c) => c.model === model && c.category === cat);
  return cell ? { passes: cell.passes, n: cell.n } : { passes: 0, n: 0 };
}

function buildExplanation({ axes, rule, isDefault, story, dRes, category, novel, model, effort, confidence, cellN }) {
  const sSource = story
    ? axes.S === "vague"
      ? "no Done-when in story"
      : axes.S === "full"
        ? "story Done-when has a verification signal, no unresolved markers"
        : "story Done-when lacks a signal or has unresolved markers"
    : axes.S === "vague"
      ? "task text has no verification signal"
      : axes.S === "full"
        ? "task signal raised to full by a clean --spec"
        : "task text has a verification signal";
  const dSourceLabel = {
    flag: "--scope flag",
    field: "**Scope:** field",
    title: "[scope] in title",
    default: "default",
  }[dRes.source];
  const kSource = novel
    ? "--novel flag"
    : category
      ? `category "${category}"`
      : "no category match (novelty proxy)";
  const ruleDesc = isDefault
    ? "no routing rule matched, used rubric.default"
    : `matched routing rule ${JSON.stringify(rule.when)}`;
  const confBasis =
    confidence != null
      ? ` Confidence ${confidence} (cell n=${cellN}, shrunk toward ${CONFIDENCE_PRIOR} prior).`
      : "";
  return `${ruleDesc} → ${effort ? `${model}/${effort}` : `${model} (no effort tier)`}; S=${axes.S} (${sSource}), D=${axes.D} (${dSourceLabel}), K=${axes.K} (${kSource}).${confBasis}`;
}

/**
 * Pure scorer. `input` carries already-loaded text (no file IO here):
 *   { story?, task?, scope?, category?, novel?, progressText?, specText? }
 * Returns the allocation object. Throws if a named story is not found.
 */
function score(input, config) {
  const models = config.models || {};
  const rubric = config.rubric || {};
  const overrides = config.category_overrides || {};

  assertKnownScope(input.scope);
  assertKnownCategory(input.category, overrides);

  let story = null;
  let matchText = "";
  if (input.story) {
    story = parseStoryBlock(input.progressText, input.story);
    if (!story) throw new Error(`story "${input.story}" not found in progress source`);
    matchText = story.blockText;
  } else {
    matchText = input.task || "";
  }

  const specMarkers = input.specText != null ? countMarkers(input.specText) : 0;
  const S = story ? computeSFromStory(story, specMarkers) : computeSFromTask(input.task || "", input.specText);

  const dRes = computeD(input.scope, story);
  let D = dRes.D;

  const category = resolveCategory(input.category, matchText, overrides);
  const K = computeK(input.novel, category, overrides);

  // d_hint may lower a defaulted D only.
  if (dRes.defaulted && category && overrides[category] && overrides[category].d_hint) {
    const hint = normalizeScope(overrides[category].d_hint);
    if (hint && D_RANK[hint] < D_RANK[D]) D = hint;
  }

  const axes = { S, D, K };
  const { rule, isDefault } = resolveRoute(axes, rubric);
  const model = rule.model;
  const effort = rule.effort ?? null;

  const { passes, n } = cellStats(input.records, category, model, models);
  const confidence = confidenceFromCell(passes, n);

  const allocation = {
    model,
    effort,
    axes,
    category: category || null,
    confidence,
    fallbacks: escalationFallbacks(model, models),
    explanation: buildExplanation({ axes, rule, isDefault, story, dRes, category, novel: input.novel, model, effort, confidence, cellN: n }),
    expected_cost_usd: expectedCost(model, D, models),
  };
  if (rule.action) allocation.action = rule.action;
  return allocation;
}

// ────────────────────────── Verify ─────────────────────────────

const DEFAULT_AGENTS_DIR = path.join(".claude", "agents");
// The verification checks likewise — the `verify` surface, re-exported unchanged.
const {
  checkStaleness,
  normalizeSource,
  checkSourceVerification,
  extractFrontmatterModel,
  checkAgentPins,
  checkRecordedSources,
  normalizeCurrentModels,
  checkCurrentModels,
} = require("./lib/allocate-checks.cjs");

// ────────────────────── Allocation records ─────────────────────

/** Append an Allocation record; returns its allocation_id. */
function recordAllocation(allocation, taskLabel, ledgerPath) {
  const allocation_id = `alloc-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  appendLine(ledgerPath, {
    allocation_id,
    ts: new Date().toISOString(),
    // Who opened the loop. Without this, closure cannot be enforced per session:
    // a Stop gate can see that allocations are open but not whether THIS session
    // is the one that owes them an outcome (FR-004).
    session_id: process.env.CLAUDE_CODE_SESSION_ID || null,
    task: taskLabel,
    category: allocation.category,
    axes: allocation.axes,
    selected: { model: allocation.model, effort: allocation.effort },
    confidence: allocation.confidence,
    fallbacks: allocation.fallbacks,
    expected: { cost_usd: allocation.expected_cost_usd },
    explanation: allocation.explanation,
  });
  return allocation_id;
}

// ──────────────────────────── Tune ─────────────────────────────

const {
  readLedger,
  joinOutcomes,
  computeCells,
  computeProposals,
  computeTune,
  applyProposal,
  formatTuneReport,
} = require("./lib/allocate-tune.cjs");

// ───────────────────────────── CLI ─────────────────────────────

function parseArgs(argv) {
  const [subcommand, ...rest] = argv;
  const args = { subcommand, config: DEFAULT_CONFIG_PATH };
  for (let i = 0; i < rest.length; i += 1) {
    // `--flag=value` is shell-idiomatic but matched no case, so the whole token
    // fell through `default: break` and was dropped in silence — `--scope=trivial`
    // scored as if no scope had been passed at all ($7.00 where `--scope trivial`
    // gives $3.50). Split it here so both spellings reach the same switch, and so
    // `--scope=bogus` reaches the same loud validation as `--scope bogus`.
    const eq = rest[i].startsWith("--") ? rest[i].indexOf("=") : -1;
    const a = eq > 2 ? rest[i].slice(0, eq) : rest[i];
    const inlineValue = eq > 2 ? rest[i].slice(eq + 1) : undefined;
    const val = () => (inlineValue !== undefined ? inlineValue : rest[(i += 1)]);
    // A flag that is last on the command line yields undefined, which every
    // downstream guard reads as "flag absent" — the silent swallow the --scope
    // and --category guards exist to stop. Record it so the caller fails loudly.
    const req = () => {
      const v = val();
      if (v === undefined) (args.missingValue = args.missingValue || []).push(a);
      return v;
    };
    // A boolean flag spelled `--novel=false` must not mean `--novel`. Reading the
    // token as bare-flag-present inverted the caller's stated intent in silence: K
    // rose to critical-or-novel and the explanation cited a "(--novel flag)" nobody
    // passed, and `verify --write=false` would have written the config. Only the
    // unambiguous spellings are honoured; anything else is recorded and fails loudly
    // rather than this code picking a side on the caller's behalf.
    const flag = () => {
      if (inlineValue === undefined) return true;
      const v = inlineValue.trim().toLowerCase();
      if (v === "true" || v === "1" || v === "yes") return true;
      if (v === "false" || v === "0" || v === "no") return false;
      (args.invalidValue = args.invalidValue || []).push(
        `${a}=${inlineValue} (expected true|false|1|0|yes|no)`
      );
      return false;
    };
    switch (a) {
      case "--config": args.config = req(); break;
      case "--story": args.story = val(); break;
      case "--task": args.task = val(); break;
      case "--scope": args.scope = req(); break;
      case "--category": args.category = req(); break;
      case "--spec": args.spec = req(); break;
      case "--progress": args.progress = req(); break;
      case "--ledger": args.ledger = req(); break;
      case "--log": args.ledger = req(); break;
      case "--trial-dir": args.trialDir = req(); break;
      case "--json": args.json = flag(); break;
      case "--apply": args.apply = val(); break;
      case "--approved-by": args.approvedBy = val(); break;
      case "--novel": args.novel = flag(); break;
      case "--record": args.record = flag(); break;
      case "--agents-dir": args.agentsDir = val(); break;
      case "--source": args.source = val(); break;
      case "--current-model": (args.currentModels = args.currentModels || []).push(val()); break;
      case "--now": args.now = val(); break;
      case "--write": args.write = flag(); break;
      case "--allocation-id": args.allocationId = val(); break;
      case "--verified": args.verified = val(); break;
      case "--retries": args.retries = val(); break;
      case "--escalated-to": args.escalatedTo = val(); break;
      case "--output-tokens": args.outputTokens = val(); break;
      case "--cost-usd": args.costUsd = val(); break;
      case "--events-dir": args.eventsDir = val(); break;
      // Value-optional: bare `--session` means "this session". An INLINE value is
      // the caller naming a specific session and must win outright — reading
      // `--session=sess-X` as the bare form silently re-pointed the `open` gate at
      // $CLAUDE_CODE_SESSION_ID, so a session with open allocations reported zero and
      // exit 0. An empty `--session=` names no session and is not the bare form
      // either, so it fails loudly instead of widening the scope to every allocation.
      // Without an inline value, peek rather than call val(), which consumes
      // unconditionally and would swallow a following flag.
      case "--session":
        if (inlineValue !== undefined) {
          if (inlineValue === "") (args.missingValue = args.missingValue || []).push(a);
          args.session = inlineValue;
        } else {
          args.session = rest[i + 1] && !rest[i + 1].startsWith("--") ? val() : true;
        }
        break;
      case "--before": args.before = val(); break;
      case "--reason": args.reason = val(); break;
      case "--dry-run": args.dryRun = flag(); break;
      default: break;
    }
  }
  return args;
}

function runConfigCheck(configPath) {
  let raw;
  try {
    raw = fs.readFileSync(configPath, "utf8");
  } catch (err) {
    process.stderr.write(`error: cannot read config (${configPath}): ${err.message}\n`);
    process.exit(2);
  }

  let config;
  try {
    config = JSON.parse(raw);
  } catch (err) {
    process.stderr.write(`error: config is not valid JSON (${configPath}): ${err.message}\n`);
    process.exit(2);
  }

  const findings = validateConfig(config);
  if (findings.length === 0) {
    process.stdout.write("config-check: PASS\n");
    process.exit(0);
  }
  for (const f of findings) {
    process.stdout.write(`${JSON.stringify(f)}\n`);
  }
  process.exit(1);
}

function loadConfigOrExit(configPath) {
  let raw;
  try {
    raw = fs.readFileSync(configPath, "utf8");
  } catch (err) {
    process.stderr.write(`error: cannot read config (${configPath}): ${err.message}\n`);
    process.exit(2);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    process.stderr.write(`error: config is not valid JSON (${configPath}): ${err.message}\n`);
    process.exit(2);
  }
}

function readFileOrExit(p, label) {
  try {
    return fs.readFileSync(p, "utf8");
  } catch (err) {
    process.stderr.write(`error: cannot read ${label} (${p}): ${err.message}\n`);
    process.exit(2);
  }
}

// STORY-R17: shadow mode must never change what allocate prints or exits with, including in
// shipped copies where the router (route.cjs, lib/route-shadow.cjs) is not installed.
function shadowRoute(allocation, allocationId, input) {
  try {
    require("./lib/route-shadow.cjs").shadow(allocation, allocationId, input);
  } catch (err) {
    process.stderr.write(`allocate: shadow routing unavailable (${err.message}); allocation unchanged\n`);
  }
}

function runScore(args) {
  if (!args.story && !args.task) {
    process.stderr.write('error: score requires --story <id> or --task "<text>"\n');
    process.exit(2);
  }
  const config = loadConfigOrExit(args.config);
  const progressText = args.story ? readFileOrExit(args.progress || DEFAULT_PROGRESS_PATH, "progress") : undefined;
  const specText = args.spec ? readFileOrExit(args.spec, "spec") : undefined;
  const records = readLedger(args.ledger || DEFAULT_LEDGER_PATH);

  let allocation;
  try {
    allocation = score(
      { story: args.story, task: args.task, scope: args.scope, category: args.category, novel: args.novel, progressText, specText, records },
      config,
    );
  } catch (err) {
    process.stderr.write(`error: ${err.message}\n`);
    process.exit(2);
  }

  const out = { ...allocation };
  if (args.record) {
    out.allocation_id = recordAllocation(allocation, args.task || args.story, args.ledger || DEFAULT_LEDGER_PATH);
    if (process.env.NOMARK_ROUTER_MODE === "shadow") shadowRoute(allocation, out.allocation_id, { story: args.story, task: args.task, novel: args.novel, progressText, specText, ledger: args.ledger || DEFAULT_LEDGER_PATH });
  }
  process.stdout.write(`${JSON.stringify(out)}\n`);
  process.exit(0);
}

function runOutcome(args) {
  if (!args.allocationId) {
    process.stderr.write("error: outcome requires --allocation-id <id>\n");
    process.exit(2);
  }
  if (args.verified == null) {
    process.stderr.write("error: outcome requires --verified true|false\n");
    process.exit(2);
  }
  const ledgerPath = args.ledger || DEFAULT_LEDGER_PATH;
  const res = recordOutcome(args, ledgerPath);
  if (!res.ok) {
    process.stderr.write(`error: allocation-id "${args.allocationId}" was never recorded in ${ledgerPath}\n`);
    process.exit(2);
  }

  // Fire-and-forget calibration emission — never blocks the outcome record.
  const emit = emitCalibrationForOutcome(args.allocationId, args.verified, ledgerPath, { eventsDir: args.eventsDir });
  if (emit.status === "failed") {
    process.stderr.write(`warning: calibration event not emitted: ${emit.reason}\n`);
  } else if (emit.status === "emitted") {
    process.stderr.write(`calibration: emitted ${emit.id} → ${emit.file}\n`);
  }

  process.stdout.write(`${JSON.stringify(res.event)}\n`);
  process.exit(0);
}

function runVerify(args) {
  const configPath = args.config || DEFAULT_CONFIG_PATH;
  const config = loadConfigOrExit(configPath);
  const models = config.models || {};
  const stalenessDays = config.rubric && config.rubric.thresholds && config.rubric.thresholds.staleness_days;
  if (typeof stalenessDays !== "number") {
    process.stderr.write("error: rubric.thresholds.staleness_days missing/invalid in config\n");
    process.exit(2);
  }
  const nowISO = args.now || new Date().toISOString().slice(0, 10);
  if (Number.isNaN(new Date(nowISO).getTime())) {
    process.stderr.write(`error: --now "${nowISO}" is not a parseable date\n`);
    process.exit(2);
  }

  const findings = [];
  const staleFindings = checkStaleness(models, nowISO, stalenessDays);
  findings.push(...staleFindings);
  const staleAliases = new Set(staleFindings.map((f) => f.ref));

  let sourceMap = null;
  let confirmed = new Set();
  if (args.source) {
    const raw = readFileOrExit(args.source, "source");
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      process.stderr.write(`error: source is not valid JSON (${args.source}): ${err.message}\n`);
      process.exit(2);
    }
    sourceMap = normalizeSource(parsed);
    const res = checkSourceVerification(models, sourceMap);
    findings.push(...res.findings);
    confirmed = res.confirmed;
  } else {
    findings.push(...checkRecordedSources(models));
  }

  // Usage → catalog. Every other check walks catalog → world and is therefore
  // blind to a model the catalog omits; --current-model overrides the declaration.
  const declared = args.currentModels && args.currentModels.length
    ? args.currentModels.map((id) => ({ model_id: id, declared: null }))
    : normalizeCurrentModels(config.current_models);
  findings.push(...checkCurrentModels(models, declared));

  findings.push(...checkAgentPins(args.agentsDir || DEFAULT_AGENTS_DIR, models));

  findings.push(...checkRoutingLimitations(config));

  if (args.write) {
    process.stderr.write("error: verify --write requires a signed exact-head kernel amendment; verification is read-only.\n");
    process.exit(2);
  }


  for (const f of findings) process.stdout.write(`${JSON.stringify(f)}\n`);
  const blocking = findings.some((f) => f.severity === "WARN" || f.severity === "CRITICAL");
  process.exit(blocking ? 1 : 0);
}

function runTune(args) {
  const configPath = args.config || DEFAULT_CONFIG_PATH;
  const config = loadConfigOrExit(configPath);
  const ledgerPath = args.ledger || DEFAULT_LEDGER_PATH;
  const records = readLedger(ledgerPath);

  if (args.apply) {
    process.stderr.write("error: tune --apply is disabled; --approved-by owner is not authenticated authority. Retain the proposal and use a signed exact-head kernel amendment.\n");
    process.exit(2);

  }

  let result;
  try { result = computeTune(records, config, args.trialDir); }
  catch (error) { process.stderr.write(`error: ${error.message}\n`); process.exit(2); }
  if (args.json) {
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } else {
    process.stdout.write(`${formatTuneReport(result)}\n`);
  }
  process.exit(0);
}

const USAGE = "usage: allocate.cjs <config-check|score|outcome|verify|tune> [--config <path>] " +
  "[score: (--story <id> | --task \"<text>\") [--scope X] [--category Y] [--novel] [--spec f] [--record]] " +
  "[outcome: --allocation-id <id> --verified true|false [--retries N] [--escalated-to alias] [--output-tokens N] [--cost-usd X] [--events-dir <dir>]] " +
  "[verify: [--agents-dir <dir>] [--source <file>] [--current-model <id>]... [--now <ISO>] [--write]] " +
  "[tune: [--log <allocations.jsonl>] [--trial-dir <dir>] [--json]]";

/** `open` — list unclosed allocations. Exits 1 when any exist, so it can gate. */
function runOpen(args) {
  const ledgerPath = args.ledger || DEFAULT_LEDGER_PATH;
  const sessionId = args.session === true ? process.env.CLAUDE_CODE_SESSION_ID || null : args.session || null;
  const open = openAllocations(ledgerPath, { sessionId: sessionId || null });
  const plannedUsd = open.reduce((a, r) => a + ((r.expected && r.expected.cost_usd) || 0), 0);

  if (args.json) {
    process.stdout.write(
      `${JSON.stringify({
        open: open.length,
        planned_cost_usd: Number(plannedUsd.toFixed(2)),
        scope: sessionId ? `session:${sessionId}` : "all",
        allocations: open.map((r) => ({
          allocation_id: r.allocation_id,
          ts: r.ts,
          session_id: r.session_id ?? null,
          task: r.task,
          model: r.selected && r.selected.model,
        })),
      })}\n`
    );
  } else if (open.length === 0) {
    process.stdout.write(`allocate open: none — every allocation has a terminal outcome record\n`);
  } else {
    for (const r of open) {
      process.stdout.write(
        `  ${r.allocation_id}  ${r.ts}  ${(r.selected && r.selected.model) || "?"}  ${String(r.task || "").slice(0, 60)}\n`
      );
    }
    process.stderr.write(
      `\nallocate open: ${open.length} unclosed allocation(s), $${plannedUsd.toFixed(2)} planned. ` +
        `An absent outcome is an open loop, never a success (FR-004). ` +
        `Close with: allocate.cjs outcome --allocation-id <id> --verified true|false\n`
    );
  }
  process.exit(open.length > 0 ? 1 : 0);
}

/** `reconcile` — convert silently-absent outcomes into explicitly-unresolved ones. */
function runReconcile(args) {
  const ledgerPath = args.ledger || DEFAULT_LEDGER_PATH;
  if (!args.reason || args.reason === true) {
    process.stderr.write(
      "error: --reason is required. Reconciling without stating why converts one silent gap into another.\n"
    );
    process.exit(2);
  }
  const sessionId = args.session === true ? process.env.CLAUDE_CODE_SESSION_ID || null : args.session || null;
  const res = reconcileOpen(ledgerPath, {
    before: args.before && args.before !== true ? args.before : null,
    reason: args.reason,
    sessionId: sessionId || null,
    dryRun: Boolean(args.dryRun),
  });
  if (args.json) {
    process.stdout.write(`${JSON.stringify({ reconciled: res.reconciled, would: res.would })}\n`);
  } else if (args.dryRun) {
    process.stdout.write(`allocate reconcile: would mark ${res.would} allocation(s) unresolved (dry run)\n`);
  } else {
    process.stdout.write(
      `allocate reconcile: ${res.reconciled} allocation(s) recorded as UNRESOLVED (verified: null) — ` +
        `an honest unknown, not an invented result\n`
    );
  }
  process.exit(0);
}

function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.missingValue) {
    process.stderr.write(`error: ${args.missingValue.join(", ")} requires a value\n`);
    process.exit(2);
  }

  if (args.invalidValue) {
    process.stderr.write(`error: ${args.invalidValue.join(", ")}\n`);
    process.exit(2);
  }

  if (!args.subcommand) {
    process.stdout.write(`${USAGE}\n`);
    process.exit(2);
  }
  if (args.subcommand === "-h" || args.subcommand === "--help") {
    process.stdout.write(`${USAGE}\n`);
    process.exit(0);
  }

  if (args.subcommand === "config-check") {
    runConfigCheck(args.config);
    return;
  }
  if (args.subcommand === "score") {
    runScore(args);
    return;
  }
  if (args.subcommand === "outcome") {
    runOutcome(args);
    return;
  }
  if (args.subcommand === "verify") {
    runVerify(args);
    return;
  }
  if (args.subcommand === "tune") {
    runTune(args);
    return;
  }
  if (args.subcommand === "open") {
    runOpen(args);
    return;
  }
  if (args.subcommand === "reconcile") {
    runReconcile(args);
    return;
  }

  process.stderr.write(`error: unknown subcommand "${args.subcommand}"\n`);
  process.exit(2);
}

module.exports = {
  validateModels,
  validateRubric,
  validateCategoryOverrides,
  validateConfig,
  checkRoutingLimitations,
  parseStoryBlock,
  computeSFromStory,
  computeSFromTask,
  computeD,
  assertKnownScope,
  assertKnownCategory,
  matchCategory,
  resolveCategory,
  computeK,
  resolveRoute,
  escalationFallbacks,
  expectedCost,
  score,
  confidenceFromCell,
  cellStats,
  recordAllocation,
  recordOutcome,
  openAllocations,
  reconcileOpen,
  buildCalibrationEvent,
  emitCalibrationForOutcome,
  checkStaleness,
  normalizeSource,
  checkSourceVerification,
  checkRecordedSources,
  normalizeCurrentModels,
  checkCurrentModels,
  extractFrontmatterModel,
  checkAgentPins,
  readLedger,
  joinOutcomes,
  computeCells,
  computeProposals,
  computeTune,
  applyProposal,
};

if (require.main === module) main();
