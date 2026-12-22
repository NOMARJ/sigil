#!/usr/bin/env node
/**
 * kitt-run.cjs — KITT run-state engine (F-067 US-001, EP-020).
 *
 * Owns the on-disk state of a /kitt run: run manifest, NDO-shaped ledger,
 * checkpoint briefs, park/resume, and the Fable model-floor check.
 * Design: docs/plans/2026-07-14-kitt-autonomous-sdlc-design.md
 *
 * Record shapes follow NDO entity property names and cite ndo_source paths
 * (standards/intelligence-platform/ontology/entities/) so the F-066
 * conformance checker can validate them mechanically.
 *
 * Exit codes: 0 success · 1 blocked/below-floor · 2 usage or validation error.
 * Output: single-line JSON on stdout; errors on stderr.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");

const REPO_ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const DEFAULT_BASE = path.join(".nomark", "kitt");
const DEFAULT_CATALOG = path.join(".nomark", "config", "model-allocation.json");

const DEFAULT_ALLOCATIONS_LEDGER = path.join(".nomark", "metrics", "allocations.jsonl");
const DEFAULT_COSTS_LEDGER = path.join(".nomark", "metrics", "costs.jsonl");

const SCOPES = ["project", "epic"];
const PARK_STATUSES = ["PARKED", "TRUST-BLOCKED", "AWAITING-SHIP-APPROVAL"];
const COMPLETE_STATUS = "COMPLETE";
const PROXY_TIERS = ["board", "adversary", "empathy", "owner"];

const LEDGER_TYPES = {
  phase_transition: { required: ["execution_id", "phase", "status"] },
  proxy_decision: { required: ["decision_id", "tier", "verdict", "defaulted"] },
  escalation: { required: ["decision_id", "question"] },
  outcome: { required: ["outcome_id", "status", "expected_outcome", "observed_outcome"] },
  // A phase the scale router (kitt-scale.cjs) determined this run does not need.
  // Right-sizing is only a governance instrument if the skip is auditable: a
  // skip you can read is a decision, a skip you cannot is a breach.
  phase_skip: { required: ["execution_id", "phase", "level"] },
  // Reality diverged from the plan. Sits between a retry and a PARK so that
  // "the plan was wrong" has a response cheaper than abandoning the run.
  course_correction: { required: ["correction_id", "phase", "divergence", "disposition"] },
  // The owner's own answer to one card of a decision page. It is a statement of
  // authority, not a prediction, so it carries no confidence.
  owner_answer: { required: ["decision_id", "card_id", "review_sha", "source"] },
};

const PHASES = ["brainstorm", "think", "design", "plan", "build", "uat", "ship"];
const SHIP_PAGE_MAX_DECISION_CARDS = 7;

const CORRECTION_DISPOSITIONS = ["replan-remaining", "rescope", "escalate"];

// One course correction per phase. A second divergence in the same phase is
// exactly the loop CHARTER "escalate before looping" says to stop, not iterate.
const MAX_CORRECTIONS_PER_PHASE = 1;

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) {
        args[key] = true;
      } else {
        args[key] = next;
        i += 1;
      }
    } else {
      args._.push(a);
    }
  }
  return args;
}

function fail(code, message) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}

function slugify(text) {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
}

function runDir(base, runId) {
  return path.join(base, runId);
}

function requireRun(base, runId) {
  const dir = runDir(base, runId);
  if (!fs.existsSync(path.join(dir, "run-manifest.json"))) {
    fail(2, `unknown run: ${runId} (no run-manifest.json under ${dir})`);
  }
  return dir;
}

// ── init ─────────────────────────────────────────────────────────

function createRun(opts) {
  const { goal, scope, base, now, ungated, budgetUsd, runId } = opts;
  const created = now || new Date().toISOString();
  const id = runId || `kitt-${created.slice(0, 10).replace(/-/g, "")}-${slugify(goal)}`;
  const dir = runDir(base, id);
  if (fs.existsSync(dir)) {
    throw new Error(`run already exists: ${dir}`);
  }
  const manifest = {
    run_id: id,
    goal,
    scope,
    mode: ungated ? "ungated" : "gated",
    budget_usd: budgetUsd === undefined ? null : Number(budgetUsd),
    timeout_minutes: 30,
    confidence_floor: 0.6,
    created_at: created,
    status: "ACTIVE",
    phase: "brainstorm",
    ndo_source: "standards/intelligence-platform/ontology/entities/composite-decision.md",
  };
  fs.mkdirSync(path.join(dir, "checkpoints"), { recursive: true });
  fs.writeFileSync(path.join(dir, "run-manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

// ── ledger ───────────────────────────────────────────────────────

function validateLedgerRecord(type, record, repoRoot) {
  const errors = [];
  const spec = LEDGER_TYPES[type];
  if (!spec) {
    return [`unknown ledger type: ${type} (expected ${Object.keys(LEDGER_TYPES).join("|")})`];
  }
  if (typeof record.explanation !== "string" || record.explanation.trim() === "") {
    errors.push("explanation: required non-empty string (NDO Law 02)");
  }
  if (!Array.isArray(record.evidence_ids)) {
    errors.push("evidence_ids: required array (NDO Law 03)");
  }
  if (type === "owner_answer") {
    if (record.confidence !== undefined && record.confidence !== null) errors.push("confidence: an owner answer is not a prediction and carries none");
    if (record.source !== undefined && record.source !== "owner_paste") errors.push("source: must be owner_paste");
    if (record.choice !== null && record.choice !== undefined && !["approve", "no"].includes(record.choice)) errors.push("choice: must be approve, no or null");
  } else if (typeof record.confidence !== "number" || record.confidence < 0 || record.confidence > 1) {
    errors.push("confidence: required number in [0,1]");
  }
  if (typeof record.ndo_source !== "string" || record.ndo_source.trim() === "") {
    errors.push("ndo_source: required non-empty string");
  } else if (!fs.existsSync(path.resolve(repoRoot, record.ndo_source))) {
    errors.push(`ndo_source: path does not exist: ${record.ndo_source}`);
  }
  for (const field of spec.required) {
    if (record[field] === undefined || record[field] === null || record[field] === "") {
      errors.push(`${field}: required for type ${type}`);
    }
  }
  if (type === "proxy_decision" && record.tier !== undefined && !PROXY_TIERS.includes(record.tier)) {
    errors.push(`tier: must be one of ${PROXY_TIERS.join("|")}`);
  }
  if (type === "phase_skip" && record.level !== undefined) {
    const lvl = Number(record.level);
    if (!Number.isInteger(lvl) || lvl < 0 || lvl > 4) errors.push("level: must be an integer 0-4 (kitt-scale.cjs)");
  }
  if (type === "course_correction" && record.disposition !== undefined && !CORRECTION_DISPOSITIONS.includes(record.disposition)) {
    errors.push(`disposition: must be one of ${CORRECTION_DISPOSITIONS.join("|")}`);
  }
  return errors;
}

/**
 * Course corrections already recorded for a phase. Read from disk rather than
 * held in memory: the bound has to survive a relay to a successor session, and
 * state in a transcript does not.
 */
function countCorrections(dir, phase) {
  const p = path.join(dir, "ledger.jsonl");
  if (!fs.existsSync(p)) return 0;
  return fs
    .readFileSync(p, "utf8")
    .split(/\r?\n/)
    .filter(Boolean)
    .reduce((n, line) => {
      try {
        const rec = JSON.parse(line);
        return rec.type === "course_correction" && rec.phase === phase ? n + 1 : n;
      } catch {
        return n;
      }
    }, 0);
}

function appendLedger(dir, type, record, now) {
  const entry = { ts: now || new Date().toISOString(), type, ...record };
  fs.appendFileSync(path.join(dir, "ledger.jsonl"), `${JSON.stringify(entry)}\n`);
  return entry;
}

// ── park / resume ────────────────────────────────────────────────

function park(dir, status, phase, extra, now) {
  const state = {
    status,
    phase,
    parked_at: now || new Date().toISOString(),
    last_valid_artifacts: {},
    outstanding_proxy_decisions: [],
    cost_usd: null,
    ...extra,
  };
  fs.writeFileSync(path.join(dir, "run-state.json"), `${JSON.stringify(state, null, 2)}\n`);
  return state;
}

function resume(dir, cwd) {
  const statePath = path.join(dir, "run-state.json");
  if (!fs.existsSync(statePath)) {
    throw new Error(`no run-state.json — run was never parked: ${statePath}`);
  }
  const state = JSON.parse(fs.readFileSync(statePath, "utf8"));
  const missing = Object.entries(state.last_valid_artifacts || {}).filter(
    ([, artifact]) => !fs.existsSync(path.resolve(cwd, artifact))
  );
  return { state, missing };
}

function readState(dir) {
  const statePath = path.join(dir, "run-state.json");
  return fs.existsSync(statePath) ? JSON.parse(fs.readFileSync(statePath, "utf8")) : null;
}

/**
 * The newest record that settles the ship gate, or null when the newest one
 * refuses it or sends a decision back. A pasted ship card, a plain-text reply ledgered as outcome
 * ship-approval, or, on an ungated run only, the owner's pre-authorization.
 */
function shipApproval(records, manifest) {
  for (let i = records.length - 1; i >= 0; i -= 1) {
    const r = records[i];
    if (r.type === "owner_answer" && r.card_id !== "ship" && r.choice === "no") return null;
    if (r.type === "owner_answer" && r.card_id === "ship") {
      const sentBack = records.some((o) => o.type === "owner_answer" && o.review_sha === r.review_sha && o.choice === "no");
      return r.choice === "approve" && !sentBack ? r : null;
    }
    if (r.type === "outcome" && r.outcome_id === "ship-approval") return r.status === "approved" ? r : null;
    if (manifest.mode === "ungated" && r.type === "proxy_decision" && r.tier === "owner" && r.verdict === "pre-authorized") return r;
  }
  return null;
}

/** Close a run whose ledger holds both a ship approval and a done ship phase. */
function complete(dir, now) {
  const records = readLedger(dir);
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, "run-manifest.json"), "utf8"));
  const reasons = [];
  const approval = shipApproval(records, manifest);
  if (!approval) reasons.push("no standing ship approval in the ledger");
  const lastShip = records.filter((r) => r.type === "phase_transition" && r.phase === "ship").pop();
  if (lastShip?.status !== "DONE") {
    reasons.push("the latest ship phase_transition is not DONE");
  }
  if (reasons.length > 0) throw new Error(reasons.join("; "));
  const state = {
    status: COMPLETE_STATUS,
    phase: "ship",
    completed_at: now || new Date().toISOString(),
    approval: { type: approval.type, ts: approval.ts },
    cost_usd: readState(dir)?.cost_usd ?? null,
  };
  fs.writeFileSync(path.join(dir, "run-state.json"), `${JSON.stringify(state, null, 2)}\n`);
  return state;
}

// ── decision pages ───────────────────────────────────────────────

function readLedger(dir) {
  const p = path.join(dir, "ledger.jsonl");
  if (!fs.existsSync(p)) return [];
  return fs
    .readFileSync(p, "utf8")
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line, i) => {
      try {
        return JSON.parse(line);
      } catch {
        throw new Error(`ledger.jsonl line ${i + 1} is not JSON; refusing to build a page from a damaged ledger`);
      }
    });
}

function clip(text, max) {
  const t = String(text).replace(/\s+/g, " ").trim();
  return t.length <= max ? t : `${t.slice(0, max - 1).trimEnd()}…`;
}

function phaseStates(records) {
  const state = Object.fromEntries(PHASES.map((p) => [p, "pending"]));
  for (const r of records) {
    if (!PHASES.includes(r.phase)) continue;
    if (r.type === "phase_skip") state[r.phase] = "skipped";
    if (r.type === "phase_transition") state[r.phase] = r.status === "DONE" ? "done" : "pending";
  }
  state.ship = "gate";
  return state;
}

function phaseDiagram(states) {
  const w = 52;
  const style = {
    done: ['fill="#fff" stroke="#14254a"', "#14254a"],
    skipped: ['fill="#f6f7fa" stroke="#c4c9d6" stroke-dasharray="3 3"', "#8a93a8"],
    pending: ['fill="#fff" stroke="#c4c9d6"', "#8a93a8"],
    gate: ['fill="#fff1eb" stroke="#fb6f45" stroke-width="2"', "#14254a"],
  };
  const parts = PHASES.map((p, i) => {
    const x = 4 + i * (w + 4);
    const [box, ink] = style[states[p]];
    const mark = { done: "done", skipped: "skipped", pending: "not run", gate: "you" }[states[p]];
    return `<rect x="${x}" y="20" width="${w}" height="44" rx="8" ${box}/>` +
      `<text x="${x + w / 2}" y="40" text-anchor="middle" font-size="9" font-weight="700" fill="${ink}">${p}</text>` +
      `<text x="${x + w / 2}" y="55" text-anchor="middle" font-size="9" fill="${ink}">${mark}</text>`;
  });
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 84" font-family="-apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif">` +
    `<text x="4" y="12" font-size="10" fill="#5a6684">Run phases, from the ledger</text>${parts.join("")}</svg>`;
}

function isOwnerDecision(r) {
  return r.type === "owner_answer" && Boolean(r.choice || r.answer);
}

/**
 * The ship gate as a decision page, built only from the run ledger: nothing on
 * the page comes from the orchestrator's memory. Below-floor defaults come
 * first because they are the decisions the confidence floor exists to catch.
 */
function buildShipReview(dir, manifest) {
  const records = readLedger(dir);
  const answered = new Set(records.filter(isOwnerDecision).map((r) => r.decision_id));
  const defaulted = records
    .map((r, i) => ({ r, i }))
    .filter(({ r }) => r.type === "proxy_decision" && r.defaulted === true && !answered.has(r.decision_id))
    .sort((a, b) => Number(b.r.below_floor === true) - Number(a.r.below_floor === true) || a.i - b.i)
    .map(({ r }) => r);
  const shown = defaulted.slice(0, SHIP_PAGE_MAX_DECISION_CARDS);
  const hidden = defaulted.length - shown.length;
  const cards = shown.map((r, i) => {
    const card = {
      id: `d${i + 1}`,
      headline: clip(r.headline || `Keep: ${r.explanation}`, 70),
      detail: [
        clip(`${r.tier[0].toUpperCase()}${r.tier.slice(1)} said: ${r.verdict}`, 90),
        clip(`Made without you${r.below_floor === true ? ", below the confidence floor" : ""}. Not this sends it back.`, 90),
      ],
      decision_id: r.decision_id,
      recommended: "approve",
      confidence: r.confidence,
    };
    if (r.risk_level) card.risk = r.risk_level;
    if (r.reversibility) card.reversibility = r.reversibility;
    return card;
  });
  const shipDetail = [clip(`${defaulted.length} decision${defaulted.length === 1 ? " was" : "s were"} made without you; ${shown.length} shown above.`, 90)];
  if (hidden > 0) shipDetail.push(clip(`${hidden} more are only in checkpoints/ship.md. Read it before approving.`, 90));
  cards.push({
    id: "ship",
    headline: "Ship this run",
    detail: shipDetail,
    decision_id: `ship:${manifest.run_id}`,
    if_no_answer: "nothing ships; the run stays parked",
  });
  return {
    slug: `ship-${slugify(manifest.run_id)}`.slice(0, 64).replace(/-+$/, ""),
    title: "Ready to ship?",
    summary: clip(manifest.goal, 140),
    diagram: phaseDiagram(phaseStates(records)),
    cards,
  };
}

function currentPhaseStates(records, phase) {
  const states = { ...phaseStates(records), ship: "pending" };
  const current = PHASES.includes(phase) ? phase : PHASES.find((p) => states[p] === "pending");
  if (current) states[current] = "gate";
  return states;
}

/**
 * Escalations still waiting on the owner as one decision page. An escalation
 * drops out once the owner answered it or its timeout let the board verdict
 * stand (a defaulted proxy_decision); defaulted ones surface again at ship.
 */
function buildEscalationReview(dir, manifest) {
  const records = readLedger(dir);
  const closed = new Set(
    records
      .filter((r) => isOwnerDecision(r) || (r.type === "proxy_decision" && r.defaulted === true))
      .map((r) => r.decision_id)
  );
  const open = [...new Map(records.filter((r) => r.type === "escalation" && !closed.has(r.decision_id)).map((r) => [r.decision_id, r])).values()];
  if (open.length === 0) throw new Error("no open escalations in the ledger");
  if (open.length > 8) throw new Error(`${open.length} open escalations; a page holds 8. Answer or default some first`);
  const minutes = manifest.timeout_minutes;
  const cards = open.map((r, i) => {
    const card = {
      id: `e${i + 1}`,
      headline: clip(r.headline || r.question, 70),
      detail: [clip(r.verdict ? `Board would: ${r.verdict}` : `${r.decision_id}: no board verdict recorded`, 90)],
      decision_id: r.decision_id,
      if_no_answer: clip(`after ${minutes} min the board's verdict stands`, 90),
    };
    if (r.reason) card.detail.push(clip(`Asking because ${r.reason}`, 90));
    if (r.verdict) card.recommended = "approve";
    if (r.verdict && typeof r.confidence === "number") card.confidence = r.confidence;
    if (r.risk_level) card.risk = r.risk_level;
    if (r.reversibility) card.reversibility = r.reversibility;
    return card;
  });
  const key = require("node:crypto").createHash("sha256").update(open.map((r) => r.decision_id).join("\n")).digest("hex").slice(0, 8);
  return {
    slug: `esc-${key}-${slugify(manifest.run_id)}`.slice(0, 64).replace(/-+$/, ""),
    title: open.length === 1 ? "One call needs you" : `${open.length} calls need you`,
    summary: clip(manifest.goal, 140),
    diagram: phaseDiagram(currentPhaseStates(records, open[0].phase)),
    cards,
  };
}

/**
 * Ledger the owner's pasted answers, one owner_answer record per answered card,
 * and say whether they authorise shipping: the ship card approved and no
 * defaulted decision sent back.
 */
function recordAnswers(dir, reviewPath, pasteText, now) {
  const dp = require("./decision-page.cjs");
  const review = dp.readReview(reviewPath);
  const parsed = dp.parseAnswers(pasteText, review);
  const already = readLedger(dir).filter((r) => r.type === "owner_answer" && r.review_sha === parsed.review_sha);
  if (already.length > 0) {
    throw new dp.PageError(`answers for this page (review_sha ${parsed.review_sha}) are already in the ledger; build a new page to ask again`);
  }
  const recorded = parsed.answers.map((a) =>
    appendLedger(dir, "owner_answer", {
      decision_id: a.decision_id || `${review.slug}:${a.id}`,
      card_id: a.id,
      choice: a.choice,
      answer: a.answer,
      note: a.note,
      review_sha: parsed.review_sha,
      source: "owner_paste",
      explanation: `Owner answer on decision page ${review.slug}`,
      evidence_ids: [reviewPath],
      ndo_source: "standards/intelligence-platform/ontology/entities/authorization.md",
    }, now)
  );
  const choice = (id) => parsed.answers.find((a) => a.id === id)?.choice ?? null;
  const shipCard = review.cards.some((c) => c.id === "ship");
  const sentBack = parsed.answers.filter((a) => a.id !== "ship" && a.choice === "no").map((a) => a.id);
  return {
    recorded: recorded.length,
    unanswered: parsed.unanswered,
    sent_back: sentBack,
    notes: parsed.notes,
    ship_approved: shipCard ? choice("ship") === "approve" && sentBack.length === 0 : null,
  };
}

// ── floor-check ──────────────────────────────────────────────────

function floorCheck(modelArg, catalogPath) {
  const catalog = JSON.parse(fs.readFileSync(catalogPath, "utf8"));
  const models = catalog.models || {};
  const floorEntry = models.fable;
  if (!floorEntry) {
    throw new Error(`catalog has no 'fable' entry: ${catalogPath}`);
  }
  const match = Object.entries(models).find(
    ([alias, m]) => alias === modelArg || m.model_id === modelArg
  );
  if (!match) {
    return { ok: false, model: modelArg, reason: "not in catalog — model IDs are infrastructure references, never guessed" };
  }
  const [alias, entry] = match;
  const ok = entry.tier >= floorEntry.tier;
  return {
    ok,
    model: alias,
    model_id: entry.model_id,
    tier: entry.tier,
    floor: floorEntry.tier,
    reason: ok ? "at or above Fable floor" : `tier ${entry.tier} below Fable floor ${floorEntry.tier}`,
  };
}

// ── cost tracking ────────────────────────────────────────────────

const ALLOCATION_ID_RE = /\balloc-\d+-[a-z0-9]+\b/g;

// Allocation IDs the run's own artifacts cite — provenance-based attribution.
// The shared allocations ledger carries no run_id on legacy records, so an
// allocation belongs to a run when the run's directory records its ID.
function scanRunDirForAllocationIds(dir) {
  const ids = new Set();
  const stack = [dir];
  while (stack.length > 0) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile() && entry.name !== "costs.jsonl") {
        // costs.jsonl holds this command's own snapshots — never a source of IDs.
        let text;
        try {
          text = fs.readFileSync(full, "utf8");
        } catch {
          continue;
        }
        const matches = text.match(ALLOCATION_ID_RE);
        if (matches) for (const m of matches) ids.add(m);
      }
    }
  }
  return ids;
}

// The set of allocation IDs attributed to a run, from three provenance signals:
//   1. an explicit run_id field on the selection record (forward path);
//   2. the run id quoted in the record's task text;
//   3. the run's own artifacts citing the allocation ID.
function collectRunAllocationIds(dir, runId, records) {
  const ids = new Set();
  for (const r of records) {
    if (!r.allocation_id || r.type === "outcome") continue;
    if (r.run_id === runId || (r.task && String(r.task).includes(runId))) {
      ids.add(r.allocation_id);
    }
  }
  for (const id of scanRunDirForAllocationIds(dir)) ids.add(id);
  return ids;
}

function computeRunCost(dir, allocationsLedgerPath) {
  const manifestPath = path.join(dir, "run-manifest.json");
  // A missing input yields an explicit UNKNOWN, never a silent zero — a cost of
  // $0 and "input missing" are different facts and a budget check must not pass
  // on the latter (ASMT-HRN-009).
  if (!fs.existsSync(manifestPath)) return { total_usd: 0, allocations: 0, uncosted: 0, input_missing: true };
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const runId = manifest.run_id;

  if (!fs.existsSync(allocationsLedgerPath)) return { total_usd: 0, allocations: 0, uncosted: 0, input_missing: true };
  const lines = fs.readFileSync(allocationsLedgerPath, "utf8").split(/\r?\n/).filter(Boolean);
  const records = lines.map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);

  const outcomes = new Map();
  const selections = new Map();
  for (const r of records) {
    if (!r.allocation_id) continue;
    if (r.type === "outcome") outcomes.set(r.allocation_id, r);
    else selections.set(r.allocation_id, r);
  }

  let total = 0;
  let costed = 0;
  let uncosted = 0;
  for (const id of collectRunAllocationIds(dir, runId, records)) {
    // Only attribute IDs the allocations ledger actually knows about.
    if (!outcomes.has(id) && !selections.has(id)) continue;
    const outcome = outcomes.get(id);
    if (outcome && outcome.actual && typeof outcome.actual.cost_usd === "number") {
      total += outcome.actual.cost_usd;
      costed += 1;
    } else {
      const alloc = selections.get(id);
      if (alloc && alloc.expected && typeof alloc.expected.cost_usd === "number") {
        total += alloc.expected.cost_usd;
      }
      uncosted += 1;
    }
  }
  return { total_usd: Math.round(total * 100) / 100, allocations: costed + uncosted, uncosted, input_missing: false };
}

function budgetCheck(dir, budgetUsd, allocationsLedgerPath) {
  const cost = computeRunCost(dir, allocationsLedgerPath);
  const exceeded = budgetUsd !== null && cost.total_usd > budgetUsd;
  return { ...cost, budget_usd: budgetUsd, exceeded };
}

function writeCostSnapshot(dir, costData, now) {
  const costsPath = path.join(dir, "costs.jsonl");
  const entry = { ts: now || new Date().toISOString(), ...costData };
  fs.appendFileSync(costsPath, `${JSON.stringify(entry)}\n`);
  return entry;
}

// ── CLI ──────────────────────────────────────────────────────────

function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);
  const base = args.base || DEFAULT_BASE;

  switch (cmd) {
    case "init": {
      if (!args.goal || typeof args.goal !== "string") fail(2, "usage: init --goal <text> --scope project|epic [--ungated] [--budget-usd N] [--base dir] [--now ISO]");
      if (!SCOPES.includes(args.scope)) fail(2, `scope: must be ${SCOPES.join("|")}`);
      try {
        const manifest = createRun({
          goal: args.goal,
          scope: args.scope,
          base,
          now: args.now,
          ungated: Boolean(args.ungated),
          budgetUsd: args["budget-usd"],
          runId: args["run-id"],
        });
        process.stdout.write(`${JSON.stringify({ run_id: manifest.run_id, path: runDir(base, manifest.run_id) })}\n`);
      } catch (err) {
        fail(2, err.message);
      }
      break;
    }

    case "ledger": {
      if (!args.run || !args.type || !args.json) fail(2, "usage: ledger --run <id> --type <t> --json '<record>' [--base dir] [--now ISO]");
      const dir = requireRun(base, args.run);
      let record;
      try {
        record = JSON.parse(args.json);
      } catch (err) {
        fail(2, `--json is not valid JSON: ${err.message}`);
      }
      const errors = validateLedgerRecord(args.type, record, REPO_ROOT);
      if (errors.length > 0) fail(2, `invalid ${args.type} record:\n  ${errors.join("\n  ")}`);
      // The correction bound is a refusal (exit 1), not a validation error: the
      // record is well-formed, the run has simply exhausted its licence to
      // re-plan this phase and must escalate or PARK instead.
      if (args.type === "course_correction") {
        const already = countCorrections(dir, record.phase);
        if (already >= MAX_CORRECTIONS_PER_PHASE) {
          fail(
            1,
            `REFUSED: phase '${record.phase}' already has ${already} course correction(s) (limit ${MAX_CORRECTIONS_PER_PHASE}). ` +
              `A second divergence in the same phase is the loop CHARTER tells you to escalate, not iterate — PARK or escalate to the owner.`
          );
        }
      }
      const entry = appendLedger(dir, args.type, record, args.now);
      process.stdout.write(`${JSON.stringify({ appended: true, ts: entry.ts, type: entry.type })}\n`);
      break;
    }

    case "checkpoint": {
      if (!args.run || !args.phase || (!args.content && !args.file)) fail(2, "usage: checkpoint --run <id> --phase <p> (--content <md> | --file <path>) [--base dir]");
      const dir = requireRun(base, args.run);
      const content = args.file ? fs.readFileSync(args.file, "utf8") : args.content;
      const out = path.join(dir, "checkpoints", `${args.phase}.md`);
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, `${content}\n`);
      process.stdout.write(`${JSON.stringify({ checkpoint: out })}\n`);
      break;
    }

    case "park": {
      if (!args.run || !args.status || !args.phase) fail(2, "usage: park --run <id> --status <s> --phase <p> [--json '<state>'] [--base dir] [--now ISO]");
      if (!PARK_STATUSES.includes(args.status)) fail(2, `status: must be ${PARK_STATUSES.join("|")}`);
      const dir = requireRun(base, args.run);
      if (readState(dir)?.status === COMPLETE_STATUS) fail(1, `REFUSED: run ${args.run} is COMPLETE; it cannot be parked again`);
      let extra = {};
      if (args.json) {
        try {
          extra = JSON.parse(args.json);
        } catch (err) {
          fail(2, `--json is not valid JSON: ${err.message}`);
        }
      }
      const state = park(dir, args.status, args.phase, extra, args.now);
      process.stdout.write(`${JSON.stringify({ parked: true, status: state.status, phase: state.phase })}\n`);
      break;
    }

    case "resume": {
      if (!args.run) fail(2, "usage: resume --run <id> [--base dir]");
      const dir = requireRun(base, args.run);
      let result;
      try {
        result = resume(dir, process.cwd());
      } catch (err) {
        fail(2, err.message);
      }
      if (result.state.status === COMPLETE_STATUS) fail(1, `REFUSED: run ${args.run} is COMPLETE; there is nothing to resume`);
      if (result.missing.length > 0) {
        fail(1, `BLOCKED: last valid artifact missing — refusing to resume:\n  ${result.missing.map(([phase, artifact]) => `${phase}: ${artifact}`).join("\n  ")}`);
      }
      process.stdout.write(`${JSON.stringify({ resume_phase: result.state.phase, status: result.state.status, parked_at: result.state.parked_at })}\n`);
      break;
    }

    case "floor-check": {
      const model = args.model || process.env.KITT_MODEL;
      if (!model) fail(2, "usage: floor-check --model <alias-or-model-id> [--config path] (or set KITT_MODEL)");
      const catalogPath = path.resolve(REPO_ROOT, args.config || DEFAULT_CATALOG);
      let verdict;
      try {
        verdict = floorCheck(model, catalogPath);
      } catch (err) {
        fail(2, err.message);
      }
      process.stdout.write(`${JSON.stringify(verdict)}\n`);
      if (!verdict.ok) {
        process.stderr.write(`KITT requires a Fable-class orchestrator; ${model}: ${verdict.reason}\n`);
        process.exit(1);
      }
      break;
    }

    case "cost": {
      if (!args.run) fail(2, "usage: cost --run <id> [--base dir] [--allocations-ledger path]");
      const dir = requireRun(base, args.run);
      const allocLedger = args["allocations-ledger"] || DEFAULT_ALLOCATIONS_LEDGER;
      const manifestPath = path.join(dir, "run-manifest.json");
      const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      const result = budgetCheck(dir, manifest.budget_usd, allocLedger);
      writeCostSnapshot(dir, result, args.now);
      process.stdout.write(`${JSON.stringify(result)}\n`);
      if (result.input_missing) {
        process.stderr.write(`COST INPUT MISSING: ${path.resolve(REPO_ROOT, allocLedger)} not found — cost is UNKNOWN, not $0; run should PARK\n`);
        process.exit(1);
      }
      if (result.exceeded) {
        process.stderr.write(`BUDGET EXCEEDED: $${result.total_usd} > $${result.budget_usd} — run should PARK\n`);
        process.exit(1);
      }
      break;
    }

    case "ship-page": {
      if (!args.run) fail(2, "usage: ship-page --run <id> [--base dir]");
      const dir = requireRun(base, args.run);
      const manifest = JSON.parse(fs.readFileSync(path.join(dir, "run-manifest.json"), "utf8"));
      const dp = require("./decision-page.cjs");
      let review;
      try {
        review = dp.validateReview(buildShipReview(dir, manifest));
      } catch (err) {
        fail(1, `ship page not built: ${err.message}`);
      }
      const reviewPath = path.join(dir, "checkpoints", "ship.review.json");
      const pagePath = path.join(dir, "checkpoints", "ship.html");
      fs.mkdirSync(path.dirname(reviewPath), { recursive: true });
      fs.writeFileSync(reviewPath, `${JSON.stringify(review, null, 2)}\n`);
      fs.writeFileSync(pagePath, dp.renderPage(review));
      process.stdout.write(`${JSON.stringify({ review: reviewPath, page: pagePath, review_sha: dp.reviewSha(review), cards: review.cards.length })}\n`);
      break;
    }

    case "escalation-page": {
      if (!args.run) fail(2, "usage: escalation-page --run <id> [--base dir]");
      const dir = requireRun(base, args.run);
      const manifest = JSON.parse(fs.readFileSync(path.join(dir, "run-manifest.json"), "utf8"));
      const dp = require("./decision-page.cjs");
      let review;
      try {
        review = dp.validateReview(buildEscalationReview(dir, manifest));
      } catch (err) {
        fail(1, `escalation page not built: ${err.message}`);
      }
      const stem = path.join(dir, "checkpoints", review.slug.split("-").slice(0, 2).join("-"));
      fs.mkdirSync(path.dirname(stem), { recursive: true });
      fs.writeFileSync(`${stem}.review.json`, `${JSON.stringify(review, null, 2)}\n`);
      fs.writeFileSync(`${stem}.html`, dp.renderPage(review));
      process.stdout.write(`${JSON.stringify({ review: `${stem}.review.json`, page: `${stem}.html`, review_sha: dp.reviewSha(review), cards: review.cards.length })}\n`);
      break;
    }

    case "answers": {
      if (!args.run || !args.paste) fail(2, "usage: answers --run <id> --paste <file> [--review <file>] [--base dir] [--now ISO]");
      const dir = requireRun(base, args.run);
      const reviewPath = args.review || path.join(dir, "checkpoints", "ship.review.json");
      let result;
      try {
        result = recordAnswers(dir, reviewPath, fs.readFileSync(args.paste, "utf8"), args.now);
      } catch (err) {
        fail(1, `REFUSED: ${err.message}`);
      }
      process.stdout.write(`${JSON.stringify(result)}\n`);
      break;
    }

    case "complete": {
      if (!args.run) fail(2, "usage: complete --run <id> [--base dir] [--now ISO]");
      const dir = requireRun(base, args.run);
      let state;
      try {
        state = complete(dir, args.now);
      } catch (err) {
        fail(1, `REFUSED: ${err.message}`);
      }
      process.stdout.write(`${JSON.stringify(state)}\n`);
      break;
    }

    default:
      fail(2, "usage: kitt-run.cjs <init|ledger|checkpoint|park|resume|complete|floor-check|cost|ship-page|escalation-page|answers> [args]");
  }
}

if (require.main === module) {
  main();
}

module.exports = { buildShipReview, buildEscalationReview, recordAnswers, complete, shipApproval, readLedger, phaseStates, createRun, validateLedgerRecord, appendLedger, countCorrections, park, resume, floorCheck, collectRunAllocationIds, computeRunCost, budgetCheck, writeCostSnapshot, LEDGER_TYPES, CORRECTION_DISPOSITIONS, MAX_CORRECTIONS_PER_PHASE };
