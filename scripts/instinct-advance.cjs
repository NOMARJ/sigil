#!/usr/bin/env node
"use strict";
/**
 * instinct-advance — the mechanical hop: proven -> instinct, and demotion (STORY-FW-006e).
 *
 * Where `instinct-endorse` is judgment, this is arithmetic. It reads the thresholds from
 * `.nomark/instincts/gates.json`, tallies the real application ledger, and moves a record
 * only when every declared condition holds. It invents nothing: no default threshold, no
 * assumed endorsement, no "close enough".
 *
 * ── Fail-closed, in the direction that matters ──────────────────────────────────────
 *
 * Every uncertainty resolves to NOT promoting. An unreadable gates.json, a record with no
 * parseable date, a missing `trust_agent_endorsed` — each blocks the advance and says why.
 * The asymmetry is deliberate: a record left at `proven` is merely suggested and can be
 * skipped, while a wrongly-promoted one is injected silently into every matching edit.
 * The costs of the two errors are not comparable, so the tie does not go to promotion.
 *
 * ── Demotion runs first ─────────────────────────────────────────────────────────────
 *
 * `gates.json` demotion_rules: a rollback resets the record to candidate and zeroes its
 * count. Evaluated BEFORE promotion so that a record which crossed the application
 * threshold and ALSO collected a rollback is demoted rather than promoted. Reading the
 * rules in the other order would let a single good streak outvote recorded harm.
 *
 * Usage:
 *   node scripts/instinct-advance.cjs              # dry-run: report every verdict
 *   node scripts/instinct-advance.cjs --apply
 *   node scripts/instinct-advance.cjs --json
 */

const fs = require("node:fs");
const path = require("node:path");

const applications = require("./instinct-applications.cjs");
const { splitRecord, setField } = require("./instinct-endorse.cjs");

let parseFrontmatter;
try {
  ({ parseFrontmatter } = require("./instinct-index-reconcile.cjs"));
} catch {
  parseFrontmatter = null;
}

const GATES_REL = path.join(".nomark", "instincts", "gates.json");
const INSTINCTS_REL = path.join("tasks", "instincts");
const DIRS = { candidate: "pending", proven: "proven", instinct: "promoted" };
const DAY_MS = 24 * 60 * 60 * 1000;

function repoRoot() {
  return process.env.CLAUDE_PROJECT_DIR || process.cwd();
}

function readGates(root) {
  try {
    return JSON.parse(fs.readFileSync(path.join(root, GATES_REL), "utf8"));
  } catch {
    return null;
  }
}

/** Whole days between an ISO-ish date and now; null when the value is unusable — which
 * blocks promotion rather than defaulting to "old enough". */
function ageDays(value, now) {
  if (!value) return null;
  const t = Date.parse(String(value).trim());
  if (Number.isNaN(t)) return null;
  return Math.floor((now - t) / DAY_MS);
}

function listProven(root) {
  try {
    return fs
      .readdirSync(path.join(root, INSTINCTS_REL, DIRS.proven))
      .filter((f) => f.endsWith(".md"))
      .sort();
  } catch {
    return [];
  }
}

/**
 * Verdict for one proven record. Pure: decides, never writes.
 * @returns {{id:string, action:"promote"|"demote"|"hold", reasons:string[], tally:object}}
 */
function assess(record, counts, rules, demotion, now) {
  const reasons = [];
  const promote = rules || {};

  if (demotion && counts.rollbacks > (promote.max_rollbacks ?? 0)) {
    return {
      id: record.id,
      action: "demote",
      reasons: [`${counts.rollbacks} rollback(s) recorded — ${demotion.action || "reset_to_candidate"}`],
      tally: counts,
    };
  }

  const need = promote.min_successful_applications;
  if (typeof need !== "number") reasons.push("gates.json declares no min_successful_applications");
  else if (counts.applications < need) reasons.push(`${counts.applications}/${need} applications`);

  if (promote.trust_agent_endorsed === true && record.trustAgentEndorsed !== true) {
    reasons.push("not trust-agent endorsed (auto-inject requires it)");
  }

  if (typeof promote.min_age_days === "number") {
    const age = ageDays(record.since, now);
    if (age === null) reasons.push("no parseable endorsed_at/created date");
    else if (age < promote.min_age_days) reasons.push(`${age}/${promote.min_age_days} days old`);
  }

  return { id: record.id, action: reasons.length === 0 ? "promote" : "hold", reasons, tally: counts };
}

function loadRecord(root, file) {
  const src = path.join(root, INSTINCTS_REL, DIRS.proven, file);
  const text = fs.readFileSync(src, "utf8");
  const fm = parseFrontmatter ? parseFrontmatter(text) : {};
  return {
    id: (typeof fm.id === "string" && fm.id) || path.basename(file, ".md"),
    // Age as PROVEN is the meaningful clock for this hop; `created` is the fallback for a
    // record endorsed before that field existed.
    since: fm.endorsed_at || fm.created || "",
    trustAgentEndorsed: String(fm.trust_agent_endorsed).trim() === "true",
    src,
    text,
  };
}

function move(root, record, toLevel) {
  const split = splitRecord(record.text);
  if (!split) return false;
  setField(split.front, "level", toLevel);
  const dest = path.join(root, INSTINCTS_REL, DIRS[toLevel], `${record.id}.md`);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, `---\n${split.front.join("\n")}\n---\n${split.body}`);
  if (path.resolve(dest) !== path.resolve(record.src)) fs.unlinkSync(record.src);
  return true;
}

function advance({ root = repoRoot(), apply = false, now = Date.now() } = {}) {
  const gates = readGates(root);
  if (!gates) return { ok: false, error: `cannot read ${GATES_REL} — refusing to advance blind`, verdicts: [] };
  if (!parseFrontmatter) return { ok: false, error: "frontmatter parser unavailable", verdicts: [] };

  const rules = (gates.promotion_rules || {}).proven_to_instinct;
  const demotion = (gates.demotion_rules || {}).rollback_detected;
  const counts = applications.tally(root);

  const verdicts = [];
  for (const file of listProven(root)) {
    let record;
    try {
      record = loadRecord(root, file);
    } catch {
      continue; // unreadable record is not promotable
    }
    const tallyFor = counts[record.id] || { applications: 0, rollbacks: 0, unsettled: 0 };
    const verdict = assess(record, tallyFor, rules, demotion, now);

    if (apply && verdict.action === "promote") move(root, record, "instinct");
    if (apply && verdict.action === "demote") {
      move(root, record, "candidate");
      if (demotion && demotion.reset_application_count) {
        applications.recordReset(root, { instinctId: record.id, reason: "rollback detected" });
      }
    }
    verdicts.push(verdict);
  }
  return { ok: true, verdicts, apply };
}

function main(argv) {
  const apply = argv.includes("--apply");
  const res = advance({ apply });
  if (!res.ok) {
    process.stderr.write(`[instinct-advance] ${res.error}\n`);
    return 1;
  }
  if (argv.includes("--json")) {
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    return 0;
  }
  if (res.verdicts.length === 0) {
    process.stdout.write("instinct-advance: no proven records to assess\n");
    return 0;
  }
  const verb = apply ? "applied" : "dry-run";
  process.stdout.write(`instinct-advance (${verb}): ${res.verdicts.length} proven record(s)\n`);
  for (const v of res.verdicts) {
    const detail = v.reasons.length ? ` — ${v.reasons.join("; ")}` : "";
    process.stdout.write(
      `  ${v.id}  ${v.action.toUpperCase()}  [apps=${v.tally.applications} rollbacks=${v.tally.rollbacks}]${detail}\n`,
    );
  }
  return 0;
}

if (require.main === module) {
  process.exit(main(process.argv.slice(2)));
}

module.exports = { advance, assess, ageDays, listProven, main };
