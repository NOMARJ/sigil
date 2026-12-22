#!/usr/bin/env node
"use strict";
/**
 * instinct-endorse — the reviewed hop: candidate -> proven (F-097 STORY-FW-006d).
 *
 * Owner decision, 2026-08-30: a candidate becomes `proven` by endorsement, not by an
 * automatic counter. The reason is asymmetry. `proven` is the first level that
 * `instinct-inject` will surface (`suggest_on_match: true`), so this is the hop that
 * starts putting text into future sessions' context, and a wrong promotion here is not
 * self-correcting — the bad guidance arrives before the work that would have disproved it.
 *
 * ── The transition is a commit, and that is the design ──────────────────────────────
 *
 * `tasks/instincts/pending/` is git-ignored; `proven/` and `promoted/` are tracked. So
 * endorsing a record literally moves it from local scratch into a reviewable diff. The
 * review gate is not bolted on: it is the file system layout the repo already had.
 *
 * ── Two distinct endorsements, deliberately not merged ──────────────────────────────
 *
 *   --by/--rationale   candidate -> proven. "This is worth surfacing."
 *   --trust-agent      on an already-proven record, sets `trust_agent_endorsed: true`,
 *                      which `gates.json` requires before proven -> instinct. That second
 *                      level is `auto_inject: true` — applied silently, with no chance to
 *                      skip it — so it keeps its own pre-authorisation ON TOP of the
 *                      application evidence. Dropping that requirement would be relaxing
 *                      a declared gate, which is never the way to make one reachable.
 *
 * This script refuses to invent either. Missing `--by` or `--rationale` is an error, not
 * a default: an endorsement whose author is a placeholder is not evidence of review.
 *
 * Usage:
 *   node scripts/instinct-endorse.cjs --id ins-les-001 --by "reece" --rationale "..."
 *   node scripts/instinct-endorse.cjs --id ins-les-001 --by "trust-agent" \
 *        --rationale "7 clean applications" --trust-agent
 *   node scripts/instinct-endorse.cjs --list
 */

const fs = require("node:fs");
const path = require("node:path");

const INSTINCTS_REL = path.join("tasks", "instincts");
const PENDING = "pending";
const PROVEN = "proven";

function repoRoot() {
  return process.env.CLAUDE_PROJECT_DIR || process.cwd();
}

function recordPath(root, dir, id) {
  return path.join(root, INSTINCTS_REL, dir, `${id}.md`);
}

/** Split a record into its frontmatter lines and the untouched remainder. */
function splitRecord(text) {
  const m = text.match(/^---\n([\s\S]*?)\n---\n?/);
  if (!m) return null;
  return { front: m[1].split("\n"), body: text.slice(m[0].length) };
}

/** Set a key in the frontmatter, preserving order and every other byte. Appends when the
 * key is absent, because a record written before this field existed is still valid. */
function setField(front, key, value) {
  const line = `${key}: ${value}`;
  const idx = front.findIndex((l) => l.startsWith(`${key}:`));
  if (idx === -1) front.push(line);
  else front[idx] = line;
  return front;
}

function render(front, body) {
  return `---\n${front.join("\n")}\n---\n${body}`;
}

/** Rationale is a frontmatter scalar: one line, and no stray colon-newline shapes. The
 * parsers here take everything after the first colon verbatim and do not strip quotes. */
function oneLine(value) {
  return String(value == null ? "" : value).replace(/\s+/g, " ").trim();
}

function today() {
  return new Date().toISOString().slice(0, 10);
}

/**
 * @returns {{ok:boolean, error?:string, action?:string, from?:string, to?:string}}
 */
function endorse(root, { id, by, rationale, trustAgent = false, apply = false } = {}) {
  if (!id) return { ok: false, error: "an --id is required" };
  if (!by) return { ok: false, error: "an --by is required — an endorsement needs an author" };
  if (!rationale) return { ok: false, error: "a --rationale is required — an endorsement needs a reason" };

  const pendingPath = recordPath(root, PENDING, id);
  const provenPath = recordPath(root, PROVEN, id);

  const inPending = fs.existsSync(pendingPath);
  const inProven = fs.existsSync(provenPath);
  if (!inPending && !inProven) return { ok: false, error: `no record ${id} in ${PENDING}/ or ${PROVEN}/` };

  // The trust-agent endorsement is the pre-authorisation for auto-inject, so it applies
  // only to a record that already cleared review. Allowing it on a candidate would let one
  // command carry a record from scratch to silently-applied.
  if (trustAgent && !inProven) {
    return { ok: false, error: `${id} is not proven yet — endorse it first, then --trust-agent` };
  }

  const source = inPending ? pendingPath : provenPath;
  const text = fs.readFileSync(source, "utf8");
  const split = splitRecord(text);
  if (!split) return { ok: false, error: `${id} has no frontmatter block to endorse` };

  const { front, body } = split;
  setField(front, "level", PROVEN);
  setField(front, "endorsed_by", oneLine(by));
  setField(front, "endorsed_at", today());
  setField(front, "endorsement_rationale", oneLine(rationale));
  if (trustAgent) setField(front, "trust_agent_endorsed", "true");

  const action = trustAgent ? "trust-agent-endorsed" : inProven ? "re-endorsed" : "promoted";
  if (!apply) {
    return { ok: true, action, from: inPending ? PENDING : PROVEN, to: PROVEN, dryRun: true };
  }

  fs.mkdirSync(path.dirname(provenPath), { recursive: true });
  fs.writeFileSync(provenPath, render(front, body));
  // Remove the scratch copy only after the tracked one is on disk, so a crash between the
  // two leaves a duplicate rather than nothing.
  if (inPending) fs.unlinkSync(pendingPath);

  return { ok: true, action, from: inPending ? PENDING : PROVEN, to: PROVEN };
}

function listCandidates(root) {
  try {
    return fs
      .readdirSync(path.join(root, INSTINCTS_REL, PENDING))
      .filter((f) => f.endsWith(".md"))
      .map((f) => path.basename(f, ".md"))
      .sort();
  } catch {
    return [];
  }
}

function flag(argv, name) {
  const i = argv.indexOf(name);
  return i !== -1 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : "";
}

function main(argv) {
  const root = repoRoot();

  if (argv.includes("--list")) {
    const ids = listCandidates(root);
    if (ids.length === 0) {
      process.stdout.write("instinct-endorse: no candidates awaiting endorsement\n");
      return 0;
    }
    process.stdout.write(`instinct-endorse: ${ids.length} candidate(s) awaiting endorsement\n`);
    for (const id of ids) process.stdout.write(`  ${id}\n`);
    return 0;
  }

  const res = endorse(root, {
    id: flag(argv, "--id"),
    by: flag(argv, "--by"),
    rationale: flag(argv, "--rationale"),
    trustAgent: argv.includes("--trust-agent"),
    apply: argv.includes("--apply"),
  });

  if (!res.ok) {
    process.stderr.write(`[instinct-endorse] ${res.error}\n`);
    return 1;
  }
  const suffix = res.dryRun ? "  (dry-run; pass --apply)" : "";
  process.stdout.write(`instinct-endorse: ${flag(argv, "--id")} ${res.action} ${res.from} -> ${res.to}${suffix}\n`);
  return 0;
}

if (require.main === module) {
  process.exit(main(process.argv.slice(2)));
}

module.exports = { endorse, listCandidates, splitRecord, setField, oneLine, main };
