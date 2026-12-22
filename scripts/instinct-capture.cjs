#!/usr/bin/env node
"use strict";
/**
 * instinct-capture — project tasks/lessons.md into candidate instinct records
 * (F-097 STORY-FW-004).
 *
 * The instinct machinery in this repo is all consumer and no producer. There is an
 * injector (`instinct-inject`), eleven lifecycle scripts (decay, cluster, promote,
 * reconcile, writeback, prune, resolve-conflicts), a declared policy
 * (`.nomark/instincts/gates.json`) and an index generator — every one of them reading
 * directories that nothing has ever written to. That is the whole reason
 * `tasks/instincts/index.json` rebuilds to `{"instincts":{},"stats":{...all zero}}`.
 *
 * Meanwhile `tasks/lessons.md` holds nine hand-written correction rules with dates,
 * triggers, rules and fix patterns. Those ARE instincts; they are just prose. This script
 * projects them into the record shape `gates.json`'s `record_template` already declares,
 * so the pipe finally has an input.
 *
 * ── Deterministic, which is the point ───────────────────────────────────────────────
 *
 * Nothing here decides what "feels like" an instinct. A lesson becomes exactly one
 * candidate, and `context_match` — the field that decides when an instinct surfaces — is
 * taken mechanically from the backticked code spans the human already wrote in the title
 * and rule. LES-004's rule contains `CLAUDE_PROJECT_DIR`, `process.cwd()` and `__dirname`;
 * those become its match terms because the author typed them, not because a model judged
 * them relevant. Re-running produces byte-identical files.
 *
 * ── Candidate, and only candidate ───────────────────────────────────────────────────
 *
 * Every record is written at `level: candidate`, which `gates.json` defines as "stored but
 * never auto-injected" and which `instinct-inject` enforces by filtering candidates out
 * before scoring. So this can add exactly zero risk of a wrong instinct reaching a
 * session's context. Promotion is owner policy and is NOT implemented here.
 *
 * Be aware of what that means today, because it is a real gap and not a rhetorical one:
 * `gates.json` gates candidate->proven on `min_successful_applications: 3`, and NOTHING
 * in this repository increments `applications` (verified by grep across every .cjs/.mjs/.ts
 * outside tests). `instinct-promote.cjs` is a cross-project portfolio consolidator that
 * acts on patterns already proven in 3+ projects; it cannot advance a candidate inside one
 * repo. So these records will sit at candidate until that policy is decided and built —
 * tracked as STORY-FW-006 (BLOCKED, owner decision), not papered over here.
 *
 * Usage:
 *   node scripts/instinct-capture.cjs            # dry-run: report what would be written
 *   node scripts/instinct-capture.cjs --apply    # write tasks/instincts/pending/ins-les-NNN.md
 *   node scripts/instinct-capture.cjs --apply --out .nomark/instincts
 *   node scripts/instinct-capture.cjs --json
 *
 * Then `node scripts/instinct-index-reconcile.cjs tasks/instincts` mirrors them into
 * index.json, which is what `## instinct-index` in progress.md is generated from.
 */

const fs = require("node:fs");
const path = require("node:path");

const LESSONS_REL = "tasks/lessons.md";

/** Default output is `tasks/instincts/pending/` — NOT the `.nomark/instincts/` that
 * gates.json's record_template names. That declaration is only half-true in practice:
 * `.nomark/instincts/` is read by exactly one consumer (instinct-inject), whereas
 * `tasks/instincts/<level>/` is what index.json mirrors and what all eleven lifecycle
 * scripts operate on, and instinct-inject reads it too (DIR_TO_LEVEL maps pending ->
 * candidate). Writing here makes the whole pipeline work instead of just the injector;
 * `--out` points elsewhere for anyone who wants the declared location. Directory IS the
 * level in this store, which is why the frontmatter level and the path agree. */
const OUT_REL = "tasks/instincts/pending";

/** Fixed for every captured lesson. A lesson is a real correction someone already paid
 * for, so it is not a guess — but it has no APPLICATION record yet, which is what
 * confidence tracks here. A per-lesson confidence would be a judgement call, and this
 * script does not make judgement calls. */
const CANDIDATE_CONFIDENCE = 0.5;

/** Match terms are backticked spans the author wrote. These are dropped: too short to
 * discriminate, or so common they would match every file in the repo. */
const MIN_TERM_LEN = 4;
const STOPWORDS = new Set(["true", "false", "null", "node", "json", "path", "file", "test", "code"]);
const MAX_TERMS = 8;

function repoRoot() {
  return process.env.CLAUDE_PROJECT_DIR || process.cwd();
}

/** Split lessons.md into `### LES-NNN: title` blocks. */
function parseLessons(text) {
  const out = [];
  const pattern = /^### (LES-\d+):[ \t]*(.+)$/gm;
  const heads = [...text.matchAll(pattern)];
  for (let i = 0; i < heads.length; i += 1) {
    const start = heads[i].index + heads[i][0].length;
    const end = i + 1 < heads.length ? heads[i + 1].index : text.length;
    out.push({ id: heads[i][1], title: heads[i][2].trim(), body: text.slice(start, end) });
  }
  return out;
}

/** `- **Field:** value` up to the next `- **` bullet or blank-line break. */
function field(body, name) {
  const re = new RegExp(`^- \\*\\*${name}:\\*\\*[ \\t]*([\\s\\S]*?)(?=\\n- \\*\\*|\\n### |$)`, "m");
  const m = body.match(re);
  return m ? m[1].replace(/\s+/g, " ").trim() : "";
}

/** Backticked spans, in author order, deduped and filtered. Deterministic by construction. */
function contextTerms(...sources) {
  const seen = new Set();
  const terms = [];
  for (const src of sources) {
    for (const m of String(src || "").matchAll(/`([^`\n]+)`/g)) {
      const raw = m[1].trim().toLowerCase();
      // A backticked command ("git ls-tree <ref> -- <path>") is not a match term; take
      // its head token, which is the thing that actually identifies the context.
      const term = raw.split(/\s+/)[0].replace(/[),.;:]+$/, "");
      if (term.length < MIN_TERM_LEN || STOPWORDS.has(term) || seen.has(term)) continue;
      seen.add(term);
      terms.push(term);
      if (terms.length >= MAX_TERMS) return terms;
    }
  }
  return terms;
}

function recordFor(lesson) {
  const rule = field(lesson.body, "Rule");
  const date = field(lesson.body, "Date");
  return {
    id: `ins-${lesson.id.toLowerCase()}`,
    lessonId: lesson.id,
    level: "candidate",
    created: date || "",
    pattern: lesson.title,
    contextMatch: contextTerms(lesson.title, rule),
    evidence: `${LESSONS_REL}#${lesson.id}`,
    rule,
  };
}

/** The `markdown_with_frontmatter` shape gates.json declares, with the field names
 * instinct-inject actually reads (id, level, pattern, context_match, domain, tags,
 * confidence, evidence). */
function render(rec) {
  return [
    "---",
    `id: ${rec.id}`,
    `level: ${rec.level}`,
    `created: ${rec.created}`,
    `applications: 0`,
    `rollbacks: 0`,
    `last_applied: ""`,
    `trust_agent_endorsed: false`,
    `confidence: ${CANDIDATE_CONFIDENCE}`,
    // `observations` is a COUNT here, not prose — instinct-inject only treats a
    // non-numeric value as a "why", and the reconciler reads it into the index.
    `observations: 1`,
    `updated: ${rec.created}`,
    `domain: method`,
    `tags: lesson`,
    // Raw, not JSON.stringify'd: the frontmatter parsers here take everything after
    // the first colon as the value and do NOT strip quotes from scalars, so quoting
    // would carry literal `"` into the index and into every rendered instinct line.
    `pattern: ${rec.pattern.replace(/\s+/g, " ").trim()}`,
    `context_match: ${rec.contextMatch.join(", ")}`,
    `evidence: ${rec.evidence}`,
    `source: instinct-capture`,
    "---",
    "",
    `# ${rec.lessonId}: ${rec.pattern}`,
    "",
    rec.rule || "(no rule recorded)",
    "",
    `Captured deterministically from ${rec.evidence}. Edit the lesson, not this file —`,
    "`node scripts/instinct-capture.cjs --apply` regenerates it.",
    "",
  ].join("\n");
}

function capture({ root = repoRoot(), apply = false, out = OUT_REL } = {}) {
  const lessonsPath = path.join(root, LESSONS_REL);
  let text;
  try {
    text = fs.readFileSync(lessonsPath, "utf8");
  } catch (err) {
    return { ok: false, error: `cannot read ${LESSONS_REL}: ${err.message}`, written: [], unchanged: [] };
  }

  const outDir = path.join(root, out);
  const written = [];
  const unchanged = [];
  const records = parseLessons(text).map(recordFor);

  if (apply && records.length) fs.mkdirSync(outDir, { recursive: true });

  for (const rec of records) {
    const dest = path.join(outDir, `${rec.id}.md`);
    const body = render(rec);
    let current = null;
    try {
      current = fs.readFileSync(dest, "utf8");
    } catch {
      /* new */
    }
    if (current === body) {
      unchanged.push(rec.id);
      continue;
    }
    if (apply) fs.writeFileSync(dest, body);
    written.push(rec.id);
  }

  return { ok: true, records, written, unchanged, apply };
}

function main(argv) {
  const apply = argv.includes("--apply");
  const outIdx = argv.indexOf("--out");
  const out = outIdx !== -1 && argv[outIdx + 1] ? argv[outIdx + 1] : OUT_REL;
  const res = capture({ apply, out });
  if (!res.ok) {
    process.stderr.write(`[instinct-capture] ${res.error}\n`);
    return 1;
  }
  if (argv.includes("--json")) {
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    return 0;
  }
  const verb = apply ? "wrote" : "would write";
  process.stdout.write(
    `instinct-capture: ${res.records.length} lesson(s) -> ${verb} ${res.written.length}, ` +
      `${res.unchanged.length} unchanged${apply ? "" : "  (dry-run; pass --apply)"}\n`,
  );
  for (const rec of res.records) {
    process.stdout.write(`  ${rec.id}  [${rec.contextMatch.join(", ") || "no match terms"}]\n`);
  }
  return 0;
}

if (require.main === module) {
  process.exit(main(process.argv.slice(2)));
}

module.exports = { capture, parseLessons, contextTerms, recordFor, render, field, main };
