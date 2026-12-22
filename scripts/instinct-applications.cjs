#!/usr/bin/env node
"use strict";
/**
 * instinct-applications — the durable evidence a promotion is made of (F-097 STORY-FW-006a).
 *
 * `gates.json` gates proven -> instinct on `min_successful_applications`, and until now
 * NOTHING in this repository incremented that field: grep across every non-test
 * `.cjs`/`.mjs`/`.ts` returned exactly two writes, both `instinct-capture.cjs` writing a
 * literal `0`. This module is the missing counter.
 *
 * ── What one application IS, precisely ──────────────────────────────────────────────
 *
 * An application is: `instinct-inject` ACTUALLY surfaced this record to a session, AND
 * that session closed DONE. A rollback is the same surfacing against a session that closed
 * BLOCKED. This is deliberately narrower than "a session touched a matching file" — that
 * measures correlation rather than use, and would inflate broadly-matching records
 * straight into auto-inject, which is the one outcome nobody can undo from inside a
 * future session.
 *
 * ── Why a second store, when injection-state already tracks surfacing ────────────────
 *
 * `.nomark/cache/injection-state.json` knows what a session was shown, but it is a dedup
 * cache: git-ignored, pruned to 20 sessions, and its own header states that losing it
 * "costs one redundant injection, never correctness". Promotion writes into `proven/` and
 * `promoted/`, which ARE tracked — so a reviewer has to be able to audit the evidence
 * behind a promotion long after the cache rolled over. Evidence for a tracked artifact
 * must itself be durable. Hence `.nomark/instincts/applications.jsonl`, tracked and
 * append-only, mirroring the `.nomark/evidence/session-evidence.jsonl` precedent.
 *
 * ── Two rows, joined late ───────────────────────────────────────────────────────────
 *
 * Surfacing and outcome are known at different moments and by different hooks, so each
 * writes only what it can see:
 *
 *   {"_t":"surfaced","instinct_id":…,"session_id":…,"level":…,"ts":…}   PreToolUse
 *   {"_t":"settled","session_id":…,"outcome":"DONE"|"BLOCKED","ts":…}   Stop, and only
 *                                                                      when that session
 *                                                                      was shown something
 *
 * `tally()` performs the join. Writing the application directly at Stop would mean the
 * Stop hook re-deriving what had been surfaced hours earlier, which it cannot do.
 *
 * ── An unsettled surfacing counts as NOTHING ────────────────────────────────────────
 *
 * Not as a success, not as a failure. This is allocate.cjs's FR-004 doctrine — "an absent
 * record is an open loop, never a success" — and it is the whole reason this corpus is
 * worth training on: a session that surfaced an instinct and then never closed terminally
 * is evidence of nothing, and counting it either way is how survivorship bias gets in.
 *
 * Node stdlib only. Never throws: hooks call this, and bookkeeping must never cost a turn.
 *
 * Usage:
 *   node scripts/instinct-applications.cjs tally [--json]
 */

const fs = require("node:fs");
const path = require("node:path");

const LEDGER_REL = path.join(".nomark", "instincts", "applications.jsonl");

const TERMINAL = ["DONE", "BLOCKED"];

/** Joins an instinct id to a session id. Written as an escape, never as a raw byte:
 * a literal NUL in the source makes the whole file 'binary' to grep and silently
 * removes it from every future search. Same intent as injection-state's separator —
 * a character that cannot appear in either id. */
const PAIR_SEP = "\u0000";

/** Single resolver. Callers pass an explicit root; two independently resolved roots is
 * the LES-001/LES-004 defect class and exactly how state forks in this repo. */
function ledgerPath(root) {
  return path.join(root || process.cwd(), LEDGER_REL);
}

/** Parsed rows, torn lines skipped. A damaged ledger degrades the tally; it never throws. */
function readRows(root) {
  let text;
  try {
    text = fs.readFileSync(ledgerPath(root), "utf8");
  } catch {
    return [];
  }
  const rows = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const rec = JSON.parse(line);
      if (rec && typeof rec === "object" && rec._t) rows.push(rec);
    } catch {
      /* a torn line is not a row */
    }
  }
  return rows;
}

function append(root, record) {
  const target = ledgerPath(root);
  try {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.appendFileSync(target, JSON.stringify(record) + "\n");
    return true;
  } catch {
    return false;
  }
}

/**
 * Record that `instinctId` was surfaced to `sessionId`. Idempotent per pair: an instinct
 * re-surfaced in the same session is still one application, or the count would measure
 * how many files a session edited rather than whether the instinct helped.
 * @returns {boolean} whether a row was appended
 */
function recordSurfaced(root, { instinctId, sessionId, level } = {}) {
  if (!instinctId || !sessionId || sessionId === "unknown") return false;
  for (const row of readRows(root)) {
    if (row._t === "surfaced" && row.instinct_id === instinctId && row.session_id === sessionId) {
      return false;
    }
  }
  return append(root, {
    _t: "surfaced",
    instinct_id: instinctId,
    session_id: sessionId,
    level: level || "",
    ts: new Date().toISOString(),
  });
}

/**
 * Record how `sessionId` ended. Idempotent per session, first settle wins — Stop can
 * re-fire, and a second row would double-count every instinct that session saw.
 * @returns {boolean} whether a row was appended
 */
function settleSession(root, { sessionId, outcome } = {}) {
  if (!sessionId || sessionId === "unknown") return false;
  if (!TERMINAL.includes(outcome)) return false; // open loop — correctly leaves no row

  let surfaced = false;
  for (const row of readRows(root)) {
    if (row._t === "settled" && row.session_id === sessionId) return false;
    if (row._t === "surfaced" && row.session_id === sessionId) surfaced = true;
  }

  // Nothing was surfaced to this session, so there is nothing to settle. Without this the
  // ledger grows by one row per session forever — rows that join to no instinct and can
  // never change a tally — and the store's size tracks how often anyone worked in the repo
  // rather than how often an instinct was used. Safe by ordering: surfacing is recorded at
  // PreToolUse, strictly before the Stop that settles, so by now this session's surfacings
  // are all on disk.
  if (!surfaced) return false;

  return append(root, { _t: "settled", session_id: sessionId, outcome, ts: new Date().toISOString() });
}

/**
 * Record that `instinctId`'s count starts again here — `gates.json`'s
 * `demotion_rules.rollback_detected.reset_application_count`. Written as a ROW, never as
 * an erasure: this ledger is the audit trail behind a tracked promotion, so the history
 * that led to a demotion must stay readable after it.
 * @returns {boolean} whether a row was appended
 */
function recordReset(root, { instinctId, reason } = {}) {
  if (!instinctId) return false;
  return append(root, {
    _t: "reset",
    instinct_id: instinctId,
    reason: reason || "",
    ts: new Date().toISOString(),
  });
}

/**
 * Join surfacings against session outcomes.
 *
 * Reset is applied by POSITION, not by timestamp: the ledger is append-only, so a reset
 * row invalidates exactly the rows appended before it. Comparing clock values instead
 * would make the tally depend on how well two hooks' clocks agree.
 * @returns {Record<string,{applications:number,rollbacks:number,unsettled:number}>}
 */
function tally(root) {
  const rows = readRows(root);
  const outcomeOf = new Map();
  for (const row of rows) {
    // First settle wins, matching settleSession's own idempotence.
    if (row._t === "settled" && row.session_id && !outcomeOf.has(row.session_id)) {
      outcomeOf.set(row.session_id, row.outcome);
    }
  }

  const seen = new Set();
  const out = {};
  for (const row of rows) {
    if (row._t === "reset" && row.instinct_id) {
      delete out[row.instinct_id];
      for (const pair of [...seen]) {
        if (pair.startsWith(`${row.instinct_id}${PAIR_SEP}`)) seen.delete(pair);
      }
      continue;
    }
    if (row._t !== "surfaced" || !row.instinct_id || !row.session_id) continue;
    const pair = `${row.instinct_id}${PAIR_SEP}${row.session_id}`;
    if (seen.has(pair)) continue; // a duplicated row must not double-count
    seen.add(pair);

    const entry = out[row.instinct_id] || (out[row.instinct_id] = { applications: 0, rollbacks: 0, unsettled: 0 });
    const outcome = outcomeOf.get(row.session_id);
    if (outcome === "DONE") entry.applications += 1;
    else if (outcome === "BLOCKED") entry.rollbacks += 1;
    else entry.unsettled += 1; // neither, by doctrine
  }
  return out;
}

/** Tally for one record, zeroed rather than absent so callers need no null branch. */
function tallyFor(root, instinctId) {
  return tally(root)[instinctId] || { applications: 0, rollbacks: 0, unsettled: 0 };
}

function main(argv) {
  const root = process.env.CLAUDE_PROJECT_DIR || process.cwd();
  const cmd = argv[0] || "tally";
  if (cmd !== "tally") {
    process.stderr.write(`[instinct-applications] unknown command: ${cmd}\n`);
    return 1;
  }
  const counts = tally(root);
  if (argv.includes("--json")) {
    process.stdout.write(JSON.stringify(counts, null, 2) + "\n");
    return 0;
  }
  const ids = Object.keys(counts).sort();
  if (ids.length === 0) {
    process.stdout.write("instinct-applications: no surfacing recorded yet\n");
    return 0;
  }
  for (const id of ids) {
    const c = counts[id];
    process.stdout.write(
      `  ${id}  applications=${c.applications} rollbacks=${c.rollbacks} unsettled=${c.unsettled}\n`,
    );
  }
  return 0;
}

if (require.main === module) {
  process.exit(main(process.argv.slice(2)));
}

module.exports = { LEDGER_REL, PAIR_SEP, ledgerPath, readRows, recordSurfaced, recordReset, settleSession, tally, tallyFor, main };
