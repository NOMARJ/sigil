#!/usr/bin/env node
"use strict";
/**
 * allocate-ndo-mirror — mirror an allocation outcome into the NDO corpus (F-097).
 *
 * Split out of `allocate.cjs` because that file sits at its file-size ceiling and the
 * ratchet's remedy is to split, never to raise the limit. The seam is a real one: scoring
 * an allocation and appending to the allocation ledger is one concern; projecting that
 * event into `.nomark/outcomes/` as a governed NDO Decision is another.
 *
 * ── The guard, and why it exists ────────────────────────────────────────────────────
 *
 * The outcomes store is resolved from `CLAUDE_PROJECT_DIR || cwd`, while `ledgerPath`
 * arrives from the caller. Those are two roots resolved independently — the
 * LES-001/LES-004 defect class, which is precisely how state forks in this repo.
 *
 * Without a guard, ANY caller writing some other ledger — a test's temp file, a scratch
 * analysis, a second checkout — still deposited governed Decisions into this repo's
 * corpus, where the readiness audit counted them as real outcomes. That is not
 * hypothetical: every run of the allocate suite was appending fabricated allocation
 * Decisions to `.nomark/outcomes/ledger.jsonl`, and it went unseen only because the store
 * did not exist yet to be polluted. Article II: no fake data in a live corpus.
 *
 * So emission fires only when the ledger being written IS this repo's own allocation
 * ledger. Both resolutions of the default are accepted, because callers pass
 * DEFAULT_LEDGER_PATH relative (it resolves against cwd) and cwd is not always
 * CLAUDE_PROJECT_DIR.
 *
 * Regression coverage: `scripts/__tests__/ndo-emission-wiring.test.cjs`.
 */

const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const EMITTER_REL = ["packages", "method", "nomark_v2", "code", "scripts", "ndo-emit.mjs"];
const EMIT_TIMEOUT_MS = 15000;

/**
 * @param {object} event            the allocation outcome event just appended to the ledger
 * @param {string} ledgerPath       the ledger it was appended to
 * @param {string} defaultLedgerRel the repo's own allocation ledger, repo-relative
 */
function emitNdoOutcome(event, ledgerPath, defaultLedgerRel) {
  try {
    const root = process.env.CLAUDE_PROJECT_DIR || process.cwd();
    const mirrored = [path.resolve(root, defaultLedgerRel), path.resolve(defaultLedgerRel)];
    if (!mirrored.includes(path.resolve(ledgerPath || ""))) return;

    const emitter = path.join(root, ...EMITTER_REL);
    if (!fs.existsSync(emitter)) return;

    const a = event.actual || {};
    execFileSync(
      "node",
      [
        emitter,
        "emit",
        "--decision-id", `ndo:decision:allocation:${event.allocation_id}`,
        "--outcome", a.verified ? "succeeded" : "failed",
        "--type", "allocation",
        "--purpose", `Model allocation outcome for ${event.allocation_id}`,
        "--observed",
          `verified=${a.verified}; retries=${a.retries ?? 0}; ` +
          `escalated_to=${a.escalated_to ?? "none"}; ` +
          `output_tokens=${a.output_tokens ?? "unrecorded"}; cost_usd=${a.cost_usd ?? "unrecorded"}`,
        "--evidence-ref", defaultLedgerRel,
        "--evidence-type", "allocation_ledger_entry",
      ],
      { cwd: root, stdio: "ignore", timeout: EMIT_TIMEOUT_MS },
    );
  } catch {
    // Telemetry is never allowed to break the allocation ledger write.
  }
}

module.exports = { emitNdoOutcome };
