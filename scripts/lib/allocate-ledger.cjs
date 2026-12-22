"use strict";

/**
 * allocate-ledger.cjs — the allocation-record surface of allocate.cjs: appending
 * Allocation and outcome records, the FR-004 open/reconcile pair, and the F-068
 * calibration-event emission that rides on an outcome. Lifted out verbatim when
 * allocate.cjs crossed the file-size ratchet's ceiling; the ratchet's remedy is
 * "split the file — never bump the limit". Re-exported from allocate.cjs
 * unchanged.
 */

const fs = require("node:fs");
const path = require("node:path");
const { readLedger } = require("./allocate-tune.cjs");

const DEFAULT_LEDGER_PATH = path.join(".nomark", "metrics", "allocations.jsonl");
// NDO mirroring lives in its own module (F-097): allocate.cjs is at its size ceiling,
// and projecting an allocation into the outcomes corpus is a separable concern.
const { emitNdoOutcome } = require("../allocate-ndo-mirror.cjs");

function appendLine(ledgerPath, obj) {
  fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
  fs.appendFileSync(ledgerPath, `${JSON.stringify(obj)}\n`);
}

/**
 * Append a paired outcome event for an existing allocation_id.
 * Returns { ok: false } if the id was never recorded (append-only; earlier lines untouched).
 */
function recordOutcome(args, ledgerPath) {
  if (!fs.existsSync(ledgerPath)) return { ok: false };
  const lines = fs.readFileSync(ledgerPath, "utf8").split(/\r?\n/).filter(Boolean);
  const known = lines.some((l) => {
    try {
      const o = JSON.parse(l);
      return o.allocation_id === args.allocationId && o.type !== "outcome";
    } catch {
      return false;
    }
  });
  if (!known) return { ok: false };

  const event = {
    allocation_id: args.allocationId,
    ts: new Date().toISOString(),
    type: "outcome",
    actual: {
      verified: args.verified === true || args.verified === "true",
      retries: args.retries != null ? Number(args.retries) : 0,
      escalated_to: args.escalatedTo || null,
      output_tokens: args.outputTokens != null ? Number(args.outputTokens) : null,
      cost_usd: args.costUsd != null ? Number(args.costUsd) : null,
    },
  };
  appendLine(ledgerPath, event);
  emitNdoOutcome(event, ledgerPath, DEFAULT_LEDGER_PATH);
  return { ok: true, event };
}

// ────────────────────── FR-004: outcome closure ─────────────────────
//
// "IF a delegation, allocation or phase is opened THEN it may not be considered
// settled until a terminal outcome record exists; an absent record is an open
// loop, never a success." An absence is indistinguishable from work still in
// flight, which is why 39 allocations sat open across ten days without anyone
// noticing.

/** Every allocation with no paired outcome record. */
function openAllocations(ledgerPath, { sessionId = null } = {}) {
  if (!fs.existsSync(ledgerPath)) return [];
  const records = fs
    .readFileSync(ledgerPath, "utf8")
    .split(/\r?\n/)
    .filter(Boolean)
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);

  const closed = new Set(records.filter((r) => r.type === "outcome").map((r) => r.allocation_id));
  return records.filter(
    (r) =>
      r.type !== "outcome" &&
      r.allocation_id &&
      !closed.has(r.allocation_id) &&
      (sessionId === null || r.session_id === sessionId)
  );
}

/**
 * Convert silently-absent outcomes into explicitly-unresolved ones.
 *
 * This does NOT invent a result. `verified: null` with `unresolved: true` records
 * the only thing actually known — that the session ended without recording an
 * outcome and the result is now unrecoverable. That is strictly more honest than
 * an absent record, which reads identically to work still in progress, and it is
 * the FR-004 principle applied to its own backlog.
 */
function reconcileOpen(ledgerPath, { before, reason, sessionId = null, dryRun = false }) {
  const open = openAllocations(ledgerPath, { sessionId }).filter((r) =>
    before ? String(r.ts || "") < before : true
  );
  if (dryRun) return { reconciled: 0, would: open.length, allocations: open };
  for (const r of open) {
    appendLine(ledgerPath, {
      allocation_id: r.allocation_id,
      ts: new Date().toISOString(),
      type: "outcome",
      actual: {
        verified: null,
        unresolved: true,
        retries: 0,
        escalated_to: null,
        output_tokens: null,
        cost_usd: null,
      },
      reconciled_at: new Date().toISOString(),
      reconcile_reason: reason,
    });
  }
  return { reconciled: open.length, would: 0, allocations: open };
}

/**
 * Project this allocation outcome into the NDO outcomes store.
 *
 * Why here: the outcome-model readiness audit found the binding constraint on a
 * self-hosted model was a corpus with a persisted FAILURE class — runtime
 * Decisions and Outcomes were generated and persisted nowhere. `ndo-emit.mjs`
 * was built to close that loop (F-074) and then wired to nothing, so the store
 * never existed. This is the first live producer.
 *
 * FAIL-SOFT BY DESIGN. Recording the allocation outcome is the primary write and
 * must never fail because telemetry did. The emitter is separately FAIL-CLOSED on
 * record validity: it validates against the standard's own schemas and writes
 * nothing on violation, so this can add junk to the store but never invalid junk.
 */
// ─────────────────── Calibration event emission (F-068) ─────────────────
//
// An allocation is a prediction ("<model> verifies <task>"); its outcome is ground
// truth. That prediction→outcome pair is exactly what the Calibrated-Judgment archive
// wants, so `outcome` additionally emits a schema-valid calibration_event through the
// STORY-002 handler. Emission is fire-and-forget: a broken/absent handler prints a
// warning and never blocks the outcome record — telemetry must not break telemetry.

/** Build a calibration_event (mee-event.schema.json) from an allocation + its verdict. */
function buildCalibrationEvent(alloc, verified) {
  const now = new Date().toISOString();
  const isVerified = verified === true || verified === "true";
  const actual = isVerified ? 1 : 0;
  const confidence = alloc.confidence;
  const model = (alloc.selected && alloc.selected.model) || "unknown";
  const task = alloc.task || alloc.allocation_id;
  return {
    id: `sig-${now.slice(0, 10)}-alloc-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: now,
    context: "code",
    session_id: `allocation-${alloc.allocation_id}`,
    prediction: `allocation ${alloc.allocation_id}: ${model} verifies ${task}`,
    confidence,
    outcome: isVerified ? "verified" : "not-verified",
    actual_outcome: isVerified,
    // Signed residual (prediction − outcome); its square is this event's Brier term.
    accuracy_gap: Math.round((confidence - actual) * 10000) / 10000,
  };
}

/**
 * Emit a calibration event for a just-recorded outcome. Never throws.
 * Returns { status: "emitted" | "skipped" | "failed", ... }:
 *   skipped — allocation carries no confidence (pre-F-068 record); caller stays silent.
 *   failed  — validation/write/handler error; caller warns but the outcome stands.
 */
function emitCalibrationForOutcome(allocationId, verified, ledgerPath, opts) {
  try {
    const alloc = readLedger(ledgerPath).find((r) => r && r.allocation_id === allocationId && !r.type && r.selected);
    if (!alloc) return { status: "failed", reason: `allocation record "${allocationId}" not found` };
    if (typeof alloc.confidence !== "number") return { status: "skipped", reason: "no confidence (pre-F-068)" };

    const mee = require("../mee-event.cjs");
    const event = buildCalibrationEvent(alloc, verified);
    const res = mee.writeCalibrationEvent(event, opts && opts.eventsDir);
    if (!res.ok) return { status: "failed", reason: res.errors.join("; ") };
    return { status: "emitted", id: event.id, file: res.file };
  } catch (err) {
    return { status: "failed", reason: err.message };
  }
}

module.exports = {
  DEFAULT_LEDGER_PATH,
  appendLine,
  recordOutcome,
  openAllocations,
  reconcileOpen,
  buildCalibrationEvent,
  emitCalibrationForOutcome,
};
