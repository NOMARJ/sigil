// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
"use strict";

const fs = require("node:fs");
const { fail } = require("./cli-error.cjs");

// Node reports THAT appendFileSync/writeFileSync threw, never how many bytes
// reached the file. Once the call is entered, a truncated record is possible
// and nothing observable afterwards separates "no bytes landed" from "half a
// record did". So every failure of the call itself is delivery_unknown —
// fail-closed, because the alternative (assume nothing landed, retry) is the
// double-write the contract exists to prevent. Failures BEFORE the call, such
// as creating the parent directory, stay ordinary errors: nothing was written
// yet, and the caller may safely act on them. Some write-call errors are
// open-time (ENOENT, EACCES) and therefore also pre-write; they are still
// reported as delivery_unknown, because an errno allowlist that is wrong once
// licenses the double-write, and an over-report only costs a manual read.
function unknownDelivery(filePath, cause) {
  const err = new Error(
    `write outcome unknown for ${filePath}: ${cause.message} — the record may be absent, ` +
    `complete or truncated; inspect the file, never blind-retry`
  );
  err.deliveryUnknown = true;
  err.filePath = filePath;
  return err;
}

function appendOrUnknown(filePath, data) {
  try {
    fs.appendFileSync(filePath, data);
  } catch (cause) {
    throw unknownDelivery(filePath, cause);
  }
}

function writeOrUnknown(filePath, data, options) {
  try {
    fs.writeFileSync(filePath, data, options);
  } catch (cause) {
    throw unknownDelivery(filePath, cause);
  }
}

// Derived state (a ledger projection, an aggregate) is regenerated whole from
// its source on every run, so a failed write leaves nothing to reconcile and
// re-running is the repair — the opposite advice to delivery_unknown, hence a
// separate category.
function regenerate(filePath, data) {
  try {
    fs.writeFileSync(filePath, data);
  } catch (cause) {
    const err = new Error(`derived state at ${filePath} failed to write (${cause.message}) — nothing to reconcile, re-run the command`);
    err.category = "other";
    throw err;
  }
}

// For functions that are required in-process and whose callers inspect a
// returned { ok, errors } object: a lost write must reach them as a value, not
// as a thrown exception or a killed process. Anything that is not a lost write
// still propagates — swallowing it would hide a real bug as a storage fault.
function resultOf(run) {
  try {
    run();
    return { ok: true };
  } catch (err) {
    if (!err || !err.deliveryUnknown) throw err;
    return { ok: false, deliveryUnknown: true, errors: [err.message] };
  }
}

// CLI-entry guard. fail() lives only at this layer: calling it from a shared
// function would kill the host process of every in-process caller. Nothing
// escapes as a bare exception: a lost write is delivery_unknown, an error that
// names its own category keeps it, and anything else is `other` — still one
// JSON line on stderr and a contract exit, never a stack trace.
function exitOnUnknown(run) {
  try {
    return run();
  } catch (err) {
    if (err && err.deliveryUnknown) return fail("delivery_unknown", err.message);
    return fail(err && err.category ? err.category : "other", err && err.message ? err.message : String(err));
  }
}

module.exports = { unknownDelivery, appendOrUnknown, writeOrUnknown, regenerate, resultOf, exitOnUnknown };
