#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
"use strict";

// Closed CLI error contract (buzz-cli/src/error.rs re-expressed).
// delivery_unknown is NEVER retryable: a non-idempotent write whose outcome
// was lost must not be blind-retried — a retry could double-write.
const categories = Object.freeze({
  ok: Object.freeze({ exitCode: 0, retryable: false }),
  input: Object.freeze({ exitCode: 1, retryable: false }),
  network: Object.freeze({ exitCode: 2, retryable: true }),
  auth: Object.freeze({ exitCode: 3, retryable: false }),
  other: Object.freeze({ exitCode: 4, retryable: false }),
  conflict: Object.freeze({ exitCode: 5, retryable: false }),
  delivery_unknown: Object.freeze({ exitCode: 6, retryable: false }),
});

function entryFor(category) {
  const entry = categories[category];
  if (!entry) throw new Error(`unknown CLI error category: ${category}`);
  return entry;
}

function exitCodeFor(category) {
  return entryFor(category).exitCode;
}

function isRetryable(category) {
  return entryFor(category).retryable;
}

function printError(category, message) {
  const entry = entryFor(category);
  process.stderr.write(
    JSON.stringify({ error: category, message: String(message), retryable: entry.retryable }) + "\n"
  );
}

function fail(category, message) {
  printError(category, message);
  process.exit(exitCodeFor(category));
}

module.exports = { categories, exitCodeFor, isRetryable, printError, fail };
