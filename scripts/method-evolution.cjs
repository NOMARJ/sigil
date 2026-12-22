#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: expose separate proposal, verification and shadow-application operations.
 * Failure mode: exit 2 for invalid authority/input; retain rejection evidence; no production command.
 * Validation: node --test scripts/__tests__/method-evolution-*.test.cjs
 */
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { guardedWrite } = require("./lib/method-evolution-write.cjs");
// These entrypoints form one distributed control plane, including the operator-side adapter.
const { classify } = require("./method-evolution-check.cjs");
const { external } = require("./method-evolution-oracle.cjs");
const C = require("./lib/method-evolution-contract.cjs");
const S = require("./lib/method-evolution-store.cjs");
function main(argv = process.argv.slice(2)) {
  const [command, ...args] = argv;
  const options = {};
  for (const arg of args) {
    const match = /^--(root|input|candidate|oracle|grant|trust-root|amendment|replacement)=(.+)$/.exec(arg);
    if (!match || Object.hasOwn(options, match[1])) C.fail("unknown, empty or duplicate option");
    options[match[1]] = match[2];
  }
  if (command === "contract-hash") { console.log(S.kernelHash()); return; }
  const root = S.rootAt(options.root);
  let candidate;
  try {
    if (command === "apply-amendment") {
      const amendment = S.readRecord(options.amendment);
      const replacement = fs.readFileSync(options.replacement, "utf8");
      guardedWrite(path.join(root, amendment.target), replacement, undefined, {
        NOMARK_METHOD_TRUST_ROOT: options["trust-root"], NOMARK_METHOD_AMENDMENT: options.amendment,
        NOMARK_METHOD_GRANT: options.grant,
      });
      S.appendEvent(root, {event:"amendment_applied",amendment_id:amendment.id,production_authorised:false});
      console.log(C.canonical({status:"amendment_applied",amendment_id:amendment.id})); return;
    }
    if (command === "propose") {
      const input = S.readRecord(options.input);
      const original = S.parentBytes(root, input.parent_commit, input.target);
      candidate = C.freeze(input, original); S.checkCandidate(root, candidate);
      S.retain(root, "candidates", candidate);
      S.appendEvent(root, { event: "proposed", candidate_id: candidate.id, parent_commit: candidate.parent_commit });
      console.log(C.canonical(candidate)); return;
    }
    if (!["verify", "apply-shadow"].includes(command)) C.fail("choose propose, verify, apply-shadow, apply-amendment or contract-hash");
    candidate = C.validateCandidate(S.readRecord(options.candidate));
    const trust = S.loadTrust(root, options["trust-root"]);
    const oracle = S.readRecord(options.oracle);
    S.checkCandidate(root, candidate, oracle.payload?.proposal_commit);
    const verdict = command === "apply-shadow"
      ? S.applyShadow(root, candidate, oracle, S.readRecord(options.grant), trust)
      : C.verifyOracle(candidate, oracle, trust);
    S.retain(root, "selections", verdict);
    S.appendEvent(root, { event: "selection", verdict });
    console.log(C.canonical(verdict));
    if (verdict.status !== "shadow_eligible") process.exitCode = 1;
  } catch (error) {
    const record = { event: "blocked", candidate_id: candidate?.id || null, reason: String(error.message), production_authorised: false };
    S.retain(root, "rejections", record); S.appendEvent(root, record); throw error;
  }
}
if (require.main === module) {
  try { main(); } catch (e) { console.error(e.message); process.exitCode = 2; }
}
module.exports = { main, classify, external };
