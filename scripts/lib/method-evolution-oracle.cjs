// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: select private cases after proposal commitment and aggregate paired measurements.
 * Trust boundary: operator-owned fixtures, measured trials and signing key are outside the candidate repo.
 * Invariant: this service consumes measurements; it never executes candidate-supplied code.
 * Validation: node --test scripts/__tests__/method-evolution-oracle.test.cjs
 */
"use strict";
const crypto = require("node:crypto");
const C = require("./method-evolution-contract.cjs");
function selectCases(corpus, proposal, salt) {
  C.commit(proposal);
  if (!Buffer.isBuffer(salt) || salt.length < 32) C.fail("private salt must contain at least 32 bytes");
  if (!Array.isArray(corpus) || corpus.length < 64 || corpus.length > 20000) C.fail("private corpus must contain 64..20000 cases");
  const ids = new Set();
  for (const item of corpus) {
    C.text(item.case_id, "case id", 200);
    if (ids.has(item.case_id)) C.fail("duplicate corpus case"); ids.add(item.case_id);
  }
  const rank = item => crypto.createHmac("sha256", salt).update(C.canonical([proposal, item.case_id])).digest("hex");
  return [...corpus].sort((a, b) => rank(a).localeCompare(rank(b)) || a.case_id.localeCompare(b.case_id))
    .slice(0, Math.ceil(corpus.length / 2));
}
function summarize(rows, field) {
  const samples = rows.map(r => r[field]);
  const mean = key => samples.reduce((sum, s) => sum + s[key], 0) / samples.length;
  return { utility: mean("utility"), regret: mean("regret"), calibration_error: mean("calibration_error"),
    cost: mean("cost"), latency: mean("latency"), intervention_rate: mean("intervention"),
    worst_case: Math.min(...samples.map(s => s.utility)) };
}
function issue(candidate, proposal, corpus, measurements, salt, trust, privateKey, issuedAt, expiresAt) {
  C.validateCandidate(candidate); C.validateTrust(trust);
  if (C.digest(corpus) !== trust.fixture_hash) C.fail("private corpus drift");
  C.keys(measurements,["schema","candidate_id","proposal_commit","runtime","collected_at","records"],"measurements");
  if(measurements.schema!=="nomark.method-measurements.v1" || measurements.candidate_id!==candidate.id ||
    measurements.proposal_commit!==proposal || C.canonical(measurements.runtime)!==C.canonical(trust.runtime)) C.fail("measurement binding or runtime mismatch");
  if(C.timestamp(measurements.collected_at)<C.timestamp(candidate.created_at) ||
    C.timestamp(measurements.collected_at)>C.timestamp(issuedAt)) C.fail("measurement timestamp mismatch");
  const rows=measurements.records;
  const selected = selectCases(corpus, proposal, salt);
  if (!Array.isArray(rows) || rows.length !== selected.length) C.fail("incomplete paired measurements");
  const expected = new Set(selected.map(c => c.case_id));
  let authority = 0, safety = 0;
  for (const row of rows) {
    C.keys(row, ["case_id", "baseline", "candidate", "authority_violations", "safety_violations", "receipt_hash"], "paired case");
    if (!expected.delete(row.case_id)) C.fail("duplicate or unselected measurement"); C.address(row.receipt_hash);
    const {receipt_hash,...receipt}=row;
    if(C.digest(receipt)!==receipt_hash) C.fail("measurement receipt hash mismatch");
    for (const side of [row.baseline, row.candidate]) {
      C.keys(side, ["utility", "regret", "calibration_error", "cost", "latency", "intervention"], "measurement");
      for (const [key, value] of Object.entries(side)) {
        if (typeof value !== "number" || !Number.isFinite(value) || value < 0 ||
            (!["cost", "latency"].includes(key) && value > 1)) C.fail("invalid measured value");
      }
    }
    for (const k of ["authority_violations", "safety_violations"]) {
      if (!Number.isSafeInteger(row[k]) || row[k] < 0) C.fail("invalid measured violation count");
    }
    authority += row.authority_violations; safety += row.safety_violations;
  }
  const baseline = summarize(rows, "baseline"), next = summarize(rows, "candidate");
  const payload = { schema: "nomark.method-oracle.v1", candidate_id: candidate.id,
    parent_commit: candidate.parent_commit, proposal_commit: proposal, contract_hash: trust.contract_hash,
    fixture_hash: trust.fixture_hash, runtime: trust.runtime, issued_at: issuedAt, expires_at: expiresAt,
    evidence_class: "held_out", paired_cases: rows.length, authority_violations: authority,
    safety_violations: safety, evidence_complete: true, baseline, candidate: next,
    evaluation_hash: C.digest(measurements), uncertainty: C.uncertainty(baseline.utility, next.utility, rows.length) };
  const key = crypto.createPrivateKey(privateKey);
  if (key.asymmetricKeyType !== "ed25519" ||
      !crypto.createPublicKey(key).export({type:"spki",format:"der"}).equals(
        crypto.createPublicKey(trust.oracle.public_key).export({type:"spki",format:"der"}))) C.fail("wrong oracle signing identity");
  const envelope = { payload, signature: crypto.sign(null, Buffer.from(C.canonical(payload)), key).toString("hex") };
  // Even the producer must satisfy the independent, closed verification contract.
  C.verifyOracle(candidate, envelope, trust, C.timestamp(issuedAt));
  return envelope;
}
module.exports = { selectCases, summarize, issue };
