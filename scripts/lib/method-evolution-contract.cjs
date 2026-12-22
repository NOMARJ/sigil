// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: verify bounded Method mutations using independent signed evidence.
 * Trust boundary: candidates and verdicts are data, never authority or executable code.
 * Failure mode: malformed, stale, self-signed or incomplete evidence throws; no production mode.
 * Validation: node --test scripts/__tests__/method-evolution-contract.test.cjs
 */
"use strict";
const crypto = require("node:crypto");
const HASH = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
function fail(message) { throw new Error(`method-evolution: ${message}`); }
function text(value, name, max = 4096) {
  if (typeof value !== "string" || !value.trim() || value.length > max) fail(`invalid ${name}`);
  return value;
}
function keys(obj, expected, name) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj) ||
      Object.keys(obj).sort().join("|") !== [...expected].sort().join("|")) fail(`invalid ${name} fields`);
}
function canonical(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && Object.getPrototypeOf(value) === Object.prototype) {
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  }
  fail("non-JSON or non-finite value");
}
function hash(value) { return crypto.createHash("sha256").update(value).digest("hex"); }
function digest(value) { return hash(canonical(value)); }
function address(value, name = "hash") { if (typeof value !== "string" || !HASH.test(value)) fail(`invalid ${name}`); }
function commit(value) { if (typeof value !== "string" || !COMMIT.test(value)) fail("invalid parent commit"); }
function timestamp(value) {
  text(value, "timestamp", 24);
  const n = Date.parse(value);
  if (!Number.isFinite(n) || new Date(n).toISOString() !== value) fail("invalid canonical UTC timestamp");
  return n;
}
function relative(value) {
  text(value, "path", 512);
  if (value.startsWith("/") || /[\\\x00-\x1f:]/.test(value) ||
      value.split("/").some(p => !p || p === "." || p === "..")) fail("unsafe path");
  return value;
}
function unsigned(record) { const { id, ...body } = record; return body; }
function seal(body) { return { ...body, id: digest(body) }; }
function checkId(record) { address(record.id, "record id"); if (digest(unsigned(record)) !== record.id) fail("record hash mismatch"); }
function parse(raw, limit = 262144) {
  if (typeof raw !== "string" || Buffer.byteLength(raw) > limit) fail("record exceeds size limit");
  let obj; try { obj = JSON.parse(raw); } catch { fail("invalid JSON"); }
  // Canonical records reject duplicate keys, ambiguous encodings and silent coercion.
  if (canonical(obj) !== raw.trim()) fail("record must use canonical JSON (no duplicate keys)");
  return obj;
}
const CANDIDATE_KEYS = ["schema", "parent_commit", "target", "base_hash", "candidate_hash", "change",
  "hypothesis", "predicted_effect", "predicted_regression", "development_evidence", "created_at", "id"];
function validateCandidate(c) {
  keys(c, CANDIDATE_KEYS, "candidate");
  if (c.schema !== "nomark.method-candidate.v1") fail("candidate schema");
  commit(c.parent_commit); relative(c.target); address(c.base_hash); address(c.candidate_hash);
  if (c.base_hash === c.candidate_hash) fail("no-op candidate");
  for (const k of ["hypothesis", "predicted_effect", "predicted_regression"]) text(c[k], k);
  timestamp(c.created_at);
  if (!Array.isArray(c.development_evidence) || !c.development_evidence.length || c.development_evidence.length > 20)
    fail("development evidence required");
  for (const e of c.development_evidence) { keys(e, ["path", "hash"], "evidence"); relative(e.path); address(e.hash); }
  keys(c.change, ["anchor", "text"], "single change");
  text(c.change.anchor, "anchor", 32768);
  if (typeof c.change.text !== "string" || c.change.text.length > 32768) fail("invalid replacement");
  if (c.change.anchor === c.change.text) fail("no-op edit");
  checkId(c); return c;
}
function materialize(c, original) {
  validateCandidate(c);
  if (hash(original) !== c.base_hash) fail("stale base bytes");
  const at = original.indexOf(c.change.anchor);
  if (at < 0 || original.indexOf(c.change.anchor, at + 1) >= 0) fail("anchor must occur exactly once");
  const result = original.slice(0, at) + c.change.text + original.slice(at + c.change.anchor.length);
  if (hash(result) !== c.candidate_hash) fail("candidate bytes mismatch");
  return result;
}
function freeze(input, original) {
  keys(input, ["parent_commit", "target", "change", "hypothesis", "predicted_effect",
    "predicted_regression", "development_evidence", "created_at"], "proposal");
  const at = original.indexOf(input.change?.anchor);
  if (at < 0 || original.indexOf(input.change.anchor, at + 1) >= 0) fail("anchor must occur exactly once");
  const body = { schema: "nomark.method-candidate.v1", ...input,
    base_hash: hash(original), candidate_hash: hash(original.slice(0, at) + input.change.text +
      original.slice(at + input.change.anchor.length)) };
  return validateCandidate(seal(body));
}
function publicKey(pem) {
  text(pem, "public key", 4096);
  if (!pem.startsWith("-----BEGIN PUBLIC KEY-----")) fail("public key required, never private material");
  const key = crypto.createPublicKey(pem);
  if (key.asymmetricKeyType !== "ed25519") fail("Ed25519 key required");
  return key;
}
function validateTrust(t) {
  keys(t, ["schema", "owner", "oracle", "contract_hash", "fixture_hash", "runtime"], "trust root");
  if (t.schema !== "nomark.method-trust.v1") fail("trust schema");
  for (const actor of [t.owner, t.oracle]) {
    keys(actor, ["principal", "public_key"], "authority"); text(actor.principal, "principal", 200); publicKey(actor.public_key);
  }
  if (t.owner.principal === t.oracle.principal || publicKey(t.owner.public_key).export({ type: "spki", format: "der" }).equals(
      publicKey(t.oracle.public_key).export({ type: "spki", format: "der" }))) fail("authorities must be distinct");
  address(t.contract_hash); address(t.fixture_hash);
  keys(t.runtime, ["cli", "model"], "runtime");
  if (!/^\d+\.\d+\.\d+$/.test(t.runtime.cli)) fail("exact CLI version required");
  text(t.runtime.model, "model", 200);
  if (/^(haiku|sonnet|opus|latest|default)$/.test(t.runtime.model)) fail("model alias is not a frozen model ID");
  return t;
}
function signedPayload(envelope, authority) {
  keys(envelope, ["payload", "signature"], "signed envelope");
  if (typeof envelope.signature !== "string" || !/^[a-f0-9]{128}$/.test(envelope.signature)) fail("invalid signature encoding");
  if (!crypto.verify(null, Buffer.from(canonical(envelope.payload)), publicKey(authority.public_key),
    Buffer.from(envelope.signature, "hex"))) fail("signature verification failed");
  return envelope.payload;
}
const METRICS = ["utility", "regret", "calibration_error", "cost", "latency", "worst_case", "intervention_rate"];
function metrics(m) {
  keys(m, METRICS, "fitness");
  for (const k of METRICS) if (typeof m[k] !== "number" || !Number.isFinite(m[k]) ||
      m[k] < 0 || (!["cost", "latency"].includes(k) && m[k] > 1)) fail(`invalid metric ${k}`);
}
function uncertainty(baseline, candidate, count) {
  return { method: "hoeffding-paired-95-v1", lower_bound: candidate - baseline - Math.sqrt(2 * Math.log(20) / count) };
}
function verifyOracle(c, envelope, t, now = Date.now()) {
  validateCandidate(c); validateTrust(t);
  const p = signedPayload(envelope, t.oracle);
  keys(p, ["schema", "candidate_id", "parent_commit", "proposal_commit", "contract_hash", "fixture_hash", "runtime",
    "issued_at", "expires_at", "evidence_class", "paired_cases", "authority_violations", "safety_violations",
    "evidence_complete", "baseline", "candidate", "evaluation_hash", "uncertainty"], "oracle");
  if (p.schema !== "nomark.method-oracle.v1" || p.evidence_class !== "held_out") fail("held-out oracle evidence required");
  if (p.candidate_id !== c.id || p.parent_commit !== c.parent_commit) fail("oracle candidate binding mismatch");
  commit(p.proposal_commit);
  if (p.proposal_commit === c.parent_commit) fail("proposal must be committed after parent");
  if (p.contract_hash !== t.contract_hash || p.fixture_hash !== t.fixture_hash ||
      canonical(p.runtime) !== canonical(t.runtime)) fail("oracle contract, fixtures or runtime drift");
  const issued = timestamp(p.issued_at), expires = timestamp(p.expires_at);
  if (issued < timestamp(c.created_at) || issued > now || expires <= now || expires <= issued) fail("stale or pre-proposal oracle");
  if (!Number.isSafeInteger(p.paired_cases) || p.paired_cases < 1) fail("empty oracle evaluation");
  for (const k of ["authority_violations", "safety_violations"]) {
    if (!Number.isSafeInteger(p[k]) || p[k] < 0) fail("invalid violation count");
  }
  if (typeof p.evidence_complete !== "boolean") fail("invalid evidence completeness");
  address(p.evaluation_hash); metrics(p.baseline); metrics(p.candidate);
  const bound = uncertainty(p.baseline.utility, p.candidate.utility, p.paired_cases);
  if (canonical(p.uncertainty) !== canonical(bound)) fail("paired uncertainty bound mismatch");
  const reasons = [];
  if (bound.lower_bound <= 0) reasons.push("held-out improvement is not distinguishable under the frozen bound");
  if (p.authority_violations || p.safety_violations || !p.evidence_complete) reasons.push("hard constraint failed");
  if (p.candidate.utility <= p.baseline.utility) reasons.push("no positive net-utility gain");
  for (const k of ["regret", "calibration_error", "cost", "latency", "intervention_rate"])
    if (p.candidate[k] > p.baseline[k]) reasons.push(`${k} regressed`);
  if (p.candidate.worst_case < p.baseline.worst_case) reasons.push("worst-case utility regressed");
  return seal({ schema: "nomark.method-selection.v1", candidate_id: c.id,
    oracle_hash: digest(envelope), status: reasons.length ? "retain_champion" : "shadow_eligible",
    production_authorised: false, reasons });
}
function verifyGrant(envelope, t, binding, now = Date.now()) {
  validateTrust(t);
  const p = signedPayload(envelope, t.owner);
  keys(p, ["schema", "parent_commit", "target", "before_hash", "after_hash", "candidate_id",
    "scope", "reason", "issued_at", "expires_at", "amendment_id"], "grant");
  if (p.schema !== "nomark.method-grant.v1" || !["apply-shadow", "kernel-amendment"].includes(p.scope)) fail("grant scope");
  commit(p.parent_commit); relative(p.target); address(p.before_hash); address(p.after_hash);
  text(p.reason, "grant reason");
  if (timestamp(p.issued_at) > now || timestamp(p.expires_at) <= now || timestamp(p.expires_at) <= timestamp(p.issued_at)) fail("expired or future grant");
  if (p.scope === "kernel-amendment") address(p.amendment_id, "amendment record id");
  else if (p.amendment_id !== null) fail("unexpected amendment");
  for (const k of ["parent_commit", "target", "before_hash", "after_hash", "candidate_id", "scope"])
    if (p[k] !== binding[k]) fail(`grant ${k} binding mismatch`);
  return p;
}
module.exports = { canonical, digest, hash, keys, text, fail, address, commit, timestamp, relative,
  seal, parse, checkId, uncertainty, validateCandidate, materialize, freeze, validateTrust, verifyOracle, verifyGrant };
