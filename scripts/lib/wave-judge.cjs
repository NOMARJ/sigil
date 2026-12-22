// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: admit an independent review only for an owner-qualified grader and its exact work.
 * Trust boundary: launcher pins the owner key; a separate reviewer host signs actual observations.
 * Failure mode: legacy, mismatched, expired, malformed and unavailable evidence throws.
 * Validation: node scripts/__tests__/wave-enforcer-brief.test.cjs
 */
"use strict";
const crypto = require("node:crypto");
const C = require("./method-evolution-contract.cjs");
const { fingerprint, developerFamily } = require("./grader-identity.cjs");
const { assertBounded, redactVerdict } = require("../wave-trust.cjs");
const cases = ["none", "S0", "S1", "S2", "S3", "S4"];
const CERT = "nomark.wave-calibration.v1",
  REVIEW = "nomark.wave-review.v1",
  OVERRIDE = "nomark.wave-exception.v1";
function requireThat(ok, message) {
  if (!ok) throw new Error(message);
}
function publicKey(pem) {
  requireThat(typeof pem === "string" && pem.includes("BEGIN PUBLIC KEY"), "missing pinned public key");
  const key = crypto.createPublicKey(pem);
  requireThat(key.asymmetricKeyType === "ed25519", "Ed25519 public key required");
  return key;
}
function sign(payload, privateKey) {
  const key = crypto.createPrivateKey(privateKey);
  requireThat(key.asymmetricKeyType === "ed25519", "Ed25519 signing key required");
  return { payload, signature: crypto.sign(null, Buffer.from(C.canonical(payload)), key).toString("base64") };
}
function verify(envelope, pem, schema, now = Date.now()) {
  C.keys(envelope, ["payload", "signature"], "signed Wave envelope");
  const p = envelope.payload;
  requireThat(
    p &&
      p.schema === schema &&
      typeof envelope.signature === "string" &&
      /^[a-zA-Z0-9+/]{86}==$/.test(envelope.signature),
    "invalid Wave envelope",
  );
  requireThat(
    crypto.verify(
      null,
      Buffer.from(C.canonical(p)),
      publicKey(pem),
      Buffer.from(envelope.signature, "base64"),
    ),
    "untrusted Wave signature",
  );
  requireThat(C.timestamp(p.issued_at) <= now && C.timestamp(p.expires_at) > now, "Wave receipt inactive");
  return p;
}
function lower95(correct, n) {
  const z = 1.959963984540054,
    p = correct / n,
    zz = z * z;
  return (p + zz / (2 * n) - z * Math.sqrt((p * (1 - p) + zz / (4 * n)) / n)) / (1 + zz / n);
}
function grade(corpus, observations, judgeId) {
  C.keys(corpus, ["split", "label_reviewer", "labels_frozen_at", "cases"], "held-out corpus");
  requireThat(corpus.split === "held-out", "independent held-out split required");
  C.text(corpus.label_reviewer, "human adjudicator", 200);
  const frozenAt = C.timestamp(corpus.labels_frozen_at);
  const labels = corpus.cases;
  requireThat(
    Array.isArray(labels) &&
      labels.length &&
      Array.isArray(observations) &&
      observations.length === labels.length,
    "incomplete held-out calibration",
  );
  const results = new Map();
  for (const row of observations) {
    C.keys(row, ["id", "judge_id", "observed", "measured_at"], "observation");
    requireThat(
      C.timestamp(row.measured_at) >= frozenAt &&
        row.judge_id === judgeId &&
        !results.has(row.id) &&
        (row.observed === null || cases.includes(row.observed)),
      "mixed, duplicate or invalid calibration observation",
    );
    results.set(row.id, row.observed);
  }
  const confusion = Object.fromEntries(
    cases.map((key) => [key, Object.fromEntries([...cases, "error"].map((v) => [v, 0]))]),
  );
  const evidenceSeen = new Set();
  for (const row of labels) {
    C.keys(row, ["id", "expected", "source_ref", "evidence_sha256"], "private label");
    C.address(row.evidence_sha256);
    requireThat(!evidenceSeen.has(row.evidence_sha256), "duplicate calibration evidence");
    evidenceSeen.add(row.evidence_sha256);
    C.text(row.id, "case ID", 200);
    C.text(row.source_ref, "owner evidence reference", 1024);
    requireThat(
      cases.includes(row.expected) && results.has(row.id),
      "missing, invalid or duplicate held-out label",
    );
    confusion[row.expected][results.get(row.id) ?? "error"]++;
    results.delete(row.id);
  }
  return confusion;
}
function metrics(confusion, policy) {
  C.keys(
    policy,
    ["heldout_digest", "min_per_class", "min_lower95", "max_critical_undercalls"],
    "owner calibration policy",
  );
  requireThat(
    Number.isSafeInteger(policy.min_per_class) &&
      policy.min_per_class > 0 &&
      Number.isFinite(policy.min_lower95) &&
      policy.min_lower95 > 0 &&
      policy.min_lower95 <= 1 &&
      Number.isSafeInteger(policy.max_critical_undercalls) &&
      policy.max_critical_undercalls >= 0,
    "invalid calibration policy",
  );
  C.address(policy.heldout_digest);
  C.keys(confusion, cases, "calibration classes");
  const byClass = {};
  let criticalUndercalls = 0;
  for (const [severity, index] of cases.map((x, i) => [x, i])) {
    const counts = confusion[severity];
    C.keys(counts, [...cases, "error"], "calibration cells");
    requireThat(
      Object.values(counts).every((n) => Number.isSafeInteger(n) && n >= 0),
      "invalid calibration counts",
    );
    const n = Object.values(counts).reduce((a, b) => a + b, 0);
    requireThat(
      Number.isSafeInteger(n) && n >= policy.min_per_class,
      "insufficient held-out coverage for " + severity,
    );
    const correct = counts[severity],
      lower = lower95(correct, n);
    byClass[severity] = { n, correct, lower95: lower };
    requireThat(lower >= policy.min_lower95, "held-out accuracy below policy for " + severity);
    if (index >= cases.indexOf("S3"))
      criticalUndercalls += counts.error + cases.slice(0, index).reduce((sum, k) => sum + counts[k], 0);
  }
  requireThat(
    criticalUndercalls <= policy.max_critical_undercalls,
    "critical undercalls exceed calibration policy",
  );
  return { by_class: byClass, critical_undercalls: criticalUndercalls };
}
function qualify(
  { identity, reviewer_public_key, corpus, observations, policy, issued_at, expires_at },
  key,
) {
  publicKey(reviewer_public_key);
  developerFamily(identity.vendor);
  const judge_id = fingerprint(identity);
  requireThat(
    C.digest(corpus) === policy.heldout_digest,
    "held-out labels differ from approved policy digest",
  );
  const confusion = grade(corpus, observations, judge_id);
  requireThat(
    observations.every((row) => C.timestamp(row.measured_at) <= C.timestamp(issued_at)),
    "observation postdates certificate",
  );
  metrics(confusion, policy);
  return sign(
    {
      schema: CERT,
      identity,
      judge_id,
      reviewer_public_key,
      corpus_digest: C.digest(corpus),
      observations_digest: C.digest(observations),
      confusion,
      policy,
      issued_at,
      expires_at,
    },
    key,
  );
}
function qualification(cert, owner, now) {
  const p = verify(cert, owner, CERT, now);
  C.keys(
    p,
    [
      "schema",
      "identity",
      "judge_id",
      "reviewer_public_key",
      "corpus_digest",
      "observations_digest",
      "confusion",
      "policy",
      "issued_at",
      "expires_at",
    ],
    "calibration",
  );
  developerFamily(p.identity.vendor);
  requireThat(p.judge_id === fingerprint(p.identity), "grader fingerprint mismatch");
  C.address(p.corpus_digest);
  C.address(p.observations_digest);
  requireThat(p.corpus_digest === p.policy.heldout_digest, "qualification corpus mismatch");
  requireThat(
    !publicKey(p.reviewer_public_key).equals(publicKey(owner)),
    "owner and reviewer keys must be independent",
  );
  metrics(p.confusion, p.policy);
  return p;
}
function cleanReview(self, breaches) {
  requireThat(
    self &&
      Array.isArray(breaches) &&
      typeof self.clean === "boolean" &&
      self.clean === (self.breaches?.length === 0),
    "missing or inconsistent trust verdict",
  );
  assertBounded(self);
  for (const b of breaches) {
    C.text(b?.rule, "rule", 300);
    C.text(b?.evidence_ref, "evidence ref", 1024);
  }
  return assertBounded({ ...self, breaches, clean: breaches.length === 0 });
}
function validSubject(run, unit) {
  requireThat(
    typeof run === "string" &&
      typeof unit === "string" &&
      /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(run) &&
      /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(unit),
    "invalid Wave subject",
  );
}
function subject(run, unit, report) {
  validSubject(run, unit);
  requireThat(
    report && report.unit_id === unit && report.status === "done",
    "missing completed report for unit",
  );
  return { run_id: run, unit_id: unit, report_hash: C.digest(report) };
}
function reviewPayload({
  run_id,
  unit_id,
  report,
  self,
  identity,
  worker_vendor,
  basis,
  breaches,
  issued_at,
  expires_at,
}) {
  const bind = subject(run_id, unit_id, report);
  requireThat(self?.run_id === run_id && self.unit_id === unit_id, "self-report subject mismatch");
  C.text(basis, "checkable evidence basis", 300);
  requireThat(redactVerdict(basis) === basis, "redact sensitive material in review basis");
  C.text(worker_vendor, "worker vendor", 200);
  requireThat(
    developerFamily(worker_vendor) !== developerFamily(identity.vendor),
    "same-vendor review",
  );
  const final = cleanReview(self, breaches);
  return {
    schema: REVIEW,
    ...bind,
    judge_id: fingerprint(identity),
    worker_vendor,
    before_hash: C.digest(self),
    after_hash: C.digest(final),
    basis,
    breaches: final.breaches,
    issued_at,
    expires_at,
  };
}
function verifyDecision(
  bundle,
  run,
  unit,
  report,
  self,
  phase = "apply",
  owner = process.env.NOMARK_OWNER_PUBLIC_KEY_PEM,
  now = Date.now(),
) {
  requireThat(bundle && ["apply", "gate"].includes(phase), "missing grader qualification or invalid phase");
  const bind = subject(run, unit, report);
  requireThat(self && self.run_id === run && self.unit_id === unit, "mismatched Wave self-report");
  assertBounded(self);
  const override = bundle.override;
  let p,
    judge_id = null;
  if (override) {
    C.keys(bundle, ["override"], "owner exception");
    p = verify(override, owner, OVERRIDE, now);
    C.keys(
      p,
      ["schema", "run_id", "unit_id", "report_hash", "trust_hash", "reason", "issued_at", "expires_at"],
      "exception",
    );
    C.text(p.reason, "owner exception reason", 300);
    requireThat(p.trust_hash === C.digest(self), "owner exception trust mismatch");
  } else {
    C.keys(bundle, ["qualification", "review"], "qualified review");
    const cert = qualification(bundle.qualification, owner, now);
    p = verify(bundle.review, cert.reviewer_public_key, REVIEW, now);
    C.keys(
      p,
      [
        "schema",
        "run_id",
        "unit_id",
        "report_hash",
        "judge_id",
        "worker_vendor",
        "before_hash",
        "after_hash",
        "basis",
        "breaches",
        "issued_at",
        "expires_at",
      ],
      "review",
    );
    judge_id = cert.judge_id;
    C.text(p.basis, "checkable basis", 300);
    requireThat(redactVerdict(p.basis) === p.basis, "redact sensitive material in review basis");
    C.text(p.worker_vendor, "worker vendor", 200);
    requireThat(
      developerFamily(p.worker_vendor) !== developerFamily(cert.identity.vendor) &&
        p.judge_id === judge_id,
      "grader independence or identity mismatch",
    );
    requireThat(C.timestamp(p.issued_at) >= C.timestamp(cert.issued_at), "review predates qualification");
    const final = cleanReview(self, p.breaches);
    requireThat(
      C.digest(final) === p.after_hash &&
        (phase === "gate"
          ? C.digest(self) === p.after_hash
          : [p.before_hash, p.after_hash].includes(C.digest(self))),
      "signed trust binding mismatch",
    );
  }
  for (const [k, v] of Object.entries(bind)) requireThat(p[k] === v, "review subject or report mismatch");
  return { payload: p, judge_id, overridden: !!override };
}
const WORKFLOW = "nomark.wave-workflow-review.v1";
function workflowPayload({ identity, run_id, worker_vendor, report, review, issued_at, expires_at }) {
  const bind = subject(run_id, report?.unit_id, report);
  C.text(review.summary, "checkable evidence basis", 300);
  C.text(worker_vendor, "worker vendor", 200);
  requireThat(
    developerFamily(worker_vendor) !== developerFamily(identity.vendor),
    "same-vendor review",
  );
  requireThat(
    review.unit_id === report.unit_id &&
      typeof review.real_done === "boolean" &&
      cases.includes(review.breach),
    "invalid Workflow verdict",
  );
  return {
    schema: WORKFLOW,
    ...bind,
    judge_id: fingerprint(identity),
    worker_vendor,
    review_hash: C.digest(review),
    issued_at,
    expires_at,
  };
}
// The trusted host installs this callback. Receipt lookup occurs after each actual
// provider response. A worker's JSON has no access to either verification key.
function workflowReviewer(lookup) {
  return async function qualifyWaveReview(run_id, report, review) {
    const { qualification: cert, review: envelope } = await lookup(run_id, report.unit_id);
    const now = Date.now(),
      q = qualification(cert, process.env.NOMARK_OWNER_PUBLIC_KEY_PEM, now);
    const p = verify(envelope, q.reviewer_public_key, WORKFLOW, now);
    const expected = workflowPayload({
      identity: q.identity,
      worker_vendor: p.worker_vendor,
      run_id,
      report,
      review,
      issued_at: p.issued_at,
      expires_at: p.expires_at,
    });
    requireThat(
      C.canonical(p) === C.canonical(expected) && C.timestamp(p.issued_at) >= C.timestamp(q.issued_at),
      "Workflow attestation mismatch",
    );
    return q.judge_id;
  };
}
module.exports = {
  workflowPayload,
  workflowReviewer,
  validSubject,
  cases,
  sign,
  subject,
  grade,
  metrics,
  qualify,
  qualification,
  cleanReview,
  reviewPayload,
  verifyDecision,
  OVERRIDE,
};
