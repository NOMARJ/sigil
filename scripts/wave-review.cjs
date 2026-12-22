#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Intent: offline operator issuance and verification of qualified Wave review decisions.
// Caller: the label owner or reviewer host under separate custody. No model calls.
// Usage and evidence contracts: docs/reference/wave-review-qualification.md
"use strict";
const fs = require("node:fs"),
  path = require("node:path");
const C = require("./lib/method-evolution-contract.cjs");
const J = require("./lib/wave-judge.cjs");
const { describeGrader, fingerprint } = require("./lib/grader-identity.cjs");
function read(file) {
  const stat = fs.statSync(file);
  if (!stat.isFile() || stat.size > 16 * 1024 * 1024)
    throw Error("require a regular input smaller than 16 MiB");
  return fs.readFileSync(file);
}
const json = (file) => JSON.parse(read(file));
function graderIdentity(file) {
  const spec = json(file);
  for (const key of ["prompt", "rubric", "schema"]) spec[key] = read(path.resolve(path.dirname(file), spec[key]));
  const identity = describeGrader(spec);
  return { identity, judge_id: fingerprint(identity) };
}
function criticEvidence(responseFile, specFile) {
  const bytes = read(responseFile);
  const response = JSON.parse(bytes);
  C.keys(response, ["reason", "evidence_refs", "objection"], "critic observation");
  C.text(response.reason, "critic reason");
  if (!Array.isArray(response.evidence_refs) || !response.evidence_refs.length || response.evidence_refs.length > 20)
    throw Error("provide 1 to 20 source references");
  for (const ref of response.evidence_refs) C.text(ref, "critic source reference", 1024);
  C.text(response.objection, "critic objection");
  const actor = specFile === "-" ? { identity: null, judge_id: null } : graderIdentity(specFile);
  if (actor.identity && /^(unknown|unavailable|unspecified|default|n\/a)$/i.test(actor.identity.vendor.trim()))
    throw Error("unknown critic vendor: use - to record an unidentified source");
  return {
    schema: "nomark.hostile-critic-evidence.v1",
    evidence_class: "advisory",
    response_sha256: C.hash(bytes),
    identity_status: actor.identity ? "identified" : "unknown",
    ...actor,
  };
}
function main(argv) {
  const [command, ...args] = argv;
  let mode = "granted";
  if (command === "apply" && args.length === 6 && args[4] === "--mode") {
    mode = args.pop();
    args.pop();
    if (!["attended", "granted"].includes(mode)) throw Error("--mode must be attended or granted");
  }
  const counts = {
    identity: 1,
    "critic-evidence": 2,
    digest: 1,
    calibrate: 5,
    review: 2,
    "workflow-review": 2,
    override: 2,
    apply: 4,
  };
  if (!Object.hasOwn(counts, command) || args.length !== counts[command])
    throw Error("unknown command or wrong arguments; see docs/reference/wave-review-qualification.md");
  if (command === "digest") return C.digest(json(args[0]));
  if (command === "identity") return graderIdentity(args[0]);
  if (command === "critic-evidence") return criticEvidence(args[0], args[1]);
  if (command === "calibrate") {
    const [spec, labels, observations, policy, key] = args;
    return J.qualify(
      { ...json(spec), corpus: json(labels), observations: json(observations), policy: json(policy) },
      read(key),
    );
  }
  if (command === "apply") {
    const [runId, unitId, base, file] = args;
    const bundle = json(file);
    const result = require("./wave-enforcer-brief.cjs").applyEnforcement(runId, base, {
      unitId,
      mode,
      enforcerVerdict: bundle,
    });
    if (result.blocked) process.exitCode = 1;
    return result;
  }
  const [file, key] = args,
    input = json(file);
  if (command === "review") return J.sign(J.reviewPayload(input), read(key));
  if (command === "workflow-review") return J.sign(J.workflowPayload(input), read(key));
  const { run_id, unit_id, report, self, reason, issued_at, expires_at } = input;
  C.text(reason, "owner exception reason", 300);
  const payload = {
    schema: J.OVERRIDE,
    ...J.subject(run_id, unit_id, report),
    trust_hash: C.digest(self),
    reason,
    issued_at,
    expires_at,
  };
  return J.sign(payload, read(key));
}
if (require.main === module)
  try {
    console.log(JSON.stringify(main(process.argv.slice(2)), null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
module.exports = { main };
