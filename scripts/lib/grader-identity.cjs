// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
"use strict";
const C = require("./method-evolution-contract.cjs");
const fields = ["vendor", "model_revision", "prompt_sha256", "rubric_sha256", "schema_sha256", "settings"];
// A gateway or CLI label is not evidence of an independent model developer.
// The Wave adapters currently identify these developer families. Unknown or
// composite routing labels can be described for advisory use only.
const families = new Map([
  ["anthropic", "anthropic"], ["claude", "anthropic"],
  ["google", "google"], ["gemini", "google"], ["google-deepmind", "google"],
  ["openai", "openai"], ["codex", "openai"], ["chatgpt", "openai"],
]);
function developerFamily(label) {
  C.text(label, "model developer", 200);
  const family = families.get(label.trim().toLowerCase());
  if (!family) throw Error("unverified model developer family");
  return family;
}
function pinnedRevision(value, vendor) {
  C.text(value, "model_revision", 200);
  if (value !== value.trim() || /\s/.test(value)) return false;
  if (/^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}$/.test(value)) return true;
  if (/(?:^|[-_./:@])(latest|default|rolling|nightly)(?:$|[-_./:@])/i.test(value)) return false;
  const family = families.get(vendor.trim().toLowerCase());
  let model = value;
  if (family === "anthropic") {
    model = model.replace(/^(?:(?:us|eu|apac|global)\.)?anthropic\./, "").replace(/^anthropic\//, "");
    if (!model.startsWith("claude-")) return false;
    model = model.replace(/-v\d+(?::\d+)?$/, "");
    const version = /^claude-(?:haiku|sonnet|opus|fable|mythos)-([1-9]\d?)(?:-(\d{1,2}))?$/.exec(model);
    if (version) return Number(version[1]) >= 5 || (Number(version[1]) === 4 && Number(version[2]) >= 6);
  }
  if (family === "google") {
    model = model.replace(/^(?:models|google)\//, "");
    if (!model.startsWith("gemini-")) return false;
    if (/^gemini-\d+(?:\.\d+)?-(?:flash|pro)(?:-lite)?-00[1-9]$/.test(model)) return true;
  }
  if (family === "openai") {
    model = model.replace(/^openai\//, "");
    if (!/^(?:gpt-|o[1-9](?:-|$)|codex-|chatgpt-)/.test(model)) return false;
  }
  const date = /^[a-zA-Z0-9][a-zA-Z0-9._:/-]*[-@](20\d{2})-?(\d{2})-?(\d{2})$/.exec(model);
  if (!date) return false;
  const iso = date.slice(1).join("-");
  const timestamp = Date.parse(iso + "T00:00:00Z");
  return Number.isFinite(timestamp) && new Date(timestamp).toISOString().slice(0, 10) === iso;
}
function fingerprint(identity) {
  C.keys(identity, fields, "grader identity");
  C.text(identity.vendor, "vendor", 200);
  if (!pinnedRevision(identity.model_revision, identity.vendor)) throw Error("grader requires a supported fixed snapshot or content digest");
  for (const k of ["prompt_sha256", "rubric_sha256", "schema_sha256"]) C.address(identity[k], k);
  if (!identity.settings || Object.getPrototypeOf(identity.settings) !== Object.prototype)
    throw Error("grader settings must be a JSON object");
  if (Buffer.byteLength(C.canonical(identity.settings)) > 8192)
    throw Error("grader settings exceed size limit");
  const vendor = identity.vendor.trim().toLowerCase();
  return C.digest({ schema: "nomark.grader-identity.v1", identity: {
    ...identity, vendor: families.get(vendor) || vendor,
  } });
}
function describeGrader({ vendor, model_revision, prompt, rubric, schema, settings }) {
  const result = { vendor, model_revision, settings };
  for (const [key, bytes] of Object.entries({ prompt, rubric, schema })) {
    if ((!Buffer.isBuffer(bytes) && typeof bytes !== "string") || !bytes.length)
      throw Error("missing grader artifact: " + key);
    result[key + "_sha256"] = C.hash(bytes);
  }
  fingerprint(result);
  return result;
}
module.exports = { fingerprint, describeGrader, developerFamily };
