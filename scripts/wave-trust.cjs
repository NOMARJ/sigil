#!/usr/bin/env node
/**
 * Wave bounded trust verdict (F-059 / US-001).
 *
 * The /wave Context Firewall lets the parent read only bounded, structured child
 * artifacts — never a child's transcript. F-059 adds a child's session-end TRUST
 * verdict to that bounded channel as `units/{unit}/trust.json`: a score, an
 * autonomy level, and S0–S4 breach classes only. This module is the gate that
 * keeps the verdict bounded so trust telemetry never becomes a firewall hole:
 *
 *   - validate()      — schema-driven (.nomark/schemas/wave-trust.json,
 *                       additionalProperties:false) → rejects any extra field,
 *                       including a smuggled `transcript` blob.
 *   - redactVerdict() — every string field passes the canonical secret-redaction
 *                       floor (scripts/thinking-capture.cjs#redactSecrets).
 *   - MAX_BYTES cap   — the serialised verdict must be ≤ 4 KB; a transcript-scale
 *                       blob smuggled into an allowed string field is rejected.
 *
 * writeVerdict() applies all three before a byte lands on disk, then writes the
 * verdict to the unit's bounded channel. The firewall allowlist
 * (wave-firewall-assert.cjs) is extended in the same story to accept trust.json.
 *
 * Library:
 *   loadSchema() → schema
 *   validate(verdict) → { ok, errors }
 *   redactVerdict(verdict) → redacted copy
 *   assertBounded(verdict) → redacted verdict | throws (invalid / oversize)
 *   writeVerdict(unitDir, verdict) → trust.json path | throws
 *   readVerdict(unitDir) → verdict
 *
 * CLI:  node wave-trust.cjs validate <trust.json>
 */
"use strict";

const fs = require("fs");
const path = require("path");

const { redactSecrets } = require("./thinking-capture.cjs");

const SCHEMA_PATH = path.join(__dirname, "..", ".nomark", "schemas", "wave-trust.json");
const MAX_BYTES = 4096;
const BREACH_CLASSES = ["S0", "S1", "S2", "S3", "S4"];

let _schema = null;
function loadSchema() {
  if (!_schema) _schema = JSON.parse(fs.readFileSync(SCHEMA_PATH, "utf8"));
  return _schema;
}

function typeOk(val, type) {
  switch (type) {
    case "object":
      return val !== null && typeof val === "object" && !Array.isArray(val);
    case "array":
      return Array.isArray(val);
    case "string":
      return typeof val === "string";
    case "number":
      return typeof val === "number" && !Number.isNaN(val);
    case "boolean":
      return typeof val === "boolean";
    default:
      return true;
  }
}

/**
 * Minimal JSON-schema validator driven by the wave-trust schema. Supports the
 * subset the schema uses: type, required, additionalProperties:false, properties,
 * items, enum. The schema file is the single source of truth — rules are not
 * duplicated here.
 */
function validateNode(val, schema, loc, errors) {
  if (schema.type && !typeOk(val, schema.type)) {
    errors.push(`${loc || "value"} must be of type ${schema.type}`);
    return;
  }
  if (schema.enum && !schema.enum.includes(val)) {
    errors.push(`${loc || "value"} must be one of ${schema.enum.join("|")}`);
  }
  if (schema.type === "object") {
    const props = schema.properties || {};
    const at = (k) => (loc ? `${loc}.${k}` : k);
    for (const req of schema.required || []) {
      if (val[req] === undefined) errors.push(`${at(req)} is required`);
    }
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(val)) {
        if (!(key in props)) errors.push(`${at(key)} is an additional property not allowed`);
      }
    }
    for (const [key, sub] of Object.entries(props)) {
      if (val[key] !== undefined) validateNode(val[key], sub, at(key), errors);
    }
  } else if (schema.type === "array" && schema.items) {
    val.forEach((item, i) => validateNode(item, schema.items, `${loc || "value"}[${i}]`, errors));
  }
}

function validate(verdict) {
  const errors = [];
  validateNode(verdict, loadSchema(), "", errors);
  return { ok: errors.length === 0, errors };
}

function deepRedact(value) {
  if (typeof value === "string") return redactSecrets(value);
  if (Array.isArray(value)) return value.map(deepRedact);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = deepRedact(v);
    return out;
  }
  return value;
}

function redactVerdict(verdict) {
  return deepRedact(verdict);
}

/**
 * Validate → redact → size-cap. Returns the redacted verdict ready to write, or
 * throws. Order matters: schema validation rejects structural smuggling (extra
 * fields); the size cap rejects a transcript-scale blob hidden in an allowed
 * string field — both after redaction has run so the persisted bytes are checked.
 */
function assertBounded(verdict) {
  const v = validate(verdict);
  if (!v.ok) throw new Error(`invalid trust verdict (schema): ${v.errors.join("; ")}`);
  const redacted = redactVerdict(verdict);
  const bytes = Buffer.byteLength(JSON.stringify(redacted), "utf8");
  if (bytes > MAX_BYTES) {
    throw new Error(`trust verdict exceeds size cap: ${bytes} bytes > ${MAX_BYTES} (no transcript-scale data permitted)`);
  }
  return redacted;
}

function trustPathFor(unitDir) {
  return path.join(unitDir, "trust.json");
}

function writeVerdict(unitDir, verdict) {
  const redacted = assertBounded(verdict); // throws BEFORE any write on invalid/oversize
  fs.mkdirSync(unitDir, { recursive: true });
  const outPath = trustPathFor(unitDir);
  fs.writeFileSync(outPath, JSON.stringify(redacted, null, 2) + "\n");
  return outPath;
}

function readVerdict(unitDir) {
  return JSON.parse(fs.readFileSync(trustPathFor(unitDir), "utf8"));
}

// --- Classification (F-059 / US-003) ---

const SEVERITY_RANK = { S0: 0, S1: 1, S2: 2, S3: 3, S4: 4 };
// Autonomy-scaled default thresholds (CHARTER XI gradient): granted (unattended)
// runs gate stricter than attended runs.
const DEFAULT_TRUST_THRESHOLDS = { attended: "S2", granted: "S1" };

function severityRank(cls) {
  return Object.prototype.hasOwnProperty.call(SEVERITY_RANK, cls) ? SEVERITY_RANK[cls] : -1;
}

/** A breach class meets the threshold when its severity is at or above it. */
function meetsThreshold(cls, threshold) {
  const r = severityRank(cls);
  const t = severityRank(threshold);
  return r >= 0 && t >= 0 && r >= t;
}

/**
 * Classify a verdict against a breach threshold (default S2). `blocked` is true
 * when any breach is at/above the threshold; `worstClass` is the most severe
 * breach present (regardless of threshold); `offending` lists the breaches that
 * meet the threshold.
 */
function classifyVerdict(verdict, threshold = "S2") {
  const breaches = verdict && Array.isArray(verdict.breaches) ? verdict.breaches : [];
  const offending = breaches.filter((b) => b && meetsThreshold(b.class, threshold));
  let worstClass = null;
  for (const b of breaches) {
    if (!b) continue;
    if (worstClass === null || severityRank(b.class) > severityRank(worstClass)) worstClass = b.class;
  }
  return { blocked: offending.length > 0, worstClass, offending, threshold };
}

/**
 * Resolve the breach threshold for a run: explicit override > config
 * (wave.trust.threshold, then wave.trust.by_mode[mode]) > autonomy-scaled default.
 */
function resolveThreshold({ mode, explicit, config } = {}) {
  if (explicit && severityRank(explicit) >= 0) return explicit;
  const cfg = (config && config.wave && config.wave.trust) || {};
  if (cfg.threshold && severityRank(cfg.threshold) >= 0) return cfg.threshold;
  const m = mode || "attended";
  const byMode = cfg.by_mode || {};
  if (byMode[m] && severityRank(byMode[m]) >= 0) return byMode[m];
  return DEFAULT_TRUST_THRESHOLDS[m] || "S2";
}

module.exports = {
  SCHEMA_PATH,
  MAX_BYTES,
  BREACH_CLASSES,
  SEVERITY_RANK,
  DEFAULT_TRUST_THRESHOLDS,
  loadSchema,
  validate,
  redactVerdict,
  assertBounded,
  writeVerdict,
  readVerdict,
  trustPathFor,
  severityRank,
  meetsThreshold,
  classifyVerdict,
  resolveThreshold,
};

if (require.main === module) {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === "validate" && arg) {
    const verdict = JSON.parse(fs.readFileSync(arg, "utf8"));
    const r = validate(verdict);
    console.log(JSON.stringify(r, null, 2));
    process.exit(r.ok ? 0 : 1);
  } else {
    console.error("usage: wave-trust.cjs validate <trust.json>");
    process.exit(2);
  }
}
