#!/usr/bin/env node
/**
 * Wave heartbeat emitter (F-058 / US-002).
 *
 * A /wave child emits one-line status records to its unit's status.jsonl. The
 * parent's Context Firewall (US-001) allows reading status.jsonl; never the
 * child transcript. Records are schema-validated and the free-text summary is
 * passed through the canonical secret-redaction floor before it lands on disk.
 *
 * Library:  emit(record, opts) → { record, path }
 * CLI:      node wave-heartbeat.cjs --run <id> --unit <id> --type <feature|bugfix>
 *                                   --phase <phase> [--cost <n>] [--summary "..."] [--exit <n>]
 */
"use strict";

const fs = require("fs");
const path = require("path");

const { redactSecrets } = require("./thinking-capture.cjs");

const SCHEMA_PATH = path.join(__dirname, "..", ".nomark", "schemas", "wave-status.json");
const SUMMARY_MAX = 120;

function loadEnums() {
  const schema = JSON.parse(fs.readFileSync(SCHEMA_PATH, "utf8"));
  return {
    type: schema.properties.type.enum,
    phase: schema.properties.phase.enum,
  };
}

function validate(record) {
  const errors = [];
  const enums = loadEnums();
  const reqStr = (k) => {
    if (typeof record[k] !== "string" || record[k].length === 0) errors.push(`${k} must be a non-empty string`);
  };
  if (typeof record.ts !== "string" || Number.isNaN(Date.parse(record.ts))) errors.push("ts must be an ISO-8601 string");
  reqStr("run_id");
  reqStr("unit_id");
  if (!enums.type.includes(record.type)) errors.push(`type must be one of ${enums.type.join("|")}`);
  if (!enums.phase.includes(record.phase)) errors.push(`phase must be one of ${enums.phase.join("|")}`);
  if (typeof record.cost_usd !== "number" || record.cost_usd < 0) errors.push("cost_usd must be a number >= 0");
  if (typeof record.last_action_summary !== "string") errors.push("last_action_summary must be a string");
  else if (record.last_action_summary.length > SUMMARY_MAX) errors.push(`last_action_summary exceeds ${SUMMARY_MAX} chars`);
  if (record.exit_code !== undefined && !Number.isInteger(record.exit_code)) errors.push("exit_code must be an integer");
  return { ok: errors.length === 0, errors };
}

function statusPathFor(runId, unitId, baseDir) {
  const root = baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
  return path.join(root, runId, "units", unitId, "status.jsonl");
}

/**
 * Build, validate, redact, and append a heartbeat record. `opts.baseDir`
 * overrides the orchestrate root (defaults to {cwd}/.nomark/orchestrate).
 */
function emit(input, opts = {}) {
  const summaryRaw = String(input.last_action_summary ?? input.summary ?? "");
  const redacted = redactSecrets(summaryRaw).slice(0, SUMMARY_MAX);
  const record = {
    ts: input.ts || new Date().toISOString(),
    run_id: input.run_id ?? input.runId,
    unit_id: input.unit_id ?? input.unitId,
    type: input.type,
    phase: input.phase,
    cost_usd: typeof input.cost_usd === "number" ? input.cost_usd : Number(input.cost_usd ?? 0) || 0,
    last_action_summary: redacted,
  };
  if (input.exit_code !== undefined) record.exit_code = Number(input.exit_code);

  const result = validate(record);
  if (!result.ok) throw new Error(`invalid heartbeat: ${result.errors.join("; ")}`);

  const outPath = statusPathFor(record.run_id, record.unit_id, opts.baseDir);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.appendFileSync(outPath, JSON.stringify(record) + "\n");
  return { record, path: outPath };
}

module.exports = { emit, validate, statusPathFor, loadEnums, SUMMARY_MAX };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (name) => {
    const i = argv.indexOf(`--${name}`);
    return i !== -1 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : undefined;
  };
  try {
    const { record, path: p } = emit({
      run_id: flag("run") || process.env.WAVE_RUN_ID,
      unit_id: flag("unit") || process.env.WAVE_UNIT_ID,
      type: flag("type") || "feature",
      phase: flag("phase") || "build",
      cost_usd: flag("cost") !== undefined ? Number(flag("cost")) : 0,
      last_action_summary: flag("summary") || "",
      exit_code: flag("exit") !== undefined ? Number(flag("exit")) : undefined,
    });
    console.log(JSON.stringify({ ok: true, path: p, record }));
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
