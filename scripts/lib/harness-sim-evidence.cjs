"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { createHash, randomUUID } = require("node:crypto");
const { spawnSync } = require("node:child_process");
const { computeCalibrationMetrics } = require("./mee-calibration-metrics.cjs");

function digest(bytes) {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function sourceState(root) {
  function read(args) {
    const result = spawnSync("git", ["-C", root, ...args], { encoding: "utf8" });
    return result.status === 0 ? result.stdout.trim() : null;
  }
  const commit = read(["rev-parse", "--verify", "HEAD"]);
  const changes = read(["status", "--porcelain=v1", "--untracked-files=normal"]);
  return { commit, dirty: changes === null ? null : changes.length !== 0 };
}

function corpusDigest(fixtures) {
  // Include filenames, every parsed field and the full corpus before filtering.
  return digest(JSON.stringify(fixtures));
}

function runnerDigest(filename) {
  return digest(JSON.stringify([filename, __filename, require.resolve("./mee-calibration-metrics.cjs")]
    .map(file => digest(fs.readFileSync(file)))));
}

// The live worker is Claude Code. Anthropic's dated model IDs and dateless
// releases starting with 4.6 identify snapshots; earlier short names are aliases.
function pinnedClaudeRevision(id) {
  if (typeof id !== "string") return false;
  const model = id.replace(/^(?:(?:us|eu|apac|global)\.)?anthropic\./, "");
  const legacy = /^claude-3(?:-[0-9])?-(?:haiku|sonnet|opus)(?:-v[0-9]+)?[-@][0-9]{8}(?:-v[0-9]+(?::[0-9]+)?)?$/;
  if (legacy.test(model)) return true;
  const version = /^claude-(?:haiku|sonnet|opus|fable|mythos)-([1-9]\d?)(?:-(\d{1,2}))?(?:[-@](\d{8}))?(?:-v\d+(?::\d+)?)?$/.exec(model);
  return Boolean(version && (version[3] || Number(version[1]) >= 5 ||
    (Number(version[1]) === 4 && Number(version[2]) >= 6)));
}

function resolvedRuntime(runtime) {
  if (!runtime || !/^\d+\.\d+\.\d+(?:[-+].+)?$/.test(runtime.cli_version || "") ||
      !Array.isArray(runtime.reply_models) || !Array.isArray(runtime.usage_models)) return false;
  if (runtime.usage_model_evidence === "observed") {
    if (!runtime.usage_models.length) return false;
  } else if (runtime.usage_model_evidence !== "absent" || runtime.usage_models.length ||
      runtime.unattributed_reply || !runtime.reply_models.length) return false;
  // System/init identifies the configured route. Only assistant replies and
  // per-model token usage identify the model that actually handled the call.
  const models = new Set([...runtime.reply_models, ...runtime.usage_models]);
  return models.size === 1 && pinnedClaudeRevision([...models][0]);
}

function readPredictions(filename, ids) {
  if (!filename) return null;
  const bytes = fs.readFileSync(filename);
  const rows = JSON.parse(bytes);
  if (!rows || typeof rows !== "object" || Array.isArray(rows) ||
      Object.keys(rows).length !== ids.length || ids.some(id =>
        !Object.hasOwn(rows, id) || !Number.isFinite(rows[id]) || rows[id] < 0 || rows[id] > 1)) {
    throw new Error("--predictions requires exactly one pass probability in [0,1] per selected fixture ID");
  }
  return { digest: digest(bytes), probabilities: rows };
}

function scorePredictions(predictions, results) {
  if (!predictions) return null;
  const observed = results.filter(r => r.status === "evaluated").map(r => ({
    confidence: predictions.probabilities[r.id], actual_outcome: r.pass
  }));
  return { observed: observed.length, expected: results.length,
    brier: observed.length ? computeCalibrationMetrics(observed).overall_brier : null };
}

// Reserve the destination before the first provider call. Readers always see
// a complete JSON snapshot, including the last known state on interruption.
function startRecord(filename, record) {
  fs.mkdirSync(path.dirname(filename), { recursive: true });
  fs.writeFileSync(filename, JSON.stringify(record, null, 2), { flag: "wx", mode: 0o600 });
}

function updateRecord(filename, record) {
  const tmp = filename + "." + randomUUID() + ".tmp";
  try {
    fs.writeFileSync(tmp, JSON.stringify(record, null, 2), { flag: "wx", mode: 0o600 });
    fs.renameSync(tmp, filename);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

module.exports = { digest, sourceState, corpusDigest, runnerDigest, pinnedClaudeRevision, resolvedRuntime, readPredictions,
  scorePredictions, startRecord, updateRecord };
