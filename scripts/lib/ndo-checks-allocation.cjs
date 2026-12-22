"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { checkAgentPins } = require("../allocate.cjs");
const { runFinding, listSkillFiles, isGitRepo } = require("./ndo-check-core.cjs");

// A skill delegates when it performs a spawn — names a spawn *mechanism* it
// invokes: the Task tool, a Workflow `agent(` call, or an imperative "spawn a
// subagent". Merely naming a delegation skill/command by name (subagent-dispatch,
// /dispatch) or discussing "Agent Team"/"teammate" as governance subject matter is
// NOT a spawn this skill performs — those name references are stripped before
// matching, and the weak nouns are excluded, so a routing/governance skill that
// only talks about delegation does not trip the law (conservative: a genuine
// spawn — bare "subagent", "Task tool", "agent(" — still fires).
const DELEGATION_NAME_REF = /\bsubagent-dispatch\b|\/dispatch\b|\/wave\b|\/orchestrate\b|\/autopilot\b/gi;
// A spawn is an imperative mechanism reference: the Task tool, a Workflow agent(
// call, or a spawn-qualified subagent ("spawn a subagent", "a fresh subagent").
// Bare "subagent" is excluded — it also appears in discussion ("approve subagent
// DONE claims", "no subagent dispatch"), which is not a spawn the skill performs.
const SPAWN_MARKERS = /\bTask tool\b|\bagent\(|\b(?:spawn(?:s|ing|ed)?|fresh|isolated|new)\b[^.\n]{0,24}\bsub-?agents?\b/i;
// It routes through allocation when it names the scorer, the command, or the guard.
const ALLOCATION_REF = /\/allocate\b|allocate\.cjs|allocation scoring|allocation-guard/i;

/** HR-001 (Law 1): a delegating skill must reference allocation scoring. */
function checkDelegationAllocation(root, req) {
  const out = [];
  for (const file of listSkillFiles(path.join(root, ".claude", "skills"))) {
    const raw = fs.readFileSync(file, "utf8");
    // Strip delegation-skill-name mentions so naming the handler ≠ performing a spawn.
    const spawnText = raw.replace(DELEGATION_NAME_REF, " ");
    if (SPAWN_MARKERS.test(spawnText) && !ALLOCATION_REF.test(raw)) {
      out.push(runFinding(req.severity_if_violated, "SPAWN_NO_ALLOCATION", req, path.relative(root, file), "skill spawns agents but references no allocation scoring (/allocate, allocate.cjs)."));
    }
  }
  return out;
}

/** Load allocation records (skips the empty/absent case; caller decides). */
function loadAllocationRecords(root) {
  const ledgerPath = path.join(root, ".nomark", "metrics", "allocations.jsonl");
  if (!fs.existsSync(ledgerPath)) return { missing: true, records: [], ledgerPath };
  const records = fs
    .readFileSync(ledgerPath, "utf8")
    .split(/\r?\n/)
    .filter(Boolean)
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
  return { missing: false, records, ledgerPath };
}

// Non-allocation event lines (outcomes, tune-apply audits) carry no explanation
// and are not Allocations — they are skipped, not flagged.
const isAllocationRecord = (r) => r && !r.type;

/** HR-003: every recorded Allocation carries a non-empty explanation. */
function checkAllocationExplanation(root, req) {
  const { missing, records, ledgerPath } = loadAllocationRecords(root);
  if (missing) return [runFinding("INFO", "NO_TELEMETRY", req, path.relative(root, ledgerPath), "no allocation telemetry on disk; nothing to check.")];
  const out = [];
  for (const r of records) {
    if (!isAllocationRecord(r)) continue;
    if (typeof r.explanation !== "string" || r.explanation.trim() === "") {
      out.push(runFinding(req.severity_if_violated, "EMPTY_EXPLANATION", req, r.allocation_id || "(no id)", "allocation record has a missing or empty explanation."));
    }
  }
  return out;
}

// F-068 landed the evidence-derived confidence field. Records written before this
// instant predate the field and are exempt; only records demonstrably written after
// the harness gained the capability are held to it (conformance, not retroactive law).
const CONFIDENCE_CUTOFF_TS = "2026-07-14T23:30:00Z";

/**
 * HR-027: every Allocation is a prediction and must carry an evidence-derived numeric
 * confidence. Post-cutoff allocation records lacking a numeric confidence → WARN;
 * pre-cutoff (and undated) records are exempt. Missing telemetry → INFO NO_TELEMETRY.
 */
function checkAllocationConfidence(root, req) {
  const { missing, records, ledgerPath } = loadAllocationRecords(root);
  if (missing) return [runFinding("INFO", "NO_TELEMETRY", req, path.relative(root, ledgerPath), "no allocation telemetry on disk; nothing to check.")];
  const cutoff = Date.parse(CONFIDENCE_CUTOFF_TS);
  const out = [];
  for (const r of records) {
    if (!isAllocationRecord(r)) continue;
    const ts = Date.parse(r.ts);
    if (Number.isNaN(ts) || ts <= cutoff) continue; // undated or pre-F-068 → exempt
    if (typeof r.confidence !== "number") {
      out.push(runFinding(req.severity_if_violated, "ALLOC_NO_CONFIDENCE", req, r.allocation_id || "(no id)", "allocation record written after the F-068 cutoff carries no evidence-derived numeric confidence."));
    }
  }
  return out;
}

/** HR-013: allocation records carry selected capability + expected + explanation. */
function checkAllocationRecordShape(root, req) {
  const { missing, records, ledgerPath } = loadAllocationRecords(root);
  if (missing) return [runFinding("INFO", "NO_TELEMETRY", req, path.relative(root, ledgerPath), "no allocation telemetry on disk; nothing to check.")];
  const out = [];
  for (const r of records) {
    if (!isAllocationRecord(r)) continue;
    const missingField =
      !r.selected || !r.selected.model
        ? "selected.model"
        : r.expected == null
          ? "expected"
          : typeof r.explanation !== "string" || r.explanation.trim() === ""
            ? "explanation"
            : null;
    if (missingField) {
      out.push(runFinding(req.severity_if_violated, "ALLOC_SHAPE", req, r.allocation_id || "(no id)", `allocation record is missing "${missingField}" (must carry capability, expected cost, and explanation).`));
    }
  }
  return out;
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** HR-022 (Capability): agent pins resolve to the catalog; entries carry verified_at. */
function checkCatalogPins(root, req) {
  const configPath = path.join(root, ".nomark", "config", "model-allocation.json");
  let config;
  try {
    config = JSON.parse(fs.readFileSync(configPath, "utf8"));
  } catch {
    return [runFinding("INFO", "NO_CONFIG", req, path.relative(root, configPath), "model-allocation catalog absent or unreadable; nothing to check.")];
  }
  const models = config.models || {};
  const out = [];
  for (const f of checkAgentPins(path.join(root, ".claude", "agents"), models)) {
    out.push(runFinding(req.severity_if_violated, "UNKNOWN_PIN", req, path.relative(root, f.ref), f.message));
  }
  for (const [alias, m] of Object.entries(models)) {
    if (!m || typeof m.verified_at !== "string" || !ISO_DATE_RE.test(m.verified_at)) {
      out.push(runFinding(req.severity_if_violated, "CATALOG_UNVERIFIED", req, `models.${alias}`, `catalog entry "${alias}" has no valid verified_at date.`));
    }
  }
  return out;
}

/** Extract the TELEMETRY_PATHS string list from ensure-telemetry-ignored.cjs source. */
function extractTelemetryPaths(sourceText) {
  const m = String(sourceText || "").match(/const\s+TELEMETRY_PATHS\s*=\s*\[([\s\S]*?)\]/);
  if (!m) return [];
  return [...m[1].matchAll(/["']([^"']+)["']/g)].map((x) => x[1]);
}

/** HR-005 (Evidence reproducibility): every telemetry path is gitignored. */
function checkTelemetryGitignored(root, req) {
  const scriptPath = path.join(root, "scripts", "ensure-telemetry-ignored.cjs");
  if (!fs.existsSync(scriptPath)) return [runFinding("INFO", "NO_TELEMETRY_SCRIPT", req, path.relative(root, scriptPath), "ensure-telemetry-ignored.cjs absent; nothing to check.")];
  if (!isGitRepo(root)) return [runFinding("INFO", "NO_GIT", req, ".", "not a git repository; cannot verify gitignore coverage.")];
  const paths = extractTelemetryPaths(fs.readFileSync(scriptPath, "utf8"));
  const out = [];
  for (const p of paths) {
    const probe = p.endsWith("/") ? `${p}.probe` : p;
    const res = spawnSync("git", ["check-ignore", "-q", probe], { cwd: root });
    if (res.status !== 0) {
      out.push(runFinding(req.severity_if_violated, "TELEMETRY_NOT_IGNORED", req, p, `telemetry path "${p}" is not matched by .gitignore (would be committed, breaking reproducibility).`));
    }
  }
  return out;
}

// The spawn engines whose SKILL.md must wire allocation-rule recording.
const SPAWN_ENGINES = ["dispatch", "wave", "autopilot"];

/**
 * HR-002 (Law 1): spawn-capable engines (dispatch, wave, autopilot) must record
 * which allocation rule fired for each spawn — not silently default. Asserts the
 * SKILL.md wires `allocate.cjs … --record`, and that present allocation records
 * carry an id + the rule that fired (the S/D/K axes or a "matched routing rule").
 */
function checkSpawnEngineAllocationRule(root, req) {
  const out = [];
  const skillsDir = path.join(root, ".claude", "skills");
  for (const name of SPAWN_ENGINES) {
    const f = path.join(skillsDir, name, "SKILL.md");
    if (!fs.existsSync(f)) continue; // absence is not a violation (conformance, not existence)
    const text = fs.readFileSync(f, "utf8");
    if (!/allocate\.cjs/i.test(text) || !/--record\b/.test(text)) {
      out.push(runFinding(req.severity_if_violated, "SPAWN_ENGINE_NO_RULE_RECORD", req, path.relative(root, f), `spawn engine "${name}" does not wire allocation-rule recording (allocate.cjs … --record) for its spawns.`));
    }
  }
  const { missing, records } = loadAllocationRecords(root);
  if (!missing) {
    for (const r of records) {
      if (!isAllocationRecord(r)) continue;
      const hasRule = r.axes != null || (typeof r.explanation === "string" && /matched routing rule|\brule\b/i.test(r.explanation));
      if (!r.allocation_id || !hasRule) {
        out.push(runFinding(req.severity_if_violated, "ALLOC_NO_RULE", req, r.allocation_id || "(no id)", "allocation record does not record which rule fired (missing allocation_id or axes/routing-rule)."));
      }
    }
  }
  return out;
}

const RUBRIC_ROUTING_REF = /rubric\.routing/;
const RUBRIC_DEFAULT_REF = /rubric\.default/;

/**
 * HR-014: the allocation scorer must select the model through the rubric (routing
 * rules + default) read from config, never fall back to a single hardcoded vendor.
 * Two static assertions over allocate.cjs (+ the catalog for the alias set):
 *   1. the score path resolves through rubric.routing AND rubric.default (config-
 *      driven, not a literal map) — the weaker-but-true invariant we can assert fully
 *      statically without false positives;
 *   2. no hardcoded vendor-alias return (`return "opus"`-style) in the scorer source.
 * That the config's routing rules reference only catalog aliases is NOT re-checked
 * here — allocate.cjs config-check (validateRubric → UNKNOWN_ALIAS) already guarantees
 * it; this check cites that rather than duplicating it.
 */
function checkScorerRubricSelection(root, req) {
  const scorerPath = path.join(root, "scripts", "allocate.cjs");
  if (!fs.existsSync(scorerPath)) return [runFinding("INFO", "NO_SCORER", req, path.relative(root, scorerPath), "allocate.cjs absent; nothing to check.")];
  const configPath = path.join(root, ".nomark", "config", "model-allocation.json");
  let aliases;
  try {
    const config = JSON.parse(fs.readFileSync(configPath, "utf8"));
    aliases = Object.keys(config.models || {}).filter((a) => /^[a-z0-9_-]+$/i.test(a));
  } catch {
    return [runFinding("INFO", "NO_CONFIG", req, path.relative(root, configPath), "model-allocation catalog absent or unreadable; nothing to check.")];
  }
  const text = fs.readFileSync(scorerPath, "utf8");
  const out = [];
  if (!RUBRIC_ROUTING_REF.test(text) || !RUBRIC_DEFAULT_REF.test(text)) {
    out.push(runFinding(req.severity_if_violated, "SCORER_NO_RUBRIC", req, path.relative(root, scorerPath), "allocation scorer does not resolve the model through rubric.routing + rubric.default from config — selection is not rubric-driven."));
  }
  if (aliases.length > 0) {
    const vendorReturn = new RegExp(`return\\s+["'](?:${aliases.join("|")})["']`);
    const m = text.match(vendorReturn);
    if (m) {
      out.push(runFinding(req.severity_if_violated, "SCORER_HARDCODED_VENDOR", req, path.relative(root, scorerPath), `allocation scorer returns a hardcoded vendor alias (${m[0]}) — must select via rubric, not a fixed preference.`));
    }
  }
  return out;
}

module.exports = {
  loadAllocationRecords,
  checkDelegationAllocation,
  checkAllocationExplanation,
  checkAllocationConfidence,
  checkAllocationRecordShape,
  checkCatalogPins,
  extractTelemetryPaths,
  checkTelemetryGitignored,
  checkSpawnEngineAllocationRule,
  checkScorerRubricSelection,
  CONFIDENCE_CUTOFF_TS,
};
