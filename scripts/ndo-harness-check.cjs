#!/usr/bin/env node
/**
 * ndo-harness-check.cjs — NDO harness conformance checker (F-066).
 *
 * US-001: `requirements-check` validates harness-requirements.json itself
 * (shape/enum/uniqueness + every ndo_source path exists on disk — the one
 * place existence-checking is correct, since the citation must be real).
 * US-002 adds `run`, which executes the check_type:"mechanical" requirements
 * against the harness (conformance, not existence — see PRD fixed spec).
 *
 * Run tests: node scripts/__tests__/ndo-harness-check.test.cjs
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { runFinding } = require("./lib/ndo-check-core.cjs");
const {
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
} = require("./lib/ndo-checks-allocation.cjs");
const {
  checkDoneWhenMandate,
  parseEvidenceCitations,
  parseEvidencePaths,
  checkEvidencePaths,
  checkEvidenceAttributable,
  hasLeadVerificationBlock,
  checkEvidenceProvenance,
  checkTrustEventBasis,
  checkGovernanceHooksBlockable,
  checkRegisteredHooks,
  checkLifecycleOwnerRatification,
  EVIDENCE_PROVENANCE_CUTOFF_TS,
} = require("./lib/ndo-checks-evidence.cjs");
const {
  readFocusRegistry,
  addedStoryBlocks,
  checkStoryEpicTrace,
  checkCanonicalInstall,
  checkPackNegativeScan,
  extractCommandTokens,
  readSkillNameRegistry,
  checkCommandsResolve,
  FOCUS_OVERRIDE_ENV,
  FOCUS_AUDIT_PATH,
  INSTALL_SNIPPET_REL,
  PACK_NEGATIVE_SCAN_REL,
  PACK_LEAK_FIXTURE_REL,
  CLI_BUILTIN_COMMANDS,
  COMMAND_SURFACE_KERNEL,
  COMMAND_SURFACE_DOCS,
} = require("./lib/ndo-checks-surface.cjs");


const DEFAULT_REQUIREMENTS_PATH = path.join(
  "standards",
  "intelligence-platform",
  "tools",
  "conformance",
  "harness-requirements.json",
);
const NDO_ROOT = path.join("standards", "intelligence-platform");

const KNOWN_SURFACES = new Set(["skills", "agents", "hooks", "engines", "telemetry"]);
const KNOWN_CHECK_TYPES = new Set(["mechanical", "assessed"]);
const KNOWN_SEVERITIES = new Set(["CRITICAL", "WARN", "INFO"]);
const ID_RE = /^HR-\d+$/;
const REQUIRED_FIELDS = ["id", "statement", "ndo_source", "harness_surface", "check_type", "severity_if_violated"];

function finding(severity, requirement_id, ndo_source, message) {
  return { severity, requirement_id, ndo_source, message };
}

/** Accepts either a bare array or { requirements: [...] }. */
function extractRequirements(parsed) {
  if (Array.isArray(parsed)) return parsed;
  if (parsed && Array.isArray(parsed.requirements)) return parsed.requirements;
  return null;
}

/**
 * Validate the requirements file's shape/enums/uniqueness and that every
 * ndo_source path exists on disk (relative to standards/intelligence-platform/).
 * Returns a findings array (empty = clean).
 */
function validateRequirements(parsed, ndoRoot) {
  const out = [];
  const requirements = extractRequirements(parsed);
  if (requirements === null) {
    out.push(finding("CRITICAL", null, null, "requirements file must be an array or an object with a `requirements` array."));
    return out;
  }

  const seenIds = new Set();
  for (const req of requirements) {
    if (!req || typeof req !== "object") {
      out.push(finding("CRITICAL", null, null, "requirement entry is not an object."));
      continue;
    }
    const id = typeof req.id === "string" ? req.id : null;

    for (const field of REQUIRED_FIELDS) {
      if (!(field in req) || req[field] == null || req[field] === "") {
        out.push(finding("CRITICAL", id, req.ndo_source || null, `requirement missing field "${field}".`));
      }
    }

    if (id !== null) {
      if (!ID_RE.test(id)) {
        out.push(finding("CRITICAL", id, req.ndo_source || null, `id "${id}" does not match HR-\\d+.`));
      } else if (seenIds.has(id)) {
        out.push(finding("CRITICAL", id, req.ndo_source || null, `duplicate id "${id}".`));
      } else {
        seenIds.add(id);
      }
    }

    if (typeof req.statement === "string" && req.statement.trim().length === 0) {
      out.push(finding("CRITICAL", id, req.ndo_source || null, "statement is empty."));
    }

    if (req.harness_surface != null && !KNOWN_SURFACES.has(req.harness_surface)) {
      out.push(finding("CRITICAL", id, req.ndo_source || null, `harness_surface "${req.harness_surface}" is not one of skills|agents|hooks|engines|telemetry.`));
    }
    if (req.check_type != null && !KNOWN_CHECK_TYPES.has(req.check_type)) {
      out.push(finding("CRITICAL", id, req.ndo_source || null, `check_type "${req.check_type}" is not one of mechanical|assessed.`));
    }
    if (req.severity_if_violated != null && !KNOWN_SEVERITIES.has(req.severity_if_violated)) {
      out.push(finding("CRITICAL", id, req.ndo_source || null, `severity_if_violated "${req.severity_if_violated}" is not one of CRITICAL|WARN|INFO.`));
    }

    if (typeof req.ndo_source === "string" && req.ndo_source.length > 0) {
      const resolved = path.join(ndoRoot, req.ndo_source);
      if (!fs.existsSync(resolved)) {
        out.push(finding("CRITICAL", id, req.ndo_source, `ndo_source "${req.ndo_source}" does not exist on disk (resolved: ${resolved}).`));
      }
    }
  }

  return out;
}

// ─────────────────── run: mechanical class checks ───────────────────
//
// Cardinal rule (PRD FR-2): conformance, not existence. A check only fires a
// finding when a cited NDO invariant is violated by something that IS present —
// never for the mere absence of an optional artefact. Matchers are conservative:
// a false negative (a real gap slips through) is preferred to a false positive
// (a clean artefact flagged), so the audit output stays trustworthy.

// requirement_id → mechanical check. A mechanical requirement whose id is absent
// here surfaces as an INFO UNIMPLEMENTED_CHECK (never silently skipped).
const MECHANICAL_CHECKS = {
  "HR-001": checkDelegationAllocation,
  "HR-002": checkSpawnEngineAllocationRule,
  "HR-003": checkAllocationExplanation,
  "HR-004": checkEvidencePaths,
  "HR-005": checkTelemetryGitignored,
  "HR-008": checkDoneWhenMandate,
  "HR-010": checkLifecycleOwnerRatification,
  "HR-011": checkGovernanceHooksBlockable,
  "HR-013": checkAllocationRecordShape,
  "HR-014": checkScorerRubricSelection,
  "HR-017": checkEvidenceAttributable,
  "HR-019": checkTrustEventBasis,
  "HR-022": checkCatalogPins,
  "HR-024": checkRegisteredHooks,
  "HR-026": checkEvidenceProvenance,
  "HR-027": checkAllocationConfidence,
  "HR-028": checkStoryEpicTrace,
  "HR-029": checkCanonicalInstall,
  "HR-030": checkPackNegativeScan,
  "HR-031": checkCommandsResolve,
};

function buildRunReport(findings) {
  const summary = { critical: 0, warn: 0, info: 0 };
  for (const f of findings) {
    if (f.severity === "CRITICAL") summary.critical += 1;
    else if (f.severity === "WARN") summary.warn += 1;
    else summary.info += 1;
  }
  return {
    verdict: summary.critical > 0 || summary.warn > 0 ? "FAIL" : "PASS",
    summary,
    findings,
  };
}

/**
 * Execute every mechanical requirement against the harness rooted at `root`.
 * Accepts `requirements` (parsed array) directly, or loads `requirementsPath`.
 */
function runConformance(opts) {
  const root = opts.root || ".";
  let requirements = opts.requirements;
  if (!requirements) {
    const rp = opts.requirementsPath || path.join(root, DEFAULT_REQUIREMENTS_PATH);
    requirements = extractRequirements(JSON.parse(fs.readFileSync(rp, "utf8"))) || [];
  }
  const findings = [];
  for (const req of requirements) {
    if (!req || req.check_type !== "mechanical") continue;
    const fn = MECHANICAL_CHECKS[req.id];
    if (!fn) {
      findings.push(runFinding("INFO", "UNIMPLEMENTED_CHECK", req, req.id, `no mechanical check implemented for ${req.id} — surface, don't skip.`));
      continue;
    }
    try {
      findings.push(...fn(root, req));
    } catch (err) {
      findings.push(runFinding("INFO", "CHECK_ERROR", req, req.id, `check implementation threw: ${err.message}`));
    }
  }
  return buildRunReport(findings);
}

function runConformanceCheck(args) {
  const root = args.root || ".";
  const requirementsPath = args.requirements || path.join(root, DEFAULT_REQUIREMENTS_PATH);
  const parsed = loadJsonOrExit(requirementsPath, "requirements");
  const requirements = extractRequirements(parsed);
  if (requirements === null) {
    process.stderr.write("error: requirements file must be an array or an object with a `requirements` array.\n");
    process.exit(2);
  }
  const report = runConformance({ root, requirements });
  const blocking = report.summary.critical > 0 || report.summary.warn > 0;

  if (args.json) {
    process.stdout.write(`${JSON.stringify(report)}\n`);
  } else {
    for (const f of report.findings) process.stdout.write(`${JSON.stringify(f)}\n`);
    process.stdout.write(
      `run: ${report.summary.critical} critical · ${report.summary.warn} warn · ${report.summary.info} info — VERDICT ${report.verdict}\n`,
    );
  }
  process.exit(blocking ? 1 : 0);
}

function loadJsonOrExit(filePath, label) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch (err) {
    process.stderr.write(`error: cannot read ${label} (${filePath}): ${err.message}\n`);
    process.exit(2);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    process.stderr.write(`error: ${label} is not valid JSON (${filePath}): ${err.message}\n`);
    process.exit(2);
  }
}

function runRequirementsCheck(args) {
  const requirementsPath = args.requirements || DEFAULT_REQUIREMENTS_PATH;
  const parsed = loadJsonOrExit(requirementsPath, "requirements");
  const findings = validateRequirements(parsed, args.ndoRoot || NDO_ROOT);

  if (findings.length === 0) {
    process.stdout.write("requirements-check: PASS\n");
    process.exit(0);
  }
  for (const f of findings) {
    process.stdout.write(`${JSON.stringify(f)}\n`);
  }
  process.exit(1);
}

function parseArgs(argv) {
  const [subcommand, ...rest] = argv;
  const args = { subcommand };
  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i];
    const val = () => rest[(i += 1)];
    switch (a) {
      case "--requirements": args.requirements = val(); break;
      case "--root": args.root = val(); break;
      case "--json": args.json = true; break;
      default: break;
    }
  }
  return args;
}

const USAGE = "usage: ndo-harness-check.cjs <requirements-check|run> [--requirements <path>] [--root <dir>] [--json]";

function main() {
  const args = parseArgs(process.argv.slice(2));

  if (!args.subcommand) {
    process.stdout.write(`${USAGE}\n`);
    process.exit(2);
  }
  if (args.subcommand === "-h" || args.subcommand === "--help") {
    process.stdout.write(`${USAGE}\n`);
    process.exit(0);
  }

  if (args.subcommand === "requirements-check") {
    runRequirementsCheck(args);
    return;
  }
  if (args.subcommand === "run") {
    runConformanceCheck(args);
    return;
  }

  process.stderr.write(`error: unknown subcommand "${args.subcommand}"\n`);
  process.exit(2);
}

module.exports = {
  extractRequirements,
  validateRequirements,
  DEFAULT_REQUIREMENTS_PATH,
  NDO_ROOT,
  runConformance,
  buildRunReport,
  parseEvidencePaths,
  parseEvidenceCitations,
  extractTelemetryPaths,
  checkDelegationAllocation,
  checkDoneWhenMandate,
  checkEvidencePaths,
  checkAllocationExplanation,
  checkAllocationRecordShape,
  checkAllocationConfidence,
  CONFIDENCE_CUTOFF_TS,
  checkCatalogPins,
  checkTelemetryGitignored,
  checkRegisteredHooks,
  checkSpawnEngineAllocationRule,
  checkLifecycleOwnerRatification,
  checkEvidenceAttributable,
  checkEvidenceProvenance,
  hasLeadVerificationBlock,
  EVIDENCE_PROVENANCE_CUTOFF_TS,
  checkTrustEventBasis,
  checkGovernanceHooksBlockable,
  checkScorerRubricSelection,
  checkStoryEpicTrace,
  readFocusRegistry,
  addedStoryBlocks,
  FOCUS_OVERRIDE_ENV,
  FOCUS_AUDIT_PATH,
  checkCanonicalInstall,
  INSTALL_SNIPPET_REL,
  checkPackNegativeScan,
  PACK_NEGATIVE_SCAN_REL,
  PACK_LEAK_FIXTURE_REL,
  checkCommandsResolve,
  extractCommandTokens,
  readSkillNameRegistry,
  CLI_BUILTIN_COMMANDS,
  COMMAND_SURFACE_KERNEL,
  COMMAND_SURFACE_DOCS,
  MECHANICAL_CHECKS,
};

if (require.main === module) main();
