#!/usr/bin/env node
/**
 * analyze-consistency.cjs — Pre-execution consistency & coverage gate (F-060).
 *
 * The planning-phase analog of the post-build Iron Law. Cross-checks the
 * SOLUTION.md Feature, the PRD (tasks/prd-*.json), and progress.md stories
 * BEFORE any code/deliverable is written, and emits a severity-ranked verdict.
 * Mechanical checks live here (deterministic = evidence, not LLM judgment);
 * the /analyze skill layers the judgment-only checks on top.
 *
 * Modes (composable):
 *   --prd <file.json>          structured PRD consistency checks (code)
 *   --spec <file.md>           markdown spec/brief checks (cowork briefs)
 *   --require "H1,H2,..."      required headings for --spec mode
 *   --progress <file.md>       extra file scanned for unresolved markers
 *   --solution <file.md>       verify the PRD feature id exists (traceability)
 *   --max-files N              atomic-story file budget (default 3)
 *   --json                     emit machine JSON instead of human text
 *
 * Verdict: BLOCK if any CRITICAL finding, else PASS.
 * Exit:    0 = PASS, 1 = BLOCK, 2 = usage / IO error.
 *
 * Run tests: node scripts/__tests__/analyze-consistency.test.cjs
 */
"use strict";

const fs = require("node:fs");

const MARKER_RE = /\[NEEDS CLARIFICATION\b[^\]]*\]/gi;
const DEFAULT_MAX_FILES = 3;

// An acceptance criterion is "verifiable" if it names something a machine or a
// reviewer can actually run/check — a command, a tool, a path, or a done-phrase.
const VERIFICATION_SIGNAL_RE = new RegExp(
  [
    "`[^`]+`", // inline code / command
    "\\b(npm|pnpm|yarn|npx|node|python3?|pytest|go|cargo|tsc|make|bash|sh|curl|grep|jq|git)\\b",
    "\\b(exit code|exit 0|returns?|responds?|status \\d{3}|HTTP \\d{3})\\b",
    "(^|\\s)(run |done when|verify |asserts?|test passes|passes? when)",
    "[\\w./-]+\\.(c?[jt]s|py|go|rs|json|ya?ml|md|sh|sql|tsx|jsx)\\b", // a file path
  ].join("|"),
  "i",
);

function finding(severity, code, ref, message) {
  return { severity, code, ref, message };
}

function countMarkers(text) {
  if (!text) return 0;
  const m = String(text).match(MARKER_RE);
  return m ? m.length : 0;
}

function hasVerificationSignal(ac) {
  return VERIFICATION_SIGNAL_RE.test(String(ac));
}

/**
 * Structured PRD checks. `prd` is a parsed object (plan_feature shape).
 * `solutionText` (optional) enables the traceability check.
 */
function analyzePrd(prd, opts = {}) {
  const maxFiles = opts.maxFiles ?? DEFAULT_MAX_FILES;
  const out = [];

  if (!prd || typeof prd !== "object") {
    out.push(finding("CRITICAL", "PRD_INVALID", "prd", "PRD is not a JSON object."));
    return out;
  }

  // Traceability — every PRD links to a Feature (NOMARK traceability rule).
  const feature = typeof prd.feature === "string" ? prd.feature.trim() : "";
  if (!feature) {
    out.push(finding("CRITICAL", "TRACEABILITY", "feature", "PRD has no `feature` — every PRD must link to a SOLUTION.md Feature."));
  } else if (typeof opts.solutionText === "string" && opts.solutionText.length) {
    const fid = (feature.match(/F-\d+/) || [])[0];
    if (fid && !opts.solutionText.includes(fid)) {
      out.push(finding("CRITICAL", "TRACEABILITY", feature, `Feature ${fid} not found in SOLUTION.md — add a Feature Registry entry before build.`));
    }
  }

  const stories = Array.isArray(prd.userStories) ? prd.userStories : [];
  if (stories.length === 0) {
    out.push(finding("CRITICAL", "NO_STORIES", "userStories", "PRD has no user stories to build."));
    return out;
  }

  const seen = new Map();
  const ids = new Set(stories.map((s) => s && s.id).filter(Boolean));

  for (const story of stories) {
    const id = (story && story.id) || "(unnamed story)";

    if (story && story.id) {
      seen.set(story.id, (seen.get(story.id) || 0) + 1);
    }

    const acs = Array.isArray(story && story.acceptanceCriteria) ? story.acceptanceCriteria : [];
    if (acs.length === 0) {
      out.push(finding("CRITICAL", "EMPTY_AC", id, "Story has no acceptance criteria — cannot be verified DONE."));
    } else {
      for (const ac of acs) {
        if (!hasVerificationSignal(ac)) {
          out.push(finding("WARN", "AC_NO_VERIFICATION", id, `Acceptance criterion has no verification signal (no command/path/done-phrase): "${truncate(ac, 80)}"`));
        }
      }
    }

    const files = Array.isArray(story && story.files) ? story.files : [];
    if (files.length > maxFiles) {
      out.push(finding("WARN", "OVER_BUDGET", id, `Story touches ${files.length} files (> ${maxFiles}) — likely not atomic; split it.`));
    }

    const deps = Array.isArray(story && story.dependencies) ? story.dependencies : [];
    for (const dep of deps) {
      if (!ids.has(dep)) {
        out.push(finding("WARN", "UNKNOWN_DEP", id, `Depends on "${dep}" which is not a story in this PRD.`));
      }
    }
  }

  for (const [id, n] of seen) {
    if (n > 1) {
      out.push(finding("CRITICAL", "DUP_ID", id, `Story id "${id}" appears ${n} times — ids must be unique.`));
    }
  }

  // Unresolved ambiguity markers anywhere in the PRD.
  const markerCount = countMarkers(JSON.stringify(prd));
  if (markerCount > 0) {
    out.push(finding("CRITICAL", "UNRESOLVED_MARKER", "prd", `${markerCount} unresolved [NEEDS CLARIFICATION] marker(s) in PRD — run /derisk first.`));
  }

  out.push(finding("INFO", "COUNTS", feature || "prd", `${stories.length} stories analysed.`));
  return out;
}

/**
 * Markdown spec/brief checks. `text` is the file contents.
 * `requiredHeadings` (array) → MISSING_HEADING for any absent heading.
 */
function analyzeSpec(text, opts = {}) {
  const out = [];
  const src = String(text || "");
  const headingLines = src
    .split(/\r?\n/)
    .filter((l) => /^#{1,6}\s/.test(l))
    .map((l) => l.replace(/^#{1,6}\s*/, "").trim().toLowerCase());

  for (const required of opts.requiredHeadings || []) {
    const want = String(required).trim().toLowerCase();
    if (!want) continue;
    const present = headingLines.some((h) => h.includes(want));
    if (!present) {
      out.push(finding("WARN", "MISSING_HEADING", required, `Required section "${required}" is missing from the spec/brief.`));
    }
  }

  const markerCount = countMarkers(src);
  if (markerCount > 0) {
    out.push(finding("CRITICAL", "UNRESOLVED_MARKER", opts.ref || "spec", `${markerCount} unresolved [NEEDS CLARIFICATION] marker(s) — run /derisk first.`));
  }

  return out;
}

/** Scan an arbitrary extra file (e.g. progress.md) for unresolved markers only. */
function analyzeMarkersOnly(text, ref) {
  const n = countMarkers(text);
  return n > 0
    ? [finding("CRITICAL", "UNRESOLVED_MARKER", ref, `${n} unresolved [NEEDS CLARIFICATION] marker(s) in ${ref}.`)]
    : [];
}

/** Aggregate findings into a verdict report. */
function buildReport(findings) {
  const summary = { critical: 0, warn: 0, info: 0 };
  for (const f of findings) {
    if (f.severity === "CRITICAL") summary.critical += 1;
    else if (f.severity === "WARN") summary.warn += 1;
    else summary.info += 1;
  }
  return {
    verdict: summary.critical > 0 ? "BLOCK" : "PASS",
    summary,
    findings,
  };
}

/**
 * Pure orchestrator — takes already-loaded inputs, returns a report.
 *   { prd?, prdText?, progressText?, solutionText?, specText?, specRef?,
 *     requiredHeadings?, maxFiles? }
 */
function runAnalysis(inputs = {}) {
  let findings = [];
  if (inputs.prd !== undefined) {
    findings = findings.concat(analyzePrd(inputs.prd, { solutionText: inputs.solutionText, maxFiles: inputs.maxFiles }));
  }
  if (inputs.specText !== undefined) {
    findings = findings.concat(analyzeSpec(inputs.specText, { requiredHeadings: inputs.requiredHeadings, ref: inputs.specRef || "spec" }));
  }
  if (inputs.progressText !== undefined) {
    findings = findings.concat(analyzeMarkersOnly(inputs.progressText, "progress.md"));
  }
  return buildReport(findings);
}

function truncate(s, n) {
  const str = String(s);
  return str.length > n ? `${str.slice(0, n)}…` : str;
}

// ───────────────────────────── CLI ─────────────────────────────

function parseArgs(argv) {
  const args = { requiredHeadings: [], json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => argv[(i += 1)];
    if (a === "--prd") args.prd = next();
    else if (a === "--spec") args.spec = next();
    else if (a === "--progress") args.progress = next();
    else if (a === "--solution") args.solution = next();
    else if (a === "--require") args.requiredHeadings = String(next() || "").split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--max-files") args.maxFiles = Number(next());
    else if (a === "--json") args.json = true;
    else if (a === "-h" || a === "--help") args.help = true;
  }
  return args;
}

function readFileOrThrow(p, label) {
  try {
    return fs.readFileSync(p, "utf8");
  } catch (err) {
    throw new Error(`cannot read ${label} (${p}): ${err.message}`);
  }
}

function renderHuman(report) {
  const lines = [];
  const order = { CRITICAL: 0, WARN: 1, INFO: 2 };
  const sorted = [...report.findings].sort((a, b) => order[a.severity] - order[b.severity]);
  for (const f of sorted) {
    lines.push(`  [${f.severity}] ${f.code} (${f.ref}): ${f.message}`);
  }
  lines.push("");
  lines.push(`  ${report.summary.critical} critical · ${report.summary.warn} warn · ${report.summary.info} info`);
  lines.push(`  VERDICT: ${report.verdict}${report.verdict === "BLOCK" ? " — resolve CRITICAL findings before build." : ""}`);
  return lines.join("\n");
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || (!args.prd && !args.spec)) {
    process.stdout.write("usage: analyze-consistency.cjs (--prd <file.json> | --spec <file.md>) [--require \"H1,H2\"] [--progress f] [--solution f] [--max-files N] [--json]\n");
    process.exit(args.help ? 0 : 2);
  }
  let inputs = {};
  try {
    if (args.prd) {
      const raw = readFileOrThrow(args.prd, "PRD");
      try {
        inputs.prd = JSON.parse(raw);
      } catch (err) {
        throw new Error(`PRD is not valid JSON (${args.prd}): ${err.message}`);
      }
    }
    if (args.spec) {
      inputs.specText = readFileOrThrow(args.spec, "spec");
      inputs.specRef = args.spec;
      inputs.requiredHeadings = args.requiredHeadings;
    }
    if (args.progress) inputs.progressText = readFileOrThrow(args.progress, "progress");
    if (args.solution) inputs.solutionText = readFileOrThrow(args.solution, "solution");
    if (args.maxFiles !== undefined) inputs.maxFiles = args.maxFiles;
  } catch (err) {
    process.stderr.write(`error: ${err.message}\n`);
    process.exit(2);
  }

  const report = runAnalysis(inputs);
  if (args.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(`${renderHuman(report)}\n`);
  }
  process.exit(report.verdict === "BLOCK" ? 1 : 0);
}

module.exports = {
  analyzePrd,
  analyzeSpec,
  analyzeMarkersOnly,
  runAnalysis,
  buildReport,
  hasVerificationSignal,
  countMarkers,
  MARKER_RE,
};

if (require.main === module) main();
