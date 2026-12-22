#!/usr/bin/env node
/**
 * kitt-scale.cjs — scale-adaptive phase routing for /kitt (F-067 US-008, EP-020).
 *
 * KITT applies seven phases to every goal. A typo fix pays for brainstorm,
 * think, design and plan; a regulated multi-service build gets no more ceremony
 * than the typo. This module right-sizes the run: it detects a level 0-4 from
 * the goal text and repo state, then emits a phase plan saying which of the
 * seven phases run and — for every one that does not — why.
 *
 * Design: docs/plans/2026-08-30-kitt-upscale-commitment-layer-design.md §4.1
 *
 * Two rules keep this a governance instrument rather than a shortcut generator:
 *   1. Skips are ledgered, never silent (`plan` emits ledger-ready skip records).
 *   2. Escalation is one-way. A level may be raised mid-run and prior artifacts
 *      carry forward as input; it may never be lowered by the agent. Lowering is
 *      how an agent would talk itself out of a gate, so it needs an owner.
 *
 * The dial is not invented here. The NOMARK Decision Ontology already states it:
 * "Risk determines how much policy, evidence, review, and verification are
 * required" (ontology/entities/risk.md). A level IS a risk band, and the phases
 * a level runs are the verification that band earns.
 *
 * Fail-closed: an unrecognisable goal resolves to level 2 (full ceremony), never
 * to level 0. Unknown means more scrutiny, not less — the same asymmetry the
 * ontology's own invariant carries ("a Decision that exceeds its trust boundary
 * must be blocked or escalated").
 *
 * Exit codes: 0 success · 1 refused (one-way violation, gated-mode violation) · 2 usage.
 * Output: single-line JSON on stdout; errors on stderr.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");

const REPO_ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const DEFAULT_BASE = path.join(".nomark", "kitt");

const PHASES = ["brainstorm", "think", "design", "plan", "build", "uat", "ship"];

// Phases each level runs. Levels are cumulative upward: every level runs at
// least what the level below it runs.
const LEVEL_PHASES = {
  0: ["build", "uat", "ship"],
  1: ["plan", "build", "uat", "ship"],
  2: PHASES,
  3: PHASES,
  4: PHASES,
};

// Artifacts a level requires beyond the manifest's own exit criteria. Level 3+
// additions are the compliance surface that makes a regulated change auditable.
const LEVEL_ARTIFACT_FLOOR = {
  0: [],
  1: ["tech-spec.md"],
  2: ["kitt-design-summary.md", "stories.md", "analysis-report.json"],
  3: ["kitt-design-summary.md", "stories.md", "analysis-report.json", "threat-model.md", "compliance-map.md"],
  4: [
    "kitt-design-summary.md",
    "stories.md",
    "analysis-report.json",
    "threat-model.md",
    "compliance-map.md",
    "integration-contracts.md",
    "deployment-strategy.md",
  ],
};

const LEVEL_LABEL = {
  0: "trivial — direct implementation",
  1: "contained — tech-spec only",
  2: "standard — full design and plan",
  3: "regulated — compliance and security artifacts required",
  4: "sovereign — regulated plus multi-region or mission-critical",
};

// Signal patterns, checked in ascending order of consequence. A goal matching
// several levels resolves to the HIGHEST match: consequence dominates brevity,
// so "fix the typo in the HIPAA audit export" is level 3, not level 0.
const SIGNALS = [
  {
    level: 0,
    name: "trivial",
    patterns: [
      /\btypos?\b/i,
      /\breadme\b/i,
      /\bchangelog\b/i,
      /\bcomment(s|ing)?\b/i,
      /\b(re)?format(ting)?\b/i,
      /\bversion bump\b/i,
      /\bbump (the )?version\b/i,
      /\brename (a|the) (file|variable|constant)\b/i,
      /\bdocs? (update|fix|typo)\b/i,
    ],
  },
  {
    level: 1,
    name: "quick-flow",
    patterns: [
      /\bfix\b/i,
      /\bbug\b/i,
      /\bpatch\b/i,
      /\badd (a|an|the) \w+ (flag|field|option|button|endpoint)\b/i,
      /\bupdate (the )?\w+ (config|setting|copy|label)\b/i,
      /\bsingle (file|function|component)\b/i,
    ],
  },
  {
    level: 2,
    name: "standard",
    patterns: [
      /\bbuild\b/i,
      /\bplatform\b/i,
      /\bredesign\b/i,
      /\barchitect(ure|ural)?\b/i,
      /\bmigrat(e|ion)\b/i,
      /\brefactor\b/i,
      /\bnew (product|service|system|feature set)\b/i,
      /\bmulti-(component|service)\b/i,
      /\bintegrat(e|ion)\b/i,
    ],
  },
  {
    level: 3,
    name: "regulated",
    patterns: [
      /\bhipaa\b/i,
      /\bpci([- ]dss)?\b/i,
      /\bsoc ?2\b/i,
      /\bgdpr\b/i,
      /\bapra\b/i,
      /\bcps ?230\b/i,
      /\biso ?27001\b/i,
      /\bcompliance\b/i,
      /\bregulat(ed|ory|ion)\b/i,
      /\bmulti-tenant\b/i,
      /\bsecurity review\b/i,
      /\bthreat model\b/i,
      /\bpii\b/i,
      /\bencryption\b/i,
      /\bauth(entication|orisation|orization)\b/i,
      /\baudit trail\b/i,
      /\bpayment(s)?\b/i,
    ],
  },
  {
    level: 4,
    name: "sovereign",
    patterns: [
      /\bgovernment\b/i,
      /\b(security )?clearance\b/i,
      /\bsovereign(ty)?\b/i,
      /\bmulti-region\b/i,
      /\bmission[- ]critical\b/i,
      /\bair[- ]gap(ped)?\b/i,
      /\bfedramp\b/i,
      /\birap\b/i,
      /\bdefence\b/i,
      /\bdisaster recovery\b/i,
    ],
  },
];

// Level 3+ is never a candidate for --ungated: a compliance-class change that
// ships without an owner touch is the exact failure the gate exists to prevent.
const GATED_FLOOR_LEVEL = 3;

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) args[key] = true;
      else {
        args[key] = next;
        i += 1;
      }
    } else args._.push(a);
  }
  return args;
}

function fail(code, message) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}

// ── detection ────────────────────────────────────────────────────

/**
 * Resolve a level from goal text plus optional repo signals.
 * Returns the level, every matched signal, and whether the result was a
 * fail-closed default (no signal matched at all).
 */
function detect(opts) {
  const { goal, greenfield, storyEstimate } = opts;
  if (typeof goal !== "string" || goal.trim() === "") {
    throw new Error("goal: required non-empty string");
  }

  const matched = [];
  for (const group of SIGNALS) {
    for (const pattern of group.patterns) {
      const m = goal.match(pattern);
      if (m) {
        matched.push({ level: group.level, signal: group.name, matched_text: m[0] });
        break;
      }
    }
  }

  // Structural signals carry the same weight as text: a greenfield project is
  // never level 0 or 1 however tersely it is described, and a wide story
  // estimate is itself evidence of multi-component work.
  if (greenfield) {
    matched.push({ level: 2, signal: "greenfield-scope", matched_text: "--greenfield" });
  }
  if (typeof storyEstimate === "number" && storyEstimate >= 10) {
    matched.push({ level: 2, signal: "story-estimate>=10", matched_text: String(storyEstimate) });
  }

  let level;
  let defaulted = false;
  if (matched.length === 0) {
    // Fail-closed: an unrecognisable goal gets full ceremony, not none.
    level = 2;
    defaulted = true;
  } else {
    level = Math.max(...matched.map((m) => m.level));
  }

  return {
    level,
    label: LEVEL_LABEL[level],
    defaulted,
    signals: matched.sort((a, b) => b.level - a.level),
    gated_required: level >= GATED_FLOOR_LEVEL,
  };
}

// ── phase plan ───────────────────────────────────────────────────

/**
 * Turn a level into a per-phase run/skip plan. Every skip carries a reason so
 * the ledger record is auditable rather than an assertion.
 */
function planPhases(level, detection) {
  if (!Object.prototype.hasOwnProperty.call(LEVEL_PHASES, level)) {
    throw new Error(`level: must be 0-4, got ${level}`);
  }
  const run = new Set(LEVEL_PHASES[level]);
  const phases = PHASES.map((phase) => {
    if (run.has(phase)) return { phase, action: "run" };
    return {
      phase,
      action: "skip",
      reason: `level ${level} (${LEVEL_LABEL[level]}) does not require ${phase}`,
    };
  });
  return {
    level,
    label: LEVEL_LABEL[level],
    phases,
    artifact_floor: LEVEL_ARTIFACT_FLOOR[level],
    gated_required: level >= GATED_FLOOR_LEVEL,
    detection: detection || null,
  };
}

/**
 * Ledger-ready `phase_skip` records — one per skipped phase. KITT appends these
 * through kitt-run.cjs so a right-sized run is as auditable as a full one.
 */
function skipRecords(plan, runId) {
  return plan.phases
    .filter((p) => p.action === "skip")
    .map((p) => ({
      type: "phase_skip",
      execution_id: `exec-${runId}-${p.phase}`,
      phase: p.phase,
      status: "SKIPPED",
      level: plan.level,
      explanation: p.reason,
      evidence_ids: (plan.detection ? plan.detection.signals : []).map(
        (s) => `signal:${s.signal}:${s.matched_text}`
      ),
      confidence: plan.detection && plan.detection.defaulted ? 0.5 : 0.8,
      ndo_source: "standards/intelligence-platform/ontology/entities/execution.md",
    }));
}

// ── persistence + one-way escalation ─────────────────────────────

function scalePath(base, runId) {
  return path.join(base, runId, "scale.json");
}

function writeScale(base, runId, plan, now) {
  const dir = path.join(base, runId);
  if (!fs.existsSync(path.join(dir, "run-manifest.json"))) {
    throw new Error(`unknown run: ${runId} (no run-manifest.json under ${dir})`);
  }
  const record = {
    run_id: runId,
    ...plan,
    escalations: [],
    written_at: now || new Date().toISOString(),
  };
  fs.writeFileSync(scalePath(base, runId), `${JSON.stringify(record, null, 2)}\n`);
  return record;
}

function readScale(base, runId) {
  const p = scalePath(base, runId);
  if (!fs.existsSync(p)) throw new Error(`no scale.json for run ${runId} — run 'plan --run' first`);
  return JSON.parse(fs.readFileSync(p, "utf8"));
}

/**
 * Raise a run's level. One-way by construction: a target at or below the
 * current level is refused. Prior artifacts carry forward as input to the newly
 * required phases rather than being discarded — a re-scoped run should not pay
 * twice for thinking it already did.
 */
function escalate(base, runId, toLevel, reason, now) {
  const current = readScale(base, runId);
  if (!Object.prototype.hasOwnProperty.call(LEVEL_PHASES, toLevel)) {
    throw new Error(`level: must be 0-4, got ${toLevel}`);
  }
  if (toLevel <= current.level) {
    const err = new Error(
      `REFUSED: escalation is one-way — cannot move level ${current.level} → ${toLevel}. ` +
        `Lowering a level requires an owner instruction, not an agent decision.`
    );
    err.oneWay = true;
    throw err;
  }
  if (typeof reason !== "string" || reason.trim() === "") {
    throw new Error("reason: required non-empty string (NDO Law 02 — every escalation is explained)");
  }

  const previouslyRun = new Set(
    current.phases.filter((p) => p.action === "run").map((p) => p.phase)
  );
  const next = planPhases(toLevel, current.detection);
  // Phases newly required by the higher level; the artifacts already produced
  // below are their input, not waste.
  const newly_required = next.phases
    .filter((p) => p.action === "run" && !previouslyRun.has(p.phase))
    .map((p) => p.phase);

  const record = {
    ...current,
    ...next,
    escalations: [
      ...(current.escalations || []),
      {
        from: current.level,
        to: toLevel,
        reason,
        newly_required,
        carried_forward: current.artifact_floor,
        at: now || new Date().toISOString(),
      },
    ],
    written_at: now || new Date().toISOString(),
  };
  fs.writeFileSync(scalePath(base, runId), `${JSON.stringify(record, null, 2)}\n`);
  return record;
}

// ── CLI ──────────────────────────────────────────────────────────

function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  const args = parseArgs(argv.slice(1));
  const base = path.resolve(REPO_ROOT, args.base || DEFAULT_BASE);

  switch (cmd) {
    case "detect": {
      if (!args.goal || args.goal === true) fail(2, 'usage: detect --goal "<text>" [--greenfield] [--stories N]');
      let result;
      try {
        result = detect({
          goal: args.goal,
          greenfield: Boolean(args.greenfield),
          storyEstimate: args.stories ? Number(args.stories) : undefined,
        });
      } catch (err) {
        fail(2, err.message);
      }
      process.stdout.write(`${JSON.stringify(result)}\n`);
      break;
    }

    case "plan": {
      let detection = null;
      let level;
      if (args.level !== undefined && args.level !== true) {
        level = Number(args.level);
      } else if (args.goal && args.goal !== true) {
        try {
          detection = detect({
            goal: args.goal,
            greenfield: Boolean(args.greenfield),
            storyEstimate: args.stories ? Number(args.stories) : undefined,
          });
        } catch (err) {
          fail(2, err.message);
        }
        level = detection.level;
      } else {
        fail(2, 'usage: plan (--level N | --goal "<text>") [--run <id>] [--base dir]');
      }

      let plan;
      try {
        plan = planPhases(level, detection);
      } catch (err) {
        fail(2, err.message);
      }

      // A run in ungated mode cannot carry a level-3+ plan: compliance-class
      // work always faces the owner at ship.
      if (args.run && args.run !== true) {
        const manifestPath = path.join(base, args.run, "run-manifest.json");
        if (fs.existsSync(manifestPath)) {
          const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
          if (plan.gated_required && manifest.mode === "ungated") {
            process.stdout.write(`${JSON.stringify({ ...plan, refused: "ungated-at-level-3+" })}\n`);
            fail(
              1,
              `REFUSED: level ${plan.level} (${plan.label}) requires gated mode; run ${args.run} is --ungated. ` +
                `Re-run gated, or have the owner lower the level explicitly.`
            );
          }
        }
        let record;
        try {
          record = writeScale(base, args.run, plan, args.now);
        } catch (err) {
          fail(2, err.message);
        }
        process.stdout.write(`${JSON.stringify({ ...record, skip_records: skipRecords(plan, args.run) })}\n`);
      } else {
        process.stdout.write(`${JSON.stringify(plan)}\n`);
      }
      break;
    }

    case "escalate": {
      if (!args.run || args.run === true) fail(2, 'usage: escalate --run <id> --to N --reason "<why>"');
      if (args.to === undefined || args.to === true) fail(2, 'usage: escalate --run <id> --to N --reason "<why>"');
      let record;
      try {
        record = escalate(base, args.run, Number(args.to), args.reason === true ? "" : args.reason, args.now);
      } catch (err) {
        fail(err.oneWay ? 1 : 2, err.message);
      }
      const last = record.escalations[record.escalations.length - 1];
      process.stdout.write(
        `${JSON.stringify({ run_id: record.run_id, level: record.level, label: record.label, newly_required: last.newly_required, carried_forward: last.carried_forward })}\n`
      );
      break;
    }

    case "show": {
      if (!args.run || args.run === true) fail(2, "usage: show --run <id> [--base dir]");
      let record;
      try {
        record = readScale(base, args.run);
      } catch (err) {
        fail(2, err.message);
      }
      process.stdout.write(`${JSON.stringify(record)}\n`);
      break;
    }

    default:
      fail(2, "usage: kitt-scale.cjs <detect|plan|escalate|show> [args]");
  }
}

if (require.main === module) main();

module.exports = {
  PHASES,
  LEVEL_PHASES,
  LEVEL_ARTIFACT_FLOOR,
  LEVEL_LABEL,
  GATED_FLOOR_LEVEL,
  detect,
  planPhases,
  skipRecords,
  writeScale,
  readScale,
  escalate,
};
