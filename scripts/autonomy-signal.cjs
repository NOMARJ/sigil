#!/usr/bin/env node
'use strict';
/**
 * F-069 / E-4 — Trust gradient → autonomy signal (READ-ONLY).
 *
 * Surfaces the autonomy gradient that the now-working trust meter (F-065)
 * produces. It maps a trust score to an autonomy level and a conservative,
 * policy-derived set of permitted operation classes, and demonstrates that a
 * higher score WIDENS what's permitted versus the floor.
 *
 * This is a descriptive surface, NOT a new enforcement layer. It changes no
 * CHARTER article and removes no safety gate.
 *
 * The thresholds and the permitted-ops table used to be written out here, a
 * verbatim copy of session-end-auditor.cjs#getAutonomyLevel with a comment
 * asking whoever changed one to remember to change the other. They now come
 * from scripts/lib/authority.cjs, the one pure decision function (buzz pick 4),
 * so this file resolves a score and formats a verdict and decides nothing. That
 * copy had already drifted: the table it replaced never listed subagent
 * dispatch at any level, while trust-dispatch-gate.cjs permitted it from 0.5
 * up — a descriptive surface and an enforcing gate disagreeing about what the
 * same score allows.
 *
 * Each higher level is a strict SUPERSET of the level below (monotonic
 * widening) — that monotonicity is what E-4 demonstrates and what the tests
 * assert; it now holds by construction, because a level permits an action
 * exactly when its rank reaches the action's minimum.
 *
 * Usage:
 *   node scripts/autonomy-signal.cjs                 # uses score.json current
 *   node scripts/autonomy-signal.cjs --score 0.1     # explicit score
 *   node scripts/autonomy-signal.cjs --demo          # floor vs current before/after
 *   node scripts/autonomy-signal.cjs --json
 */
const fs = require('node:fs');
const path = require('node:path');

const authority = require('./lib/authority.cjs');

const getAutonomyLevel = authority.levelForScore;
const LEVEL_ORDER = authority.LEVELS;

// Permitted operation classes per level, derived rather than restated. Strictly
// nested by construction; read/plan are open at every level and unattended
// autopilot, shipping, and autonomous dispatch only unlock at the top.
const PERMITTED = Object.freeze(
  Object.fromEntries(LEVEL_ORDER.map((level) => [level, Object.freeze(authority.permittedFor(level))])),
);

function permittedFor(level) {
  return PERMITTED[level] || PERMITTED.probation;
}

function describe(score) {
  const level = getAutonomyLevel(score);
  return {
    score,
    level,
    permitted: permittedFor(level),
    permitted_count: permittedFor(level).length,
  };
}

function readCurrentScore(root) {
  const file = path.join(root, '.nomark', 'metrics', 'trust', 'score.json');
  try {
    const j = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (typeof j.current === 'number') return j.current;
  } catch {
    // fall through
  }
  return null;
}

// Demonstrate that a higher score widens the permitted set vs the floor.
function demo(currentScore, floorScore) {
  const floor = describe(floorScore);
  const current = describe(currentScore);
  const widened = current.permitted.filter((p) => !floor.permitted.includes(p));
  return {
    floor,
    current,
    widened_by: widened,
    widens: current.permitted_count > floor.permitted_count,
  };
}

function resolveRoot(argv) {
  const i = argv.indexOf('--root');
  if (i !== -1 && argv[i + 1]) return path.resolve(argv[i + 1]);
  return process.env.CLAUDE_PROJECT_DIR || process.cwd();
}

function main() {
  const argv = process.argv.slice(2);
  const root = resolveRoot(argv);
  const asJson = argv.includes('--json');

  const si = argv.indexOf('--score');
  const floorScore = 0.1; // floor: below the 0.2 probation cut → minimum autonomy

  if (argv.includes('--demo')) {
    let current = readCurrentScore(root);
    if (current === null) current = 1.0;
    const d = demo(current, floorScore);
    if (asJson) {
      process.stdout.write(JSON.stringify(d, null, 2) + '\n');
      return;
    }
    const out = [];
    out.push('=== Autonomy signal (F-069 / E-4) — read-only, surfaces the gradient ===');
    out.push(
      `BEFORE (floor)  score=${d.floor.score}  level=${d.floor.level}  ` +
        `permitted(${d.floor.permitted_count}): ${d.floor.permitted.join(', ')}`,
    );
    out.push(
      `AFTER (current) score=${d.current.score}  level=${d.current.level}  ` +
        `permitted(${d.current.permitted_count}): ${d.current.permitted.join(', ')}`,
    );
    out.push(
      d.widens
        ? `WIDENED: earned trust unlocks ${d.widened_by.length} additional op class(es): ${d.widened_by.join(', ')}`
        : 'NO WIDENING: current score is at or below the floor.',
    );
    out.push('Note: descriptive only. No CHARTER article or safety gate is modified.');
    process.stdout.write(out.join('\n') + '\n');
    return;
  }

  let score;
  if (si !== -1 && argv[si + 1] !== undefined) {
    score = Number(argv[si + 1]);
  } else {
    const c = readCurrentScore(root);
    score = c === null ? 1.0 : c;
  }
  const d = describe(score);
  if (asJson) {
    process.stdout.write(JSON.stringify(d, null, 2) + '\n');
  } else {
    process.stdout.write(
      `score=${d.score} → level=${d.level} → permitted(${d.permitted_count}): ${d.permitted.join(', ')}\n`,
    );
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  getAutonomyLevel,
  LEVEL_ORDER,
  PERMITTED,
  permittedFor,
  describe,
  readCurrentScore,
  demo,
  resolveRoot,
};
