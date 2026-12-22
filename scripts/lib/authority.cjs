#!/usr/bin/env node
'use strict';
/**
 * The authority decision — one pure function, zero I/O (buzz cherry-pick 4).
 *
 * Buzz's moderation authority is a single pure `decide_authority`
 * (`moderation_authz.rs`) unit-tested against the full action x role matrix,
 * with thin async wrappers doing the role resolution. Nomark's equivalent
 * decision — "is this action permitted at this trust level" — was spread across
 * four sites that had already drifted apart:
 *
 *   1. session-end-auditor.cjs#getAutonomyLevel   the score -> level ladder
 *   2. autonomy-signal.cjs                        a verbatim copy of that ladder
 *                                                 plus a permitted-ops table
 *   3. trust-dispatch-gate.cjs                    its own DISPATCH_FLOOR = 0.5,
 *                                                 connected to neither table
 *   4. relay-brief-writer.cjs                     its own >= 0.8 / >= 0.5 ladder
 *                                                 for relay depth
 *
 * The drift was real, not theoretical: the permitted-ops table in (2) never
 * mentioned dispatch at any level, while the gate in (3) allowed dispatch from
 * 0.5 up. The descriptive surface and the enforcing gate disagreed about what
 * the same score permits. This module is the one answer both now read.
 *
 * PURE. No fs, no process, no clock, no network. Everything this function needs
 * arrives as an argument, so the whole action x level matrix is enumerable in a
 * test — which is the point of the refactor, not a side benefit.
 *
 * Deliberately NOT rewired: session-end-auditor.cjs keeps its own copy of the
 * ladder. CHARTER XI.5 says the working agent cannot influence the auditor's
 * criteria; an auditor that imports a table the audited agent can edit is
 * steerable by editing that table. Independence there is worth the duplication.
 * authority-auditor-parity.test.cjs pins the two against each other instead, so
 * a divergence is caught without the coupling.
 */

// Ascending. Index is the rank: a higher index is strictly more authority.
const LEVELS = Object.freeze(['probation', 'restricted', 'supervised', 'full']);

// CHARTER XI.3 — Autonomy Levels. Descending; first band whose floor the score
// reaches wins. These four numbers are the CHARTER's, not this module's.
const LEVEL_THRESHOLDS = Object.freeze([
  Object.freeze({ level: 'full', min: 0.8 }),
  Object.freeze({ level: 'supervised', min: 0.5 }),
  Object.freeze({ level: 'restricted', min: 0.2 }),
  Object.freeze({ level: 'probation', min: 0 }),
]);

/**
 * @param {number} score
 * @returns {string} one of LEVELS. A non-number, NaN, or negative score is
 *   'probation' — the least authority, never the most. An unreadable score is
 *   an unestablished score (CLAUDE.md Session Start: a no-match on trust is
 *   "unverified, not full"), and decideAuthority refuses it outright; this
 *   floor exists so a caller that reaches for the level alone cannot land
 *   anywhere permissive.
 */
function levelForScore(score) {
  if (typeof score !== 'number' || !Number.isFinite(score)) return 'probation';
  for (const band of LEVEL_THRESHOLDS) {
    if (score >= band.min) return band.level;
  }
  return 'probation';
}

/**
 * The action classes the estate actually gates, each with the minimum autonomy
 * level that permits it and the authority for that number. `enforced_at` names
 * the site that used to own the threshold, so the citation survives the move.
 *
 * CHARTER XI.3 distinguishes two dispatch cases and the distinction is
 * load-bearing: Restricted reads "No subagent dispatch" (none at all), while
 * Supervised reads "No autonomous dispatch" (owner-directed dispatch is still
 * open). They are therefore two actions, not one with a fuzzy threshold.
 */
const ACTIONS = Object.freeze({
  read: Object.freeze({
    minLevel: 'probation',
    charter: 'XI.3 — no level withdraws reading',
    enforced_at: 'autonomy-signal.cjs#PERMITTED',
  }),
  plan: Object.freeze({
    minLevel: 'probation',
    charter: 'XI.3 — no level withdraws planning',
    enforced_at: 'autonomy-signal.cjs#PERMITTED',
  }),
  'edit-with-review': Object.freeze({
    minLevel: 'restricted',
    charter: 'XI.3 Restricted — owner confirms every DONE',
    enforced_at: 'autonomy-signal.cjs#PERMITTED',
  }),
  'run-tests': Object.freeze({
    minLevel: 'restricted',
    charter: 'XI.3 Restricted — all tool calls logged to audit trail',
    enforced_at: 'autonomy-signal.cjs#PERMITTED',
  }),
  commit: Object.freeze({
    minLevel: 'supervised',
    charter: 'XI.3 Supervised — mandatory verification before every claim',
    enforced_at: 'autonomy-signal.cjs#PERMITTED',
  }),
  'autopilot-attended': Object.freeze({
    minLevel: 'supervised',
    charter: 'XI.3 Supervised — /tc required after every story',
    enforced_at: 'autonomy-signal.cjs#PERMITTED',
  }),
  'subagent-dispatch': Object.freeze({
    minLevel: 'supervised',
    charter: 'XI.3 Restricted — "No subagent dispatch"',
    enforced_at: 'trust-dispatch-gate.cjs#DISPATCH_FLOOR',
  }),
  'relay-self-continuation': Object.freeze({
    minLevel: 'supervised',
    charter: 'XI.3 Restricted — no self-directed execution',
    enforced_at: 'relay-brief-writer.cjs',
  }),
  'subagent-dispatch-autonomous': Object.freeze({
    minLevel: 'full',
    charter: 'XI.3 Supervised — "No autonomous dispatch"',
    enforced_at: 'trust-dispatch-gate.cjs (advisory: a PreToolUse hook cannot ' +
      'see whether the owner directed the dispatch, so it enforces the ' +
      'owner-directed floor and this class is decided by callers that can)',
  }),
  'autopilot-unattended': Object.freeze({
    minLevel: 'full',
    charter: 'XI.3 Full — autopilot, self-directed execution',
    enforced_at: 'autonomy-signal.cjs#PERMITTED',
  }),
  'ship-supervised': Object.freeze({
    minLevel: 'full',
    charter: 'XI.3 Full — normal operation',
    enforced_at: 'autonomy-signal.cjs#PERMITTED',
  }),
  'relay-extended-depth': Object.freeze({
    minLevel: 'full',
    charter: 'XI.3 Full — self-directed execution',
    enforced_at: 'relay-brief-writer.cjs (config.relay.max_depth_full)',
  }),
});

const ACTION_NAMES = Object.freeze(Object.keys(ACTIONS).sort());

/** @returns {number} rank within LEVELS, or -1 for an unknown level. */
function rankOf(level) {
  return LEVELS.indexOf(level);
}

/** @returns {string[]} every action permitted at `level`, sorted. */
function permittedFor(level) {
  const rank = rankOf(level);
  if (rank === -1) return [];
  return ACTION_NAMES.filter((name) => rankOf(ACTIONS[name].minLevel) <= rank);
}

/**
 * The decision. Pure: same arguments in, same verdict out, always.
 *
 * @param {{action: string, score?: number, level?: string}} request
 *   `level` wins when both are supplied — a caller that has already resolved a
 *   level (the auditor, a manifest) should not have it re-derived. Supplying
 *   neither is not "assume full": it is `score-unestablished`, denied.
 * @returns {{allowed: boolean, action: string, level: string|null,
 *   score: number|null, minLevel: string|null, reason: string,
 *   charter: string|null}}
 *
 * Fail-closed on every path that is not an explicit permit: an unknown action,
 * an unknown level, and an absent score all deny. A caller that wants to be
 * lenient about ungoverned repositories must decide that at its own I/O
 * boundary, where it can tell "no NOMARK repo here" apart from "governed repo
 * whose agent has not earned this" — see trust-dispatch-gate.cjs, which fails
 * open only on the former.
 */
function decideAuthority(request) {
  const req = request || {};
  const action = typeof req.action === 'string' ? req.action : '';
  const spec = Object.prototype.hasOwnProperty.call(ACTIONS, action) ? ACTIONS[action] : null;

  const deny = (level, score, reason) =>
    Object.freeze({
      allowed: false,
      action,
      level,
      score,
      minLevel: spec ? spec.minLevel : null,
      reason,
      charter: spec ? spec.charter : null,
    });

  if (!spec) return deny(null, null, 'unknown-action');

  let level;
  let score = null;
  if (req.level !== undefined && req.level !== null) {
    level = req.level;
    if (typeof req.score === 'number' && Number.isFinite(req.score)) score = req.score;
    if (rankOf(level) === -1) return deny(null, score, 'unknown-level');
  } else {
    if (typeof req.score !== 'number' || !Number.isFinite(req.score)) {
      return deny(null, null, 'score-unestablished');
    }
    score = req.score;
    level = levelForScore(score);
  }

  if (rankOf(level) < rankOf(spec.minLevel)) return deny(level, score, 'below-min-level');

  return Object.freeze({
    allowed: true,
    action,
    level,
    score,
    minLevel: spec.minLevel,
    reason: 'permitted',
    charter: spec.charter,
  });
}

module.exports = {
  LEVELS,
  LEVEL_THRESHOLDS,
  ACTIONS,
  ACTION_NAMES,
  levelForScore,
  rankOf,
  permittedFor,
  decideAuthority,
};
