#!/usr/bin/env node
'use strict';
/**
 * Anti-weakening union semantics for lifecycle trust gates (buzz pick 5).
 *
 * Buzz's branch protection unions every matching rule, and an explicit rule can
 * never LOWER the built-in default for a destructive operation — force-push and
 * delete stay admin-gated however weak the explicit rule is, pinned by a named
 * regression test. The property is structural: a weaker rule is not rejected,
 * it simply loses the union.
 *
 * Nomark's equivalent input is `trust_gate:` in a lifecycle manifest
 * (.nomark/lifecycles/manifests/*.yaml). Each stage declares a threshold and a
 * list of skills, and lifecycle-engine.cjs auto-approves the stage when the
 * trust score clears the declared number. Nothing tied the two together: a
 * stage could declare `trust_gate: 0.0` while listing `subagent-dispatch`
 * among its skills, and the engine would wave it through at probation trust.
 * knight.yml forbids the agent from editing knight.yml mid-session for exactly
 * this reason, but the manifests carry no such protection.
 *
 * So the declared number is now a FLOOR TO RAISE, never a ceiling to obey. The
 * effective gate is the most restrictive of the declared threshold and the
 * CHARTER XI.3 minimum of every action the stage's own skills say it performs.
 * A manifest can always tighten a gate and can never loosen one — the
 * asymmetry buzz encodes, in this domain.
 *
 * PURE, like the decision function it builds on: no fs, no clock, no process.
 * The caller reads the manifest; this decides what it means.
 */

const { ACTIONS, LEVEL_THRESHOLDS } = require('./authority.cjs');

/**
 * Lifecycle skill name -> the action class performing it implies.
 *
 * Only skills whose NAME unambiguously denotes one of the action classes in
 * authority.cjs appear here. Ambiguous ones are deliberately absent rather than
 * guessed: `ci` might mean running tests or shipping, and mapping it either way
 * would be inventing policy under the cover of a refactor. A skill that is
 * absent contributes no floor, so an omission can only ever under-constrain —
 * it cannot manufacture a restriction that CHARTER XI.3 does not support.
 *
 * External actions (`slack-notify`, `linear-*`) are deliberately NOT mapped.
 * CHARTER Article XII governs those by grant, not by trust level; folding them
 * into the trust ladder would answer an Article XII question with an Article XI
 * mechanism and let a high trust score stand in for an owner instruction.
 */
const SKILL_ACTIONS = Object.freeze({
  'subagent-dispatch': 'subagent-dispatch',
  autopilot: 'autopilot-attended',
  ship: 'ship-supervised',
  'deploy-pack': 'ship-supervised',
  tdd: 'run-tests',
  'uat-run': 'run-tests',
});

/** @returns {number} the CHARTER XI.3 score floor of a level, or 0 if unknown. */
function minScoreForLevel(level) {
  const band = LEVEL_THRESHOLDS.find((b) => b.level === level);
  return band ? band.min : 0;
}

/**
 * @param {{skills?: string[]}} stage
 * @returns {{skill: string, action: string, minLevel: string, minScore: number}[]}
 *   one entry per skill that implies an action class, sorted by descending
 *   floor so the binding constraint reads first.
 */
function floorsForStage(stage) {
  const skills = Array.isArray(stage && stage.skills) ? stage.skills : [];
  const floors = [];
  for (const skill of skills) {
    const action = Object.prototype.hasOwnProperty.call(SKILL_ACTIONS, skill)
      ? SKILL_ACTIONS[skill]
      : null;
    if (!action) continue;
    const minLevel = ACTIONS[action].minLevel;
    floors.push(Object.freeze({ skill, action, minLevel, minScore: minScoreForLevel(minLevel) }));
  }
  floors.sort((a, b) => b.minScore - a.minScore || a.skill.localeCompare(b.skill));
  return Object.freeze(floors);
}

/**
 * The union. `effective` is the most restrictive of the declared threshold and
 * every floor the stage's skills imply — so a declared value can raise the gate
 * and can never lower it.
 *
 * @param {{trust_gate?: number, skills?: string[]}} stage
 * @returns {{declared: number|null, effective: number, clamped: boolean,
 *   binding: object|null, floors: object[]}}
 *   `clamped` is true exactly when the manifest asked for less than CHARTER
 *   XI.3 allows for what the stage does. Callers should say so out loud: a
 *   silent clamp is a policy that looks obeyed and is not.
 */
function effectiveTrustGate(stage) {
  const floors = floorsForStage(stage || {});
  const declared =
    stage && typeof stage.trust_gate === 'number' && Number.isFinite(stage.trust_gate)
      ? stage.trust_gate
      : null;
  const binding = floors.length > 0 ? floors[0] : null;
  const floorScore = binding ? binding.minScore : 0;
  const base = declared === null ? 0 : declared;
  const effective = Math.max(base, floorScore);
  return Object.freeze({
    declared,
    effective,
    clamped: effective > base,
    binding: effective > base ? binding : null,
    floors,
  });
}

/**
 * @param {{stages?: object[]}} manifest
 * @returns {{stage: string, declared: number|null, effective: number,
 *   binding: object}[]} every stage whose declared gate the union raised.
 */
function weakenedStages(manifest) {
  const stages = Array.isArray(manifest && manifest.stages) ? manifest.stages : [];
  const out = [];
  for (const stage of stages) {
    const gate = effectiveTrustGate(stage);
    if (!gate.clamped) continue;
    out.push(
      Object.freeze({
        stage: stage.id,
        declared: gate.declared,
        effective: gate.effective,
        binding: gate.binding,
      }),
    );
  }
  return Object.freeze(out);
}

module.exports = { SKILL_ACTIONS, minScoreForLevel, floorsForStage, effectiveTrustGate, weakenedStages };
