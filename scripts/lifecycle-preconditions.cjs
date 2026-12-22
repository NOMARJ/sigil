#!/usr/bin/env node
'use strict';
/**
 * F-097 — the two lifecycle preconditions, made executable.
 *
 * `design.yaml`'s anchor stage has declared `precondition:solution-approved`
 * and `precondition:no-governance-doc` since it shipped. Neither was ever
 * evaluated: `lifecycle-engine.cjs#evaluateCriterion` recognised only
 * `artifact:` and `trust >= `, and returned `{passed:true}` for anything else —
 * so both entry gates passed unconditionally, on every instance, forever.
 *
 * The predicates were not missing, only unwired: `.claude/hooks/design-greenfield-trigger.cjs`
 * already computes both (and names them at its line 149,
 * `preconditions: ["solution-approved", "no-governance-doc"]`). This script is
 * the CLI form the gate registry can spawn, so the manifest's declaration and
 * the hook's behaviour finally answer to the same predicate.
 *
 * The hook keeps its own inline copy — rewriting a live PostToolUse hook to
 * import this would be a wider change than the gap needs. Drift between the two
 * is instead pinned by a named parity test
 * (scripts/__tests__/lifecycle-preconditions.test.cjs), which runs both
 * regexes over the same fixtures and fails when they disagree.
 *
 * Exit 0 = precondition holds. Exit 1 = it does not. Exit 2 = it could not be
 * evaluated, which the caller treats as a denial (docs/reference/fail-closed-evaluation.md
 * item 4: "I could not evaluate this" is never "this rule does not apply").
 */

const fs = require('fs');
const path = require('path');

/**
 * The canonical "a Feature is approved" shape, byte-for-byte the expression
 * `.claude/hooks/design-greenfield-trigger.cjs` matches SOLUTION.md against.
 * Kept in one exported constant precisely so the parity test has something to
 * compare rather than two hand-copied literals.
 */
const FEATURE_APPROVED_RE =
  /(?:^|\n)##+\s+.*?(?:feature[^\n]*?|(F-\d+))[^\n]*\n[\s\S]{0,800}?(?:status|state)[^\n]*?:\s*(?:\*\*)?(?:✅\s*)?approved/i;

/**
 * @param {string} content SOLUTION.md's text
 * @returns {{holds: boolean, feature: string|null}}
 */
function solutionApprovedIn(content) {
  const match = content.match(FEATURE_APPROVED_RE);
  if (!match) return { holds: false, feature: null };
  return { holds: true, feature: (match[1] || 'unknown').toUpperCase() };
}

/** @returns {{holds: boolean, reason: string}} */
function solutionApproved(root) {
  const solutionPath = path.join(root, 'SOLUTION.md');
  let content;
  try {
    content = fs.readFileSync(solutionPath, 'utf8');
  } catch (err) {
    // Unreadable is not "not approved" — it is unevaluable, and the caller
    // must be able to tell those apart. Signalled by the exit-2 path below.
    const e = new Error(`SOLUTION.md unreadable at ${solutionPath}: ${err.message}`);
    e.unevaluable = true;
    throw e;
  }
  const { holds, feature } = solutionApprovedIn(content);
  return {
    holds,
    reason: holds
      ? `SOLUTION.md marks ${feature} approved`
      : 'SOLUTION.md has no Feature entry marked approved',
  };
}

/** @returns {{holds: boolean, reason: string}} */
function noGovernanceDoc(root) {
  const governancePath = path.join(root, 'governance.md');
  const exists = fs.existsSync(governancePath);
  return {
    holds: !exists,
    reason: exists
      ? `governance.md already exists at ${governancePath} — the greenfield design path has run`
      : 'no repo-root governance.md',
  };
}

const PREDICATES = Object.freeze({
  'solution-approved': solutionApproved,
  'no-governance-doc': noGovernanceDoc,
});

module.exports = {
  FEATURE_APPROVED_RE,
  solutionApprovedIn,
  solutionApproved,
  noGovernanceDoc,
  PREDICATES,
};

if (require.main === module) {
  const id = process.argv[2];
  const root = process.argv[3] || process.cwd();
  const predicate = PREDICATES[id];
  if (!predicate) {
    console.error(`unknown precondition '${id}' — known: ${Object.keys(PREDICATES).join(', ')}`);
    process.exit(2);
  }
  let verdict;
  try {
    verdict = predicate(root);
  } catch (err) {
    console.error(`precondition '${id}' could not be evaluated: ${err.message}`);
    process.exit(2);
  }
  console.log(`${verdict.holds ? 'HOLDS' : 'FAILS'} — ${verdict.reason}`);
  process.exit(verdict.holds ? 0 : 1);
}
