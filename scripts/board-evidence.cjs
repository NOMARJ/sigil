// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: record and verify advisory evidence for one BoardVerdict.
 * Trust boundary: the standards kit is pinned, actor and evidence references
 * are supplied claims, and the companion grants no trust or execution rights.
 * Validation: node --test scripts/__tests__/board-evidence.test.cjs
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const { randomUUID } = require('node:crypto');
const C = require('./lib/method-evolution-contract.cjs');
const {describeGrader, fingerprint} = require('./lib/grader-identity.cjs');

const pins = {
  'schemas/board-verdict.schema.json': '8bad82175815e46a6c98468518ee0d9ebc13494eb830f6274219ab04c6e67362',
  'tools/conformance/schema-validate.mjs': 'd51e30cd63c52d5f0dae733a74409dc034c4b99f491934e08ece30e461adf595',
};
const seatNames = ['Reality', 'Systems', 'Coherence', 'Authority', 'Scale', 'Context',
  'Value', 'Product', 'Empathy', 'Alignment', 'Ambition'];

function pinnedBytes(dir, file) {
  // Match Git text checkout semantics across LF/CRLF worktrees.
  const source = fs.readFileSync(path.join(dir, file), 'utf8').replace(/\r\n/g, '\n');
  if (C.hash(source) !== pins[file]) throw Error('unsupported standards revision: ' + file);
  return source;
}

async function validateVerdict(verdict, standardsDir) {
  const schemaText = pinnedBytes(standardsDir, 'schemas/board-verdict.schema.json');
  const validatorText = pinnedBytes(standardsDir, 'tools/conformance/schema-validate.mjs');
  const validator = await import('data:text/javascript;base64,' + Buffer.from(validatorText).toString('base64'));
  const schema = validator.compileSchema(JSON.parse(schemaText), 'BoardVerdict');
  const errors = validator.validateInstance(verdict, schema);
  if (errors.length) throw Error('invalid BoardVerdict: ' + errors.join(', '));
  if (new Set(verdict.seated).size !== verdict.seated.length ||
      ![4,10].every(seat => verdict.seated.includes(seat))) throw Error('invalid seated roster');
}

function perSeat(items, seated) {
  if (!Array.isArray(items) || items.length !== seated.length) throw Error('missing or extra seat');
  const rows = new Map(items.map(item => [item.seat, item]));
  if (!seated.every(seat => rows.has(seat))) throw Error('duplicate or unmatched seat');
  return rows;
}

function observedActor(actor) {
  if (actor?.kind === 'human') {
    C.keys(actor, ['kind', 'reviewer_ref'], 'human source');
    return {kind: 'human', reviewer_ref: C.text(actor.reviewer_ref, 'reviewer reference')};
  }
  C.keys(actor, ['kind', 'vendor', 'model_revision', 'prompt', 'rubric', 'schema', 'settings'], 'model source');
  if (actor.kind !== 'model') throw Error('unknown seat source');
  if (/^(unknown|default|latest|haiku|sonnet|opus)$|[-:/]latest$/i.test(actor.model_revision))
    throw Error('record the actual grader revision, not a moving alias');
  const identity = describeGrader(actor);
  return {kind: 'model', identity, judge_id: fingerprint(identity)};
}

async function companion(verdictBytes, inputs, standardsDir) {
  const verdict = JSON.parse(verdictBytes);
  await validateVerdict(verdict, standardsDir);
  const verdicts = perSeat(verdict.verdicts, verdict.seated);
  const sources = perSeat(inputs, verdict.seated);
  const seats = verdict.seated.map(seat => {
    const {seat_name, basis, verdict: outcome} = verdicts.get(seat);
    if (seat_name !== seatNames[seat - 1]) throw Error('seat and name mismatch');
    C.text(basis, 'basis');
    const item = sources.get(seat);
    C.keys(item, ['seat', 'evidence_refs', 'actor'], 'seat input');
    if (!Array.isArray(item.evidence_refs) || !item.evidence_refs.length) throw Error('missing seat evidence');
    for (const ref of item.evidence_refs) {
      C.keys(ref, ['ref', 'sha256'], 'evidence reference');
      C.text(ref.ref, 'reference');
      C.address(ref.sha256, 'evidence digest');
    }
    return {seat, seat_name, basis, evidence_refs: item.evidence_refs, verdict: outcome, actor: observedActor(item.actor)};
  });
  return {schema: 'nomark.board-evidence.v1', evidence_class: 'advisory',
    decision_id: verdict.decision_id, board_verdict_id: verdict.board_verdict_id,
    board_verdict_sha256: C.hash(verdictBytes), standards: pins, seats};
}

async function main(args) {
  const [command, kit, verdictPath, inputsPath, out] = args;
  if (!['record', 'verify'].includes(command) || args.length !== 5)
    throw Error('usage: board-evidence.cjs record|verify STANDARDS_DIR VERDICT.json SEAT_INPUTS.json COMPANION.json');
  const expected = await companion(fs.readFileSync(verdictPath), JSON.parse(fs.readFileSync(inputsPath)), kit);
  if (command === 'verify') {
    if (!isDeepStrictEqual(JSON.parse(fs.readFileSync(out)), expected))
      throw Error('companion differs from the supplied originals');
  } else {
    const temp = path.join(path.dirname(out), '.board-evidence-' + randomUUID());
    try {
      fs.writeFileSync(temp, JSON.stringify(expected, null, 2) + '\n', {flag:'wx', mode:0o600});
      fs.linkSync(temp, out); // Atomic create; an existing evidence record is immutable here.
    } finally { fs.rmSync(temp, {force: true}); }
  }
  console.log(command + ' OK · advisory · ' + expected.seats.length + ' seats');
}

if (require.main === module) main(process.argv.slice(2)).catch(err => {
  console.error(err.message);
  process.exitCode = 1;
});
