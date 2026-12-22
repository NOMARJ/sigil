#!/usr/bin/env node
// instinct-decay.cjs
// Deterministic, model-free decay/expiry staging for the dream pipeline (PROP-003 STORY-D-002).
//
// Reads tasks/instincts/index.json, identifies decay/expire candidates per the
// existing /prune skill rules, and writes proposed-action JSON to
// tasks/instincts/staged/decay-*.json. NEVER mutates source files.
//
// Rules (from .claude/skills/prune/SKILL.md):
//   - pending + confidence < 0.3                          -> expire
//   - pending + staleness > 30d AND confidence < 0.7      -> decay (-0.1)
//   - pending + post-decay confidence would drop below 0.3 -> expire
//   - proven  + staleness > 60d                           -> decay (-0.1)
//   - proven  + post-decay confidence would drop below 0.7 -> demote (proven->pending)

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const args = parseArgs(process.argv.slice(2));
const STAGE = args.stage === 'true' || args.stage === undefined && process.argv.includes('--stage');
const INPUT = args.input || path.join(process.cwd(), 'tasks/instincts/index.json');
const OUTPUT = args.output || path.join(process.cwd(), 'tasks/instincts/staged');
const NOW = args.now ? new Date(args.now) : new Date();
const DECAY_DELTA = -0.1;

if (!STAGE) {
  console.error('instinct-decay: --stage is required (apply phase is a separate command)');
  process.exit(2);
}

main();

function main() {
  if (!fs.existsSync(INPUT)) {
    console.error(`instinct-decay: index not found at ${INPUT}`);
    process.exit(2);
  }
  const data = JSON.parse(fs.readFileSync(INPUT, 'utf8'));
  const all = data.instincts || {};

  if (!fs.existsSync(OUTPUT)) fs.mkdirSync(OUTPUT, { recursive: true });
  cleanStaleDecayOutputs(OUTPUT);

  const candidates = [];
  for (const id of Object.keys(all).sort()) {
    const i = all[id];
    const c = evaluate(id, i);
    if (c) candidates.push(c);
  }

  let written = 0;
  for (const c of candidates) {
    const file = writeCandidate(c);
    console.log(`wrote ${file} (${c.target}: ${c.action}${c.delta ? ` ${c.delta}` : ''})`);
    written++;
  }
  console.log(`instinct-decay: ${written} decay-stage candidate(s)`);
}

function evaluate(id, i) {
  const status = i.status;
  const confidence = i.confidence ?? 0;
  const updated = i.updated ? new Date(i.updated) : null;
  const stalenessDays = updated ? Math.floor((NOW.getTime() - updated.getTime()) / 86400000) : 0;

  if (status === 'promoted') return null;

  if (status === 'pending') {
    if (confidence < 0.3) {
      return base(id, i, 'expire', { reason: 'confidence-below-0.3', confidence, staleness_days: stalenessDays });
    }
    if (stalenessDays > 30 && confidence < 0.7) {
      const post = round1(confidence + DECAY_DELTA);
      const action = post < 0.3 ? 'expire' : 'decay';
      const reason = action === 'expire' ? 'decay-would-drop-below-0.3' : 'stale-pending';
      return base(id, i, action, { reason, confidence, staleness_days: stalenessDays, delta: DECAY_DELTA, projected_confidence: post });
    }
    return null;
  }

  if (status === 'proven') {
    if (stalenessDays > 60) {
      const post = round1(confidence + DECAY_DELTA);
      const action = post < 0.7 ? 'demote' : 'decay';
      const reason = action === 'demote' ? 'decay-would-drop-below-0.7' : 'stale-proven';
      return base(id, i, action, { reason, confidence, staleness_days: stalenessDays, delta: DECAY_DELTA, projected_confidence: post });
    }
    return null;
  }

  return null;
}

function base(id, i, action, extras) {
  return sortKeys({
    schema: 'dream.decay-candidate.v1',
    target: id,
    action,
    current_status: i.status,
    delta: extras.delta ?? null,
    projected_confidence: extras.projected_confidence ?? null,
    confidence: extras.confidence,
    staleness_days: extras.staleness_days,
    reason: extras.reason,
  });
}

function writeCandidate(c) {
  const json = JSON.stringify(c, null, 2) + '\n';
  const hash = crypto.createHash('sha256').update(json).digest('hex').slice(0, 12);
  const file = path.join(OUTPUT, `decay-${hash}.json`);
  fs.writeFileSync(file, json);
  return path.basename(file);
}

function sortKeys(obj) {
  if (Array.isArray(obj)) return obj.map(sortKeys);
  if (obj && typeof obj === 'object') {
    return Object.keys(obj).sort().reduce((acc, k) => { acc[k] = sortKeys(obj[k]); return acc; }, {});
  }
  return obj;
}

function round1(x) { return Math.round(x * 10) / 10; }

function cleanStaleDecayOutputs(dir) {
  for (const f of fs.readdirSync(dir)) {
    if (f.startsWith('decay-')) fs.unlinkSync(path.join(dir, f));
  }
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    if (!argv[i].startsWith('--')) continue;
    const k = argv[i].slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('--')) { out[k] = next; i++; }
    else out[k] = 'true';
  }
  return out;
}
