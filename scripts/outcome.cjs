#!/usr/bin/env node
'use strict';
/**
 * Outcome accountability (EP-019 #1-outcomes) — the handoff-first principle at
 * portfolio scale.
 *
 * The method measures BUILDING exhaustively (trust, stories, graph, 61 DONE
 * features) but has zero link to whether any of it produced a SYSTEM-LEVEL OUTCOME
 * — exactly the failure CLAUDE.md's DO-NOT and .nomark/principles/handoff-first-
 * optimisation.md prohibit ("Measure outcomes, not activity").
 *
 * This is honest measurement, not fabrication (CHARTER II): outcomes are RECORDED
 * from real observation, never invented. An internal/harness feature legitimately
 * records `no_outcome_expected` — that is still a VERDICT. The GAP is the set of
 * DONE features carrying NO verdict at all: built, with no proof it mattered.
 *
 * Ledger: .nomark/metrics/outcomes.jsonl (append-only)
 *   { ts, feature, type, status, evidence, source }
 *
 * Usage:
 *   node scripts/outcome.cjs record --feature F-065 --type validated --status achieved --evidence "..." [--source owner]
 *   node scripts/outcome.cjs list [--feature F-065]
 *   node scripts/outcome.cjs gap [--json]
 */
const fs = require('node:fs');
const path = require('node:path');

const PROJECT_DIR = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const LEDGER = path.join(PROJECT_DIR, '.nomark', 'metrics', 'outcomes.jsonl');
const GRAPH = path.join(PROJECT_DIR, '.nomark', 'graph.json');

const OUTCOME_TYPES = ['deployed', 'distributed', 'adopted', 'revenue', 'time_saved', 'validated', 'abandoned', 'no_outcome_expected'];
const OUTCOME_STATUS = ['achieved', 'partial', 'failed', 'pending'];
// A verdict is any recorded outcome that resolves accountability. `pending` does not.
const VERDICT_STATUS = new Set(['achieved', 'partial', 'failed']);
const VERDICT_TYPE = new Set(['abandoned', 'no_outcome_expected']);

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) out[argv[i].slice(2)] = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true;
  }
  return out;
}

function readLedger() {
  try {
    return fs.readFileSync(LEDGER, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  } catch {
    return [];
  }
}

function doneFeatures() {
  let entries = [];
  try {
    const g = JSON.parse(fs.readFileSync(GRAPH, 'utf8'));
    // nodes is an OBJECT keyed by id; in array form the id lives on the node.
    entries = Array.isArray(g.nodes)
      ? g.nodes.map((n) => [n.id || n.key, n])
      : Object.entries(g.nodes || {});
  } catch {
    return [];
  }
  return entries
    .filter(([, n]) => n.type === 'feature' && !n.stub && /done|shipped|complete/i.test(n.status || ''))
    .map(([id, n]) => ({ id, title: n.title || '', epic: n.epic || '' }));
}

/** Is a feature accountable — does it carry a resolving verdict? */
function isVerdict(rec) {
  return VERDICT_STATUS.has(rec.status) || VERDICT_TYPE.has(rec.type);
}

function computeGap() {
  const ledger = readLedger();
  const byFeature = new Map();
  for (const r of ledger) {
    if (!byFeature.has(r.feature)) byFeature.set(r.feature, []);
    byFeature.get(r.feature).push(r);
  }
  const features = doneFeatures();
  const accountable = [];
  const gap = [];
  for (const f of features) {
    const recs = byFeature.get(f.id) || [];
    if (recs.some(isVerdict)) accountable.push(f);
    else gap.push(f);
  }
  const byEpic = {};
  for (const f of features) {
    const e = f.epic || '(none)';
    byEpic[e] = byEpic[e] || { total: 0, accountable: 0 };
    byEpic[e].total++;
    if (accountable.includes(f)) byEpic[e].accountable++;
  }
  return {
    total_done: features.length,
    accountable: accountable.length,
    gap: gap.length,
    rate: features.length ? Math.round((accountable.length / features.length) * 100) / 100 : 0,
    gap_features: gap.map((f) => f.id),
    by_epic: byEpic,
  };
}

function record(args) {
  const { feature, type, status = 'achieved', evidence, source = 'agent' } = args;
  if (!feature || !type) {
    process.stderr.write('record: --feature and --type required\n');
    process.exit(1);
  }
  if (!OUTCOME_TYPES.includes(type)) {
    process.stderr.write(`record: --type must be one of ${OUTCOME_TYPES.join(', ')}\n`);
    process.exit(1);
  }
  if (!OUTCOME_STATUS.includes(status)) {
    process.stderr.write(`record: --status must be one of ${OUTCOME_STATUS.join(', ')}\n`);
    process.exit(1);
  }
  const rec = { ts: new Date().toISOString(), feature, type, status, evidence: evidence || '', source };
  fs.mkdirSync(path.dirname(LEDGER), { recursive: true });
  fs.appendFileSync(LEDGER, JSON.stringify(rec) + '\n');
  process.stdout.write(`recorded: ${feature} ${type}/${status}\n`);
}

if (require.main === module) {
  const [cmd, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);
  if (cmd === 'record') {
    record(args);
  } else if (cmd === 'list') {
    const recs = readLedger().filter((r) => !args.feature || r.feature === args.feature);
    process.stdout.write(recs.map((r) => `${r.ts}  ${r.feature}  ${r.type}/${r.status}  ${r.evidence}`).join('\n') + (recs.length ? '\n' : 'no outcomes recorded\n'));
  } else if (cmd === 'gap') {
    const g = computeGap();
    if (args.json) {
      process.stdout.write(JSON.stringify(g, null, 2) + '\n');
    } else {
      process.stdout.write(
        `=== Outcome accountability (handoff-first) ===\n` +
        `DONE features: ${g.total_done} | with a verdict: ${g.accountable} | GAP (no outcome): ${g.gap} | accountability rate: ${(g.rate * 100).toFixed(0)}%\n` +
        (g.gap ? `\n${g.gap} features are built with NO recorded outcome. Record one per feature:\n  node scripts/outcome.cjs record --feature <F-XXX> --type <${OUTCOME_TYPES.join('|')}> --status <achieved|partial|failed|pending> --evidence "..."\n` : `\nEvery DONE feature carries an outcome verdict.\n`)
      );
    }
  } else {
    process.stderr.write('usage: outcome.cjs record|list|gap\n');
    process.exit(1);
  }
}

module.exports = { computeGap, readLedger, doneFeatures, isVerdict, OUTCOME_TYPES, OUTCOME_STATUS };
