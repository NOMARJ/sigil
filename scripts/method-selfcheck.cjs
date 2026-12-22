#!/usr/bin/env node
'use strict';
/**
 * Method self-diagnosis meta-monitor (EP-019 follow-up #1).
 *
 * Runs the insights-engine pattern on the METHOD'S OWN telemetry instead of
 * project health. It flags the failure class a human had to find by hand in the
 * 2026-05-30 audit: a sensor that emits no usable signal — a metric pinned at one
 * value for many sessions, or a breach distribution that is 100% one category
 * (the hallmark of a single mis-firing detector, e.g. the 74 phantom S3s).
 *
 * Checks (read-only, never mutates):
 *  - SATURATED_METRIC : trust score unchanged across the last N session reports
 *  - MONO_FAILURE     : >=T breaches but a single severity is ~100% of them
 *  - DEAD_TELEMETRY    : a telemetry file that should be live is missing/empty
 *
 * Usage:
 *   node scripts/method-selfcheck.cjs            # human summary
 *   node scripts/method-selfcheck.cjs --json     # machine findings
 */
const fs = require('node:fs');
const path = require('node:path');

const PROJECT_DIR = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const TRUST = path.join(PROJECT_DIR, '.nomark', 'metrics', 'trust');
const REPORTS_DIR = path.join(TRUST, 'reports');
const SCORE_FILE = path.join(TRUST, 'score.json');

const SATURATION_WINDOW = 5; // last N reports
const MONO_BREACH_MIN = 10; // only flag mono-failure once breaches are non-trivial

/** Parse the FIRST `**Trust Score:** X → Y` transition from text. Returns {from,to} or null. */
function parseReport(text) {
  const m = text.match(/Trust Score:\*\*\s*([\d.]+)\s*(?:→|->)\s*([\d.]+)/);
  if (!m) return null;
  return { from: Number(m[1]), to: Number(m[2]) };
}

/** Parse EVERY transition (report files are append-only — one per session audit). */
function parseTransitions(text) {
  return [...text.matchAll(/Trust Score:\*\*\s*([\d.]+)\s*(?:→|->)\s*([\d.]+)/g)].map((m) => ({
    from: Number(m[1]),
    to: Number(m[2]),
  }));
}

/**
 * A score series is saturated if the last `window` end-scores are all equal.
 * Severity is a three-way, not a binary:
 *  - pinned at 0           → a floored agent — a real alarm (action)
 *  - pinned non-zero, lifetime breaches KNOWN to be zero → the designed steady state
 *    of a clean stewardship repo whose score sits at the 1.0 clamp ceiling — benign (info)
 *  - anything else (breaches on record, OR breach data we cannot read) → warn
 * `lifetimeBreaches` is the `score.lifetime.breaches` map, or undefined when the score
 * file is missing/unreadable. Absence of input must NEVER downgrade to info: a check
 * whose whole job is detecting a no-signal sensor cannot itself go quiet on missing data.
 */
function detectSaturation(series, window, lifetimeBreaches) {
  if (series.length < Math.min(window, 3)) return null;
  const recent = series.slice(-window);
  const vals = recent.map((s) => s.to);
  const allEqual = vals.every((v) => v === vals[0]);
  if (!allEqual) return null;
  const noMovement = recent.every((s) => s.from === s.to);
  let severity;
  if (vals[0] === 0) {
    severity = 'action';
  } else {
    const breachesKnown = lifetimeBreaches != null && typeof lifetimeBreaches === 'object';
    const zeroBreaches = breachesKnown && Object.values(lifetimeBreaches).every((n) => !n);
    severity = zeroBreaches ? 'info' : 'warn';
  }
  const tail = severity === 'info'
    ? ' — expected steady state for a clean, zero-breach repo at the 1.0 clamp ceiling (the clamp also blocks the CHARTER 1.5 Operator threshold — constitutional, owner to reconcile)'
    : ' — the gauge emits no gradient';
  return {
    check: 'SATURATED_METRIC',
    severity,
    message: `trust score pinned at ${vals[0]} across the last ${recent.length} session reports${noMovement ? ' (no per-session movement)' : ''}${tail}`,
    evidence: recent.map((s) => `${s.from}→${s.to}`),
  };
}

/** A breach distribution is a mono-failure if one severity holds ~all of them. */
function detectMonoFailure(breaches, minTotal) {
  const entries = Object.entries(breaches || {}).filter(([, n]) => n > 0);
  const total = entries.reduce((a, [, n]) => a + n, 0);
  if (total < minTotal || entries.length !== 1) return null;
  const [sev, n] = entries[0];
  return {
    check: 'MONO_FAILURE',
    severity: 'action',
    message: `${n}/${total} lifetime breaches are a single severity (${sev}) — 100% one category is the signature of one mis-firing detector, not diverse failure`,
    evidence: [`${sev}=${n}`, `others=0`],
  };
}

function detectDeadTelemetry(files) {
  const out = [];
  for (const { label, p, expectLive } of files) {
    if (!expectLive) continue;
    const exists = fs.existsSync(p);
    const empty = exists && fs.statSync(p).size === 0;
    if (!exists || empty) {
      out.push({
        check: 'DEAD_TELEMETRY',
        severity: 'info',
        message: `${label} is ${exists ? 'empty' : 'missing'} — a loop that should be recording is silent`,
        evidence: [p.replace(PROJECT_DIR + '/', '')],
      });
    }
  }
  return out;
}

function loadScoreSeries() {
  let series = [];
  try {
    const files = fs.readdirSync(REPORTS_DIR).filter((f) => f.endsWith('.md') && !f.includes('dimensional')).sort();
    for (const f of files) {
      // Report files are append-only (oldest→newest top→bottom); take every session.
      for (const r of parseTransitions(fs.readFileSync(path.join(REPORTS_DIR, f), 'utf8'))) {
        series.push({ ...r, file: f });
      }
    }
  } catch { /* no reports dir */ }
  return series;
}

function run() {
  const findings = [];
  const series = loadScoreSeries();

  // Load the score BEFORE the saturation check: its severity depends on whether
  // lifetime breaches are KNOWN to be zero. A missing/unreadable score file yields
  // undefined here, which detectSaturation treats as "unknown" → warn (fail loud).
  let score = {};
  try { score = JSON.parse(fs.readFileSync(SCORE_FILE, 'utf8')); } catch { /* */ }
  const lifetimeBreaches = score.lifetime && score.lifetime.breaches;

  const sat = detectSaturation(series, SATURATION_WINDOW, lifetimeBreaches);
  if (sat) findings.push(sat);

  const mono = detectMonoFailure(lifetimeBreaches, MONO_BREACH_MIN);
  if (mono) findings.push(mono);

  findings.push(...detectDeadTelemetry([
    { label: 'skill-usage.jsonl', p: path.join(PROJECT_DIR, '.nomark', 'metrics', 'skill-usage.jsonl'), expectLive: false },
  ]));

  // Outcome accountability (handoff-first at portfolio scale): is the method's
  // building optimized while system-level OUTCOME goes unverified? The deepest
  // self-diagnosis — measure outcomes, not activity.
  try {
    const { computeGap } = require('./outcome.cjs');
    const og = computeGap();
    // Loud (action) when accountability is broadly missing; quiet reminder (info)
    // once triaged but real product features still lack an outcome verdict.
    if (og.total_done >= 5 && og.gap > 0) {
      findings.push({
        check: 'OUTCOME_GAP',
        severity: og.rate < 0.5 ? 'action' : 'info',
        message: `${og.gap}/${og.total_done} DONE features carry no recorded outcome (${(og.rate * 100).toFixed(0)}% accountable) — system-level outcome unverified (handoff-first). Gap: ${og.gap_features.slice(0, 10).join(', ')}${og.gap_features.length > 10 ? '…' : ''}`,
        evidence: [`gap=${og.gap}`, `accountable=${og.accountable}`, `rate=${(og.rate * 100).toFixed(0)}%`],
      });
    }
  } catch { /* outcome layer absent */ }

  return { findings, scanned: { audits: series.length, score_present: !!score.current } };
}

if (require.main === module) {
  const res = run();
  if (process.argv.includes('--json')) {
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  } else {
    process.stdout.write(`=== Method self-check — scanned ${res.scanned.audits} session audits ===\n`);
    if (!res.findings.length) {
      process.stdout.write('CLEAN — no saturated metrics, mono-failures, or dead telemetry.\n');
    } else {
      for (const f of res.findings) {
        process.stdout.write(`[${f.severity.toUpperCase()}] ${f.check}: ${f.message}\n   evidence: ${f.evidence.join(', ')}\n`);
      }
    }
  }
}

module.exports = { parseReport, parseTransitions, detectSaturation, detectMonoFailure, detectDeadTelemetry, run };
