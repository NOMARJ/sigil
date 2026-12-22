#!/usr/bin/env node
'use strict';
/**
 * Additive drift scorer.
 *
 * Indicator COUNTING is now a pure function of an injectable `snapshot`
 * (`collectIndicatorCounts` / `collectIndicatorDetails`), so it can be tested and
 * calibrated without touching the real filesystem. Everything downstream —
 * the additive weights, the >=4 / >=7 verdicts, the bracket maths and the emitted
 * JSON — is unchanged. `scripts/calibration/lib/drift-metrics.cjs` reads the same
 * counts through a conjunctive policy instead of summing them.
 *
 * Deliberately dependency-free and self-contained: this file ships standalone in
 * the method-init harness bundle, whose build copies scripts one file at a time
 * (packages/method/packages/method-init/scripts/build-harness.cjs COPY_SCRIPTS),
 * so a sibling require here would ship a broken install. The one sibling it now
 * reaches for — context-depletion.cjs — is listed in COPY_SCRIPTS and required
 * defensively: a bundle without it degrades to exchange counting rather than
 * throwing.
 */

const fs = require('fs');
const path = require('path');

// Optional: true depletion read from the live transcript. Absent module (older
// bundle, partial install) => null, and every caller falls back to counting.
let depletionLib = null;
try {
  depletionLib = require('./context-depletion.cjs');
} catch {
  depletionLib = null;
}

const ROOT = process.cwd();
const METRICS_DIR = path.join(ROOT, '.nomark', 'metrics');
const DRIFT_PATH = path.join(METRICS_DIR, 'drift.json');
const BRACKETS_PATH = path.join(ROOT, '.nomark', 'config', 'context-brackets.json');

// Snapshot-relative (POSIX) paths. The snapshot maps them onto whatever backs it.
const INSTINCTS_INDEX = 'tasks/instincts/index.json';
const BRIEFS_DIR = '.nomark/briefs';
const RESOURCES_PATH = '.nomark/resources.json';
const PROGRESS_PATH = 'progress.md';
const MEMORY_DIR = '.nomark/memory';
const REFS_DIR = '.nomark/refs';

/**
 * Percentage points a drifting session's bracket thresholds move down by, the
 * depletion-mode counterpart of drift_multiplier.shift (-5 exchanges).
 */
const DRIFT_PERCENT_SHIFT = 10;

const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;
const BLOAT_THRESHOLD = 30;

function cap(value, max) {
  return Math.min(Math.max(value, 0), max);
}

/**
 * Default snapshot: the real filesystem, rooted at cwd.
 *
 * Every accessor throws exactly like the fs call it wraps, so a read failure is
 * caught by the same per-indicator boundary as before the extraction — including
 * the case where a directory listing succeeds and a later stat inside it fails.
 *
 * @param {string} [root] defaults to process.cwd()
 * @param {number} [nowMs] defaults to Date.now() at call time
 */
function createFsSnapshot(root, nowMs) {
  const base = root === undefined ? process.cwd() : root;
  const abs = (rel) => path.join(base, ...rel.split('/'));
  return {
    now: () => (nowMs === undefined ? Date.now() : nowMs),
    readFile: (rel) => fs.readFileSync(abs(rel), 'utf8'),
    readdir: (rel) => fs.readdirSync(abs(rel)),
    mtimeMs: (rel) => fs.statSync(abs(rel)).mtimeMs,
  };
}

// Each collector returns { details, complete }. `complete: false` means the read
// threw part-way through; the legacy scorer scores such an indicator 0 while
// keeping whatever it had already counted, which is what it always did.
function collectStaleInstincts(snapshot) {
  const details = [];
  try {
    const index = JSON.parse(snapshot.readFile(INSTINCTS_INDEX));
    for (const [id, inst] of Object.entries(index.instincts || {})) {
      if (inst.confidence < 0.2 || inst.status === 'expired') details.push(id);
    }
  } catch {
    return { details, complete: false };
  }
  return { details, complete: true };
}

function collectOrphanedBriefs(snapshot) {
  const details = [];
  const cutoff = snapshot.now() - SEVEN_DAYS_MS;
  try {
    for (const file of snapshot.readdir(BRIEFS_DIR)) {
      if (snapshot.mtimeMs(`${BRIEFS_DIR}/${file}`) < cutoff) details.push(file);
    }
  } catch {
    return { details, complete: false };
  }
  return { details, complete: true };
}

function collectUnverifiedResources(snapshot) {
  const details = [];
  const cutoff = snapshot.now() - THIRTY_DAYS_MS;
  try {
    const resources = JSON.parse(snapshot.readFile(RESOURCES_PATH));
    for (const [id, node] of Object.entries(resources.nodes || {})) {
      if (node.verified === false) {
        details.push(id);
      } else if (node.last_verified) {
        if (new Date(node.last_verified).getTime() < cutoff) details.push(id);
      }
    }
  } catch {
    return { details, complete: false };
  }
  return { details, complete: true };
}

function collectZombieStories(snapshot) {
  const details = [];
  const statusRegex = /^\s*-\s*\*\*Status:\*\*\s*(.+)$/;
  try {
    const lines = snapshot.readFile(PROGRESS_PATH).split('\n');
    let currentStory = null;
    for (let i = 0; i < lines.length; i++) {
      const storyMatch = lines[i].match(/^### (US-\d+):/);
      if (storyMatch) {
        currentStory = storyMatch[1];
        continue;
      }
      if (currentStory) {
        const statusMatch = lines[i].match(statusRegex);
        if (statusMatch) {
          if (statusMatch[1].trim() === 'IN PROGRESS') details.push(currentStory);
          currentStory = null;
        }
      }
    }
  } catch {
    return { details, complete: false };
  }
  return { details, complete: true };
}

function collectMarkdownFiles(snapshot, dir, exclude) {
  try {
    const files = snapshot.readdir(dir).filter((f) => f.endsWith('.md') && f !== exclude);
    return { details: files, complete: true };
  } catch {
    return { details: [], complete: false };
  }
}

function collectAll(snapshot) {
  return {
    staleInstincts: collectStaleInstincts(snapshot),
    orphanedBriefs: collectOrphanedBriefs(snapshot),
    unverifiedResources: collectUnverifiedResources(snapshot),
    zombieStories: collectZombieStories(snapshot),
    memoryFiles: collectMarkdownFiles(snapshot, MEMORY_DIR, 'MEMORY.md'),
    refsFiles: collectMarkdownFiles(snapshot, REFS_DIR, undefined),
  };
}

/**
 * The identifiers behind each count — instinct ids, brief filenames, resource
 * ids, story ids, memory/refs filenames. Runtime-only: this is the evidence
 * source, never a committed fixture.
 * @returns {{ staleInstincts: string[], orphanedBriefs: string[], unverifiedResources: string[],
 *             zombieStories: string[], memoryFiles: string[], refsFiles: string[] }}
 */
function collectIndicatorDetails(snapshot) {
  const collected = collectAll(snapshot);
  const details = {};
  for (const [key, value] of Object.entries(collected)) details[key] = value.details;
  return details;
}

/**
 * The six raw indicator counts. Pure given the snapshot, text-free, and the
 * single input both the additive scorer below and the conjunctive calibration
 * policy read.
 * @returns {{ staleInstincts: number, orphanedBriefs: number, unverifiedResources: number,
 *             zombieStories: number, memoryFiles: number, refsFiles: number }}
 */
function collectIndicatorCounts(snapshot) {
  const collected = collectAll(snapshot);
  const counts = {};
  for (const [key, value] of Object.entries(collected)) counts[key] = value.details.length;
  return counts;
}

function bloatScore(count) {
  return count > BLOAT_THRESHOLD ? cap((count - BLOAT_THRESHOLD) / 10, 2) : 0;
}

// Output name -> count key + the legacy additive weight. Insertion order is the
// order the indicators appear in the emitted JSON.
const INDICATORS = {
  stale_instincts: { key: 'staleInstincts', score: (n) => cap(n / 3, 2) },
  orphaned_briefs: { key: 'orphanedBriefs', score: (n) => cap(n, 2) },
  unverified_resources: { key: 'unverifiedResources', score: (n) => cap(n / 2, 2) },
  zombie_stories: { key: 'zombieStories', score: (n) => cap(n, 2) },
  memory_bloat: { key: 'memoryFiles', score: bloatScore },
  refs_bloat: { key: 'refsFiles', score: bloatScore },
};

/**
 * The legacy additive scores for a set of counts.
 * @param {Record<string, number>} counts from collectIndicatorCounts
 * @returns {Record<string, { count: number, score: number }>}
 */
function scoreCounts(counts) {
  const indicators = {};
  for (const [name, def] of Object.entries(INDICATORS)) {
    const count = counts[def.key];
    indicators[name] = { count, score: def.score(count) };
  }
  return indicators;
}

function scoreSnapshot(snapshot) {
  const collected = collectAll(snapshot);
  const indicators = {};
  for (const [name, def] of Object.entries(INDICATORS)) {
    const { details, complete } = collected[def.key];
    indicators[name] = { count: details.length, score: complete ? def.score(details.length) : 0 };
  }
  return indicators;
}

const DEFAULT_BRACKETS = {
  brackets: [
    { name: 'FRESH', min_exchange: 0, max_exchange: 15 },
    { name: 'MODERATE', min_exchange: 16, max_exchange: 25 },
    { name: 'DEPLETED', min_exchange: 26, max_exchange: 35 },
    { name: 'CRITICAL', min_exchange: 36, max_exchange: 999 }
  ],
  drift_multiplier: { enabled: true, threshold: 7, shift: -5 }
};

function isValidBracketsShape(config) {
  return (
    !!config &&
    Array.isArray(config.brackets) &&
    config.brackets.every(
      b => b && typeof b.name === 'string' && typeof b.min_exchange === 'number' && typeof b.max_exchange === 'number'
    ) &&
    typeof config.drift_multiplier === 'object' &&
    config.drift_multiplier !== null
  );
}

function loadBrackets() {
  let raw;
  try {
    raw = fs.readFileSync(BRACKETS_PATH, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return DEFAULT_BRACKETS;
    process.stderr.write('[drift-scorer] context-brackets.json malformed — using defaults\n');
    return DEFAULT_BRACKETS;
  }
  try {
    const parsed = JSON.parse(raw);
    if (!isValidBracketsShape(parsed)) throw new Error('invalid shape');
    return parsed;
  } catch {
    process.stderr.write('[drift-scorer] context-brackets.json malformed — using defaults\n');
    return DEFAULT_BRACKETS;
  }
}

function determineBracket(exchangeCount, driftScore, bracketsConfig) {
  const config = bracketsConfig || loadBrackets();
  const shift = config.drift_multiplier.enabled && driftScore >= config.drift_multiplier.threshold
    ? config.drift_multiplier.shift
    : 0;

  const adjusted = config.brackets.map(b => ({
    name: b.name,
    min_exchange: Math.max(0, b.min_exchange + shift),
    max_exchange: b.max_exchange === 999 ? 999 : Math.max(0, b.max_exchange + shift)
  }));

  for (let i = adjusted.length - 1; i >= 0; i--) {
    if (exchangeCount >= adjusted[i].min_exchange) {
      return {
        bracket: adjusted[i].name,
        thresholds: Object.fromEntries(adjusted.map(b => [b.name, b.min_exchange]))
      };
    }
  }

  return { bracket: 'FRESH', thresholds: Object.fromEntries(adjusted.map(b => [b.name, b.min_exchange])) };
}

function buildSuggestions(indicators) {
  const suggestions = [];
  if (indicators.stale_instincts.count > 0) suggestions.push('/prune');
  if (indicators.orphaned_briefs.count > 0) suggestions.push('archive old briefs');
  if (indicators.unverified_resources.count > 0) suggestions.push('/resources verify');
  if (indicators.zombie_stories.count > 0) suggestions.push('review zombie stories in progress.md');
  if (indicators.memory_bloat.score > 0) suggestions.push('prune old memory files');
  if (indicators.refs_bloat.score > 0) suggestions.push('prune stale .nomark/refs/ files');
  return suggestions;
}

/**
 * Depletion reading for this invocation, or null.
 *
 * Deliberately opt-in. Counting exchanges is what every automated caller does
 * today (all of them pass 0), and a scorer that silently changed its verdict
 * based on a file outside the repo would be surprising and untestable. So a
 * reading is used only when the caller asks for one:
 *   --transcript <path>   the path a hook already has in its payload
 *   --auto-transcript     find the newest transcript for this project
 *   NOMARK_CONTEXT_TRANSCRIPT=<path>
 * With no flag the behaviour is byte-identical to before.
 *
 * @param {string[]} argv
 * @returns {{tokens:number, window:number, percent:number, transcript:string}|null}
 */
function readDepletion(argv, env = process.env) {
  if (!depletionLib) return null;
  const flagIndex = argv.indexOf('--transcript');
  const explicit =
    (flagIndex >= 0 ? argv[flagIndex + 1] : undefined) || env.NOMARK_CONTEXT_TRANSCRIPT;
  const auto = argv.includes('--auto-transcript');
  if (!explicit && !auto) return null;
  try {
    return depletionLib.measureDepletion({
      transcriptPath: explicit,
      cwd: ROOT,
      window: env.NOMARK_CONTEXT_WINDOW,
    });
  } catch {
    return null;
  }
}

function run() {
  const argv = process.argv.slice(2);
  const exchangeCount = parseInt(argv[0] || '0', 10) || 0;

  const indicators = scoreSnapshot(createFsSnapshot(ROOT));

  const score = Object.values(indicators).reduce((sum, i) => sum + i.score, 0);

  const bracketsConfig = loadBrackets();
  let { bracket, thresholds } = determineBracket(exchangeCount, score, bracketsConfig);

  // A real reading beats a turn count. One heavy build turn costs an order of
  // magnitude more context than a discussion turn, so exchange counting can
  // report FRESH at three quarters full — and since every automated caller
  // passes 0, it almost always does.
  const depletion = readDepletion(argv);
  let bracketSource = 'exchange_count';
  if (depletion) {
    const percentThresholds = depletionLib.percentThresholdsFrom(bracketsConfig);
    // Drift escalates depletion the same way it escalates turn counts: a drifting
    // session reaches each bracket earlier.
    const shift =
      bracketsConfig.drift_multiplier.enabled && score >= bracketsConfig.drift_multiplier.threshold
        ? DRIFT_PERCENT_SHIFT
        : 0;
    bracket = depletionLib.bracketFromPercent(depletion.percent - shift, percentThresholds);
    bracketSource = 'transcript';
  }

  let threshold = 'healthy';
  if (score >= 7) threshold = 'auto_groom';
  else if (score >= 4) threshold = 'groom_available';

  const suggestions = score >= 4 ? buildSuggestions(indicators) : [];

  const output = {
    score: Math.round(score * 100) / 100,
    bracket,
    exchange_count: exchangeCount,
    bracket_source: bracketSource,
    ...(depletion
      ? {
          depletion: {
            tokens: depletion.tokens,
            window: depletion.window,
            percent: depletion.percent,
          },
        }
      : {}),
    adjusted_thresholds: thresholds,
    indicators: Object.fromEntries(
      Object.entries(indicators).map(([k, v]) => [k, { count: v.count, score: Math.round(v.score * 100) / 100 }])
    ),
    threshold,
    suggestions,
    computed_at: new Date().toISOString()
  };

  if (!fs.existsSync(METRICS_DIR)) {
    fs.mkdirSync(METRICS_DIR, { recursive: true });
  }
  fs.writeFileSync(DRIFT_PATH, JSON.stringify(output, null, 2) + '\n');

  process.stdout.write(JSON.stringify(output, null, 2) + '\n');
}

if (require.main === module) run();

module.exports = {
  createFsSnapshot,
  collectIndicatorCounts,
  collectIndicatorDetails,
  scoreCounts,
  BLOAT_THRESHOLD,
};
