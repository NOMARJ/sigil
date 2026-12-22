#!/usr/bin/env node
'use strict';
/**
 * True context depletion, read from the live Claude Code transcript.
 *
 * The method has always bracketed a session by counting exchanges. That is a
 * poor proxy and the repo knows it: one build turn that reads six files costs
 * an order of magnitude more context than a discussion turn, so a session can
 * sit at "FRESH: 8 exchanges" while actually being three quarters full.
 *
 * The harness already writes the real number. Every assistant record in the
 * session JSONL carries a `message.usage` block, and the newest one states the
 * resident context of the turn that just ran:
 *
 *     input_tokens + cache_read_input_tokens + cache_creation_input_tokens
 *
 * (output_tokens is excluded on purpose — generated tokens are not resident
 * context.) Reading the tail of that file costs one seek and no API call.
 *
 * Deliberately dependency-free (node stdlib only) for the same reason
 * drift-scorer.cjs is: this file ships standalone in the method-init harness
 * bundle, which copies scripts one at a time.
 *
 * Never throws. Every entry point returns null rather than failing a caller —
 * a hook that cannot measure depletion must fall back to counting, not die.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

/** Bytes of transcript tail to read. A usage block sits in the last few KB. */
const TAIL_BYTES = 256 * 1024;

/**
 * Known context-window tiers, ascending. Claude Code runs 200k and 1M windows
 * depending on model and settings, and a hook cannot ask which is active. So
 * rather than assume one and mislabel everything above it as "implausible",
 * infer the smallest tier that could hold the observed reading.
 */
const WINDOW_TIERS = [200000, 500000, 1000000];

/** Percent-of-window thresholds. A bracket starts at its entry percent. */
const DEFAULT_PERCENT_THRESHOLDS = {
  FRESH: 0,
  MODERATE: 20,
  DEPLETED: 45,
  CRITICAL: 70,
};

/**
 * Claude Code stores a project's transcripts under a directory named after the
 * project path with the separators flattened to dashes.
 * @param {string} cwd
 * @returns {string} e.g. /root/.claude/projects/-home-user-nomark-mono
 */
function projectTranscriptDir(cwd) {
  const slug = String(cwd).replace(/[/\\]/g, '-');
  return path.join(os.homedir(), '.claude', 'projects', slug);
}

/**
 * Newest session transcript for a project directory.
 *
 * Only files directly in the project dir are considered: subagent and workflow
 * transcripts live in nested directories and describe a different context than
 * the session asking the question.
 *
 * @param {string} [cwd] defaults to process.cwd()
 * @returns {string|null} absolute path, or null when none is readable
 */
function findTranscript(cwd) {
  try {
    const dir = projectTranscriptDir(cwd === undefined ? process.cwd() : cwd);
    const newest = fs
      .readdirSync(dir)
      .filter((f) => f.endsWith('.jsonl'))
      .map((f) => {
        const full = path.join(dir, f);
        try {
          const st = fs.statSync(full);
          return st.isFile() ? { full, mtimeMs: st.mtimeMs } : null;
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => b.mtimeMs - a.mtimeMs)[0];
    return newest ? newest.full : null;
  } catch {
    return null;
  }
}

/**
 * Read the tail of a file without loading the whole thing. A long session
 * transcript is tens of megabytes; the answer is always at the end.
 * @returns {string} tail text, or '' when unreadable
 */
function readTail(filePath, tailBytes = TAIL_BYTES) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const size = fs.fstatSync(fd).size;
    const start = Math.max(0, size - tailBytes);
    const length = size - start;
    if (length <= 0) return '';
    const buf = Buffer.allocUnsafe(length);
    fs.readSync(fd, buf, 0, length, start);
    return buf.toString('utf8');
  } catch {
    return '';
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        /* already gone */
      }
    }
  }
}

/**
 * Resident context of the newest assistant turn in a transcript tail.
 *
 * Scans newest-first and stops at the first record carrying a usage block, so
 * cost is a handful of JSON.parse calls rather than a whole-file walk. The
 * first line of a tail read is usually a partial record; it simply fails to
 * parse and is skipped.
 *
 * @param {string} tailText
 * @returns {number|null} resident tokens, or null when no usage block is present
 */
function newestResidentTokens(tailText) {
  if (!tailText) return null;
  const lines = tailText.split('\n');
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line) continue;
    let record;
    try {
      record = JSON.parse(line);
    } catch {
      continue;
    }
    const usage = record && record.message && record.message.usage;
    if (!usage) continue;
    const tokens =
      (Number(usage.input_tokens) || 0) +
      (Number(usage.cache_read_input_tokens) || 0) +
      (Number(usage.cache_creation_input_tokens) || 0);
    if (tokens > 0) return tokens;
  }
  return null;
}

/**
 * Context window to measure a reading against.
 *
 * An explicit override always wins. Otherwise the smallest known tier that
 * could hold the reading is used, because a reading larger than the assumed
 * window means the assumption was wrong — not that the reading was.
 *
 * @param {number} tokens resident reading
 * @param {string|number} [override] e.g. env NOMARK_CONTEXT_WINDOW
 * @returns {number} window size in tokens
 */
function resolveWindow(tokens, override) {
  const explicit = Number(override);
  if (Number.isFinite(explicit) && explicit > 0) return explicit;
  for (const tier of WINDOW_TIERS) {
    if (tokens <= tier) return tier;
  }
  return tokens;
}

/**
 * Measure depletion for a session.
 *
 * @param {object} [opts]
 * @param {string} [opts.transcriptPath] path from the hook payload's
 *   `transcript_path`; the only fully reliable source. Falls back to the
 *   newest transcript for `cwd` when absent.
 * @param {string} [opts.cwd]
 * @param {string|number} [opts.window] explicit context window
 * @param {number} [opts.tailBytes]
 * @returns {{tokens:number, window:number, percent:number, transcript:string}|null}
 *   null when no reading is available (no transcript, no usage block yet).
 */
function measureDepletion(opts = {}) {
  const transcript = opts.transcriptPath && fs.existsSync(opts.transcriptPath)
    ? opts.transcriptPath
    : findTranscript(opts.cwd);
  if (!transcript) return null;

  const tokens = newestResidentTokens(readTail(transcript, opts.tailBytes));
  if (tokens === null) return null;

  const window = resolveWindow(tokens, opts.window);
  const percent = Math.round((tokens / window) * 1000) / 10;
  return { tokens, window, percent, transcript };
}

/**
 * Bracket name for a depletion percentage.
 *
 * @param {number} percent
 * @param {Record<string, number>} [thresholds] entry percent per bracket
 * @returns {string} bracket name
 */
function bracketFromPercent(percent, thresholds) {
  const table = thresholds || DEFAULT_PERCENT_THRESHOLDS;
  const ordered = Object.entries(table).sort((a, b) => a[1] - b[1]);
  let name = ordered[0][0];
  for (const [bracket, entry] of ordered) {
    if (percent >= entry) name = bracket;
  }
  return name;
}

/**
 * Percent thresholds from a brackets config, when it declares them.
 * A config without `min_percent` on any bracket returns null, so callers keep
 * counting exchanges exactly as before.
 *
 * @param {object} config parsed context-brackets.json
 * @returns {Record<string, number>|null}
 */
function percentThresholdsFrom(config) {
  if (!config || !Array.isArray(config.brackets)) return null;
  const table = {};
  let declared = false;
  for (const bracket of config.brackets) {
    if (!bracket || typeof bracket.name !== 'string') continue;
    if (typeof bracket.min_percent === 'number') {
      table[bracket.name] = bracket.min_percent;
      declared = true;
    }
  }
  return declared ? table : null;
}

module.exports = {
  TAIL_BYTES,
  WINDOW_TIERS,
  DEFAULT_PERCENT_THRESHOLDS,
  projectTranscriptDir,
  findTranscript,
  readTail,
  newestResidentTokens,
  resolveWindow,
  measureDepletion,
  bracketFromPercent,
  percentThresholdsFrom,
};

if (require.main === module) {
  const argv = process.argv.slice(2);
  const idx = argv.indexOf('--transcript');
  const reading = measureDepletion({
    transcriptPath: idx >= 0 ? argv[idx + 1] : undefined,
    window: process.env.NOMARK_CONTEXT_WINDOW,
  });
  if (!reading) {
    process.stderr.write('[context-depletion] no reading available\n');
    process.exit(1);
  }
  process.stdout.write(
    JSON.stringify({ ...reading, bracket: bracketFromPercent(reading.percent) }, null, 2) + '\n'
  );
}
