#!/usr/bin/env node
/**
 * Extended-thinking capture into NOMARK session JSONL.
 *
 * Reads Claude Code's upstream transcript at
 * ~/.claude/projects/<slug>/<uuid>.jsonl, extracts assistant-turn thinking blocks
 * with non-empty text, applies secret redaction + size truncation, dedupes against
 * records already in the target NOMARK session file, and appends new records.
 *
 * Optionally canary-stamps the NOMARK session file on first write so the line-1
 * canary covers all subsequent thinking records (see scripts/canary-scope.json
 * `sessions` scope).
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_CAP_BYTES = 32768;

// FR-5 — reuse governance-capture.cjs secret patterns verbatim. Do not invent new
// patterns here; the governance-capture set is the canonical floor.
const GOV_CAPTURE_PATH = path.join(__dirname, '..', 'claude-harness', 'hooks', 'governance-capture.cjs');

function loadSecretPatterns() {
  // The governance-capture hook does not export its patterns; the canonical text is
  // the source of truth. We mirror the SECRET_PATTERNS array here by parsing the
  // hook file at require time. This couples thinking-capture to the hook file but
  // keeps redaction identical to governance-capture by construction.
  let src;
  try {
    src = fs.readFileSync(GOV_CAPTURE_PATH, 'utf8');
  } catch {
    // Fall back to inline patterns mirrored from the canonical hook file
    // (last reviewed 2026-05-12). If the hook file is renamed, this fallback
    // protects redaction; the test suite still asserts coverage.
    return [
      { name: 'aws_access_key', pattern: /AKIA[0-9A-Z]{16}/ },
      { name: 'aws_secret_key', pattern: /(?:aws_secret|secret_key|secretkey)\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}/i },
      { name: 'github_token', pattern: /(?:ghp|gho|ghs|ghr)_[A-Za-z0-9_]{36,}/ },
      { name: 'private_key', pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/ },
      { name: 'jwt', pattern: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
      { name: 'generic_secret', pattern: /(?:password|secret|token|api_key|apikey|auth_token)\s*[=:]\s*["'][^"']{8,}["']/i },
      { name: 'slack_token', pattern: /xox[bprs]-[0-9]{10,}-[A-Za-z0-9-]+/ },
      { name: 'stripe_key', pattern: /(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}/ },
    ];
  }

  // Parse the SECRET_PATTERNS array from the hook source. The hook defines it as
  //   const SECRET_PATTERNS = [
  //     { name: "AWS Access Key", pattern: /AKIA[0-9A-Z]{16}/ },
  //     ...
  //   ];
  // We do not eval the file — too risky. Instead we evaluate the array literal
  // text in an isolated Function() context. The hook ships in this repo and is
  // governance-controlled; this is acceptable per CLAUDE.md "Read before editing".
  const startMarker = 'const SECRET_PATTERNS = [';
  const startIdx = src.indexOf(startMarker);
  if (startIdx === -1) return loadSecretPatterns.__fallback();
  // Find balanced closing bracket
  let i = startIdx + startMarker.length - 1; // points at '['
  let depth = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '[') depth++;
    else if (c === ']') {
      depth--;
      if (depth === 0) { i++; break; }
    }
    i++;
  }
  const arrText = src.slice(startIdx + 'const SECRET_PATTERNS = '.length, i);
  try {
    const arr = new Function('return ' + arrText)();
    return arr.map((entry) => ({
      name: String(entry.name || 'unknown').toLowerCase().replace(/\s+/g, '_'),
      pattern: entry.pattern,
    }));
  } catch {
    // Fall back to the inline mirror (same set as above) — used only when the
    // hook file is unreadable or the array can't be parsed.
    return [
      { name: 'aws_access_key', pattern: /AKIA[0-9A-Z]{16}/ },
      { name: 'aws_secret_key', pattern: /(?:aws_secret|secret_key|secretkey)\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}/i },
      { name: 'github_token', pattern: /(?:ghp|gho|ghs|ghr)_[A-Za-z0-9_]{36,}/ },
      { name: 'private_key', pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/ },
      { name: 'jwt', pattern: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
      { name: 'generic_secret', pattern: /(?:password|secret|token|api_key|apikey|auth_token)\s*[=:]\s*["'][^"']{8,}["']/i },
      { name: 'slack_token', pattern: /xox[bprs]-[0-9]{10,}-[A-Za-z0-9-]+/ },
      { name: 'stripe_key', pattern: /(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}/ },
    ];
  }
}

let _patterns = null;
function getPatterns() {
  if (!_patterns) _patterns = loadSecretPatterns();
  return _patterns;
}

// F-073 SEC-US-003 — prefer the @nomark-ai/secure redaction engine (wider
// detector suite + audit-event emission) at this egress boundary. Loading is
// defensive: if the package is unavailable the writer falls back to the local
// redactSecrets floor. Redaction must NEVER block the write (fail-open).
let _secure;
let _secureTried = false;
function loadSecure() {
  if (_secureTried) return _secure;
  _secureTried = true;
  try {
    _secure = require('../../../../secure/src/redact/index.ts');
  } catch {
    _secure = null;
  }
  return _secure;
}

// F-074 SEC-US-011 — DLP classification at the same thinking-capture write
// boundary as the P1 secrets redaction above. Fail-open, loud: never blocks
// the capture; see dlp/scan/boundary.ts for the block-verdict fallback.
let _secureDlp;
let _secureDlpTried = false;
function loadSecureDlp() {
  if (_secureDlpTried) return _secureDlp;
  _secureDlpTried = true;
  try {
    _secureDlp = require('../../../../secure/src/dlp/scan/index.ts');
  } catch {
    _secureDlp = null;
  }
  return _secureDlp;
}

function redactSecrets(text) {
  if (typeof text !== 'string' || text.length === 0) return text;
  let out = text;
  for (const { name, pattern } of getPatterns()) {
    // Use global+sticky-equivalent by manually re-applying until no further match.
    // Most patterns don't carry a /g flag, so .replace handles the first occurrence.
    // We loop until stable so multi-occurrence redaction works.
    const globalPattern = new RegExp(pattern.source, (pattern.flags || '').replace('g', '') + 'g');
    out = out.replace(globalPattern, `<REDACTED:${name}>`);
  }
  return out;
}

function truncate(text, capBytes) {
  if (typeof text !== 'string') return { text: '', truncated: false };
  if (Buffer.byteLength(text, 'utf8') <= capBytes) return { text, truncated: false };
  // Walk codepoints, accumulating bytes until we would exceed the cap.
  const codepoints = Array.from(text);
  let acc = '';
  let accBytes = 0;
  for (const cp of codepoints) {
    const cpBytes = Buffer.byteLength(cp, 'utf8');
    if (accBytes + cpBytes > capBytes) break;
    acc += cp;
    accBytes += cpBytes;
  }
  return { text: acc, truncated: true };
}

function readConfig({ projectDir } = {}) {
  const dir = projectDir || process.env.CLAUDE_PROJECT_DIR || process.cwd();
  const cfgPath = path.join(dir, '.nomark', 'config.json');
  let cfg = {};
  try {
    cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  } catch {
    cfg = {};
  }
  const thinking_max_bytes = (cfg.transcript && Number.isFinite(cfg.transcript.thinking_max_bytes))
    ? cfg.transcript.thinking_max_bytes
    : DEFAULT_CAP_BYTES;
  return { thinking_max_bytes };
}

function extractThinkingBlocks(upstreamPath) {
  if (!fs.existsSync(upstreamPath)) return [];
  const raw = fs.readFileSync(upstreamPath, 'utf8');
  const blocks = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let obj;
    try { obj = JSON.parse(trimmed); } catch { continue; }
    if (!obj || obj.type !== 'assistant') continue;
    const msg = obj.message;
    if (!msg || !Array.isArray(msg.content)) continue;
    for (const c of msg.content) {
      if (!c || c.type !== 'thinking') continue;
      if (typeof c.thinking !== 'string' || c.thinking.length === 0) continue;
      blocks.push({
        ts: obj.timestamp,
        role: 'thinking',
        text: c.thinking,
        model: msg.model,
        upstream_uuid: obj.uuid,
      });
    }
  }
  return blocks;
}

function readExistingUpstreamUuids(nomarkPath) {
  if (!fs.existsSync(nomarkPath)) return new Set();
  const seen = new Set();
  try {
    const raw = fs.readFileSync(nomarkPath, 'utf8');
    for (const line of raw.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const obj = JSON.parse(trimmed);
        if (obj && obj.role === 'thinking' && typeof obj._upstream_uuid === 'string') {
          seen.add(obj._upstream_uuid);
        }
      } catch { /* skip malformed lines */ }
    }
  } catch { /* file missing or unreadable */ }
  return seen;
}

function ensureCanaryStamp(filePath) {
  // Lazy-require canary-inject so this module remains usable in environments that
  // don't have the canary infra (test isolation, future re-use). The injection
  // is idempotent.
  try {
    if (!fs.existsSync(filePath)) fs.writeFileSync(filePath, '');
    const sz = fs.statSync(filePath).size;
    // For an empty file, write a minimal payload first so canary-inject has
    // something to hash. We use a single space which canary-inject's jsonl format
    // detection treats as "no first record" and falls back to writing the canary
    // line as the first line.
    if (sz === 0) {
      // canary-inject's jsonl path writes `canaryRecord + sep + content`. With
      // empty content this yields just the canary record. That's the desired
      // shape: line 1 is the canary, subsequent lines are real records.
      // No content to seed.
    }
    const { prepend } = require(path.join(__dirname, 'canary-inject.cjs'));
    prepend(filePath);
    // canary-inject for jsonl writes the canary record without a trailing newline
    // when the source content is empty. Ensure the file ends with a newline so
    // subsequent appendFileSync calls land on their own line.
    const after = fs.readFileSync(filePath, 'utf8');
    if (after.length > 0 && !after.endsWith('\n')) {
      fs.appendFileSync(filePath, '\n');
    }
  } catch (err) {
    // Non-fatal — log to stderr but do not abort the capture. Producer
    // responsibility; forward-only.
    process.stderr.write(`thinking-capture: canary-stamp warning on ${filePath}: ${err.message}\n`);
  }
}

function projectAndAppend(upstreamPath, nomarkPath, opts = {}) {
  const {
    canaryStamp = true,
    capBytes,
    story_id,
    projectDir,
  } = opts;
  const cfg = readConfig({ projectDir });
  const effectiveCap = Number.isFinite(capBytes) ? capBytes : cfg.thinking_max_bytes;

  if (canaryStamp) {
    ensureCanaryStamp(nomarkPath);
  } else if (!fs.existsSync(nomarkPath)) {
    fs.writeFileSync(nomarkPath, '');
  }

  const upstream = extractThinkingBlocks(upstreamPath);
  const seen = readExistingUpstreamUuids(nomarkPath);
  let appended = 0;
  let skipped_signature_only = 0;
  let skipped_duplicate = 0;
  let truncated = 0;

  for (const blk of upstream) {
    if (blk.upstream_uuid && seen.has(blk.upstream_uuid)) {
      skipped_duplicate++;
      continue;
    }
    const secure = loadSecure();
    let redacted;
    if (secure) {
      // redactForBoundary redacts + emits a content-free audit event; fail-open.
      redacted = secure.redactForBoundary(blk.text, 'thinking', { projectDir }).text;
    } else {
      redacted = redactSecrets(blk.text);
    }
    const secureDlp = loadSecureDlp();
    if (secureDlp) {
      // DLP classification at the same boundary; fail-open, loud (see loader above).
      redacted = secureDlp.dlpForBoundary(redacted, 'thinking', { projectDir }).output;
    }
    const { text, truncated: wasTruncated } = truncate(redacted, effectiveCap);
    const record = {
      ts: blk.ts,
      role: 'thinking',
      text,
    };
    if (story_id) record.story_id = story_id;
    if (blk.model) record.model = blk.model;
    if (wasTruncated) { record.truncated = true; truncated++; }
    if (blk.upstream_uuid) record._upstream_uuid = blk.upstream_uuid;
    fs.appendFileSync(nomarkPath, JSON.stringify(record) + '\n');
    if (blk.upstream_uuid) seen.add(blk.upstream_uuid);
    appended++;
  }

  return { appended, skipped_signature_only, skipped_duplicate, truncated };
}

// ---- CLI ----
function cliMain(argv) {
  // node thinking-capture.cjs <upstream-jsonl> <nomark-jsonl> [--story-id=ID] [--no-canary]
  const args = argv.slice(2);
  const opts = { canaryStamp: true };
  const positional = [];
  for (const a of args) {
    if (a === '--no-canary') opts.canaryStamp = false;
    else if (a.startsWith('--story-id=')) opts.story_id = a.slice('--story-id='.length);
    else if (a.startsWith('--cap-bytes=')) opts.capBytes = Number(a.slice('--cap-bytes='.length));
    else positional.push(a);
  }
  if (positional.length < 2) {
    console.error('usage: thinking-capture.cjs <upstream-jsonl> <nomark-jsonl> [--story-id=ID] [--no-canary] [--cap-bytes=N]');
    process.exit(2);
  }
  const stats = projectAndAppend(positional[0], positional[1], opts);
  console.log(JSON.stringify(stats));
}

if (require.main === module) {
  cliMain(process.argv);
}

module.exports = {
  extractThinkingBlocks,
  redactSecrets,
  truncate,
  projectAndAppend,
  readConfig,
  DEFAULT_CAP_BYTES,
};
