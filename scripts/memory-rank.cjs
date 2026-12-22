#!/usr/bin/env node
/**
 * memory-rank.cjs — hand-rolled BM25 ranker over NOMARK memory corpus.
 * Stdlib-only, zero npm deps. Always on (obj-1) — grep-parity fallback (null)
 * keeps it safe at any corpus size, including near-empty.
 *
 * Corpus (chunk = one `### `-delimited section, or whole file if no `### `):
 *   .nomark/memory/*.md, tasks/lessons.md (LES entries), tasks/instincts/proven/*.md
 *
 * Index cache: .nomark/cache/memory-rank-index.json (git-ignored, lazily rebuilt).
 *
 * CLI: node scripts/memory-rank.cjs "<query>"
 *   -> JSON array [{node_id, source, snippet, score}] or the JSON literal null,
 *      exit 0 in both cases. Nonzero exit only on a usage error (no query given).
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const CONFIG_PATH = path.join(ROOT, '.nomark', 'config', 'memory-rank.json');
const CACHE_DIR = path.join(ROOT, '.nomark', 'cache');
const INDEX_PATH = path.join(CACHE_DIR, 'memory-rank-index.json');

const DEFAULT_CONFIG = {
  k1: 1.2,
  b: 0.75,
  index_version: 1,
  embed_trigger_chunk_count: null,
  precision_floor: 0.7,
};

function loadConfig() {
  try {
    const raw = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    return { ...DEFAULT_CONFIG, ...raw };
  } catch {
    return { ...DEFAULT_CONFIG };
  }
}

function tokenize(text) {
  return (text || '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 2);
}

// `### {header}`-prefixed id (e.g. LES-102) wins; else a slug of the header.
function sectionId(header, fileBase, index) {
  const m = header.match(/^([A-Za-z]{1,10}-\d+)/);
  if (m) return m[1].toUpperCase();
  const slug = header
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-+|-+$)/g, '')
    .slice(0, 48);
  return slug || `${fileBase}-${index}`;
}

// Chunk unit (obj-2, used everywhere): one `### `-delimited section, or the
// whole file when it has no `### ` delimiter. Returns null for the latter
// case so the caller falls back to a single whole-file chunk.
function splitChunks(content) {
  const headerRe = /^### (.+)$/gm;
  const matches = [...content.matchAll(headerRe)];
  if (matches.length === 0) return null;
  const chunks = [];
  for (let i = 0; i < matches.length; i++) {
    const start = matches[i].index;
    const end = i + 1 < matches.length ? matches[i + 1].index : content.length;
    chunks.push({ header: matches[i][1].trim(), text: content.slice(start, end).trim() });
  }
  return chunks;
}

function snippetOf(text) {
  const oneLine = text.replace(/\s+/g, ' ').trim();
  return oneLine.length > 200 ? `${oneLine.slice(0, 200)}…` : oneLine;
}

function listSourceFiles() {
  const files = [];
  const memDir = path.join(ROOT, '.nomark', 'memory');
  if (fs.existsSync(memDir)) {
    for (const f of fs.readdirSync(memDir)) {
      if (f.endsWith('.md')) files.push(path.join(memDir, f));
    }
  }
  const lessons = path.join(ROOT, 'tasks', 'lessons.md');
  if (fs.existsSync(lessons)) files.push(lessons);
  const provenDir = path.join(ROOT, 'tasks', 'instincts', 'proven');
  if (fs.existsSync(provenDir)) {
    for (const f of fs.readdirSync(provenDir)) {
      if (f.endsWith('.md')) files.push(path.join(provenDir, f));
    }
  }
  return files;
}

// Per-file failures (unreadable, deleted mid-scan) are skipped, not fatal —
// they degrade the corpus, they don't crash the ranker (constraint 7).
function extractChunks(filePath) {
  let content;
  try {
    content = fs.readFileSync(filePath, 'utf8');
  } catch {
    return [];
  }
  const rel = path.relative(ROOT, filePath);
  const base = path.basename(filePath, '.md');
  const sections = splitChunks(content);
  if (!sections) {
    const text = content.trim();
    if (!text) return [];
    return [{ node_id: base, source: rel, text, snippet: snippetOf(text) }];
  }
  return sections
    .filter((s) => s.text)
    .map((s, i) => ({
      node_id: sectionId(s.header, base, i),
      source: rel,
      text: s.text,
      snippet: snippetOf(s.text),
    }));
}

function gatherChunks() {
  const files = listSourceFiles();
  const chunks = [];
  for (const f of files) chunks.push(...extractChunks(f));
  return { files, chunks };
}

function sourceMtimes(files) {
  const map = {};
  for (const f of files) {
    try {
      map[f] = fs.statSync(f).mtimeMs;
    } catch {
      map[f] = null;
    }
  }
  return map;
}

// BM25 statistics for a chunk list. Shared by the on-disk index (buildIndex)
// and the in-memory external-corpus ranker (rankCorpus).
function indexChunks(chunks) {
  const df = new Map();
  for (const c of chunks) {
    const seen = new Set(tokenize(c.text));
    for (const t of seen) df.set(t, (df.get(t) || 0) + 1);
  }
  const N = chunks.length;
  const idf = {};
  for (const [t, n] of df) idf[t] = Math.log(1 + (N - n + 0.5) / (n + 0.5));

  let totalLen = 0;
  const docs = chunks.map((c) => {
    const tokens = tokenize(c.text);
    totalLen += tokens.length;
    const tf = {};
    for (const t of tokens) tf[t] = (tf[t] || 0) + 1;
    return { node_id: c.node_id, source: c.source, snippet: c.snippet, len: tokens.length, tf };
  });
  const avgdl = N > 0 ? totalLen / N : 0;
  return { chunks: docs, idf, avgdl };
}

function buildIndex(config) {
  const { files, chunks } = gatherChunks();
  if (chunks.length === 0) return null;
  const { chunks: docs, idf, avgdl } = indexChunks(chunks);

  return {
    index_version: config.index_version,
    built_at: Date.now(),
    chunk_count: chunks.length,
    chunks: docs,
    idf,
    avgdl,
    source_mtimes: sourceMtimes(files),
  };
}

// Rebuild trigger (lazy): index missing/unparseable, index_version bumped,
// the corpus file list changed, or any source mtime is newer than built_at.
function isStale(index, config) {
  if (!index) return true;
  if (index.index_version !== config.index_version) return true;
  const currentFiles = listSourceFiles();
  const storedFiles = Object.keys(index.source_mtimes || {});
  if (currentFiles.length !== storedFiles.length) return true;
  for (const f of currentFiles) {
    if (!(f in (index.source_mtimes || {}))) return true;
    let mtime;
    try {
      mtime = fs.statSync(f).mtimeMs;
    } catch {
      return true;
    }
    if (mtime > (index.built_at || 0)) return true;
  }
  return false;
}

function loadIndex() {
  try {
    return JSON.parse(fs.readFileSync(INDEX_PATH, 'utf8'));
  } catch {
    return null;
  }
}

function writeIndex(index) {
  try {
    if (!fs.existsSync(CACHE_DIR)) fs.mkdirSync(CACHE_DIR, { recursive: true });
    fs.writeFileSync(INDEX_PATH, JSON.stringify(index));
  } catch {
    // Non-fatal: the caller still has the in-memory index for this invocation.
  }
}

function loadOrBuildIndex(config) {
  let index = loadIndex();
  if (isStale(index, config)) {
    index = buildIndex(config);
    if (index) writeIndex(index);
  }
  return index;
}

function bm25(doc, queryTokens, idf, avgdl, k1, b) {
  let s = 0;
  for (const q of queryTokens) {
    // Own keys only: a query word such as "constructor" must not read
    // Object.prototype and turn the score into NaN.
    if (!Object.hasOwn(doc.tf, q) || !Object.hasOwn(idf, q)) continue;
    const tf = doc.tf[q];
    const termIdf = idf[q];
    s += termIdf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + (b * doc.len) / avgdl)));
  }
  return s;
}

// Returns [{node_id, source, snippet, score}] ranked desc, or null on
// missing/stale-unrebuildable/parse-error/empty-corpus/no-match (constraint 7
// grep-parity fallback signal).
function rank(query, opts = {}) {
  const limit = opts.limit || 5;
  try {
    const config = loadConfig();
    const queryTokens = tokenize(query);
    if (queryTokens.length === 0) return null;

    const index = loadOrBuildIndex(config);
    if (!index || !index.chunks || index.chunks.length === 0) return null;

    const scored = index.chunks
      .map((doc) => ({
        node_id: doc.node_id,
        source: doc.source,
        snippet: doc.snippet,
        score: bm25(doc, queryTokens, index.idf, index.avgdl, config.k1, config.b),
      }))
      .filter((r) => r.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, limit);

    return scored.length > 0 ? scored : null;
  } catch {
    return null;
  }
}

// Ranks a caller-supplied corpus ([{node_id, source, text}]) as one merged
// index, in memory. It never reads or writes the on-disk cache, so scores from
// different repos are comparable. Same null contract as rank().
function rankCorpus(query, corpus, opts = {}) {
  const limit = opts.limit || 5;
  try {
    const config = loadConfig();
    const queryTokens = [...new Set(tokenize(query))];
    if (queryTokens.length === 0 || !Array.isArray(corpus)) return null;
    const chunks = corpus
      .filter((c) => c && typeof c.text === 'string' && c.text.trim())
      .map((c) => ({ node_id: String(c.node_id), source: String(c.source), text: c.text, snippet: snippetOf(c.text) }));
    if (chunks.length === 0) return null;
    const index = indexChunks(chunks);
    const scored = index.chunks
      .map((doc) => ({
        node_id: doc.node_id,
        source: doc.source,
        snippet: doc.snippet,
        score: bm25(doc, queryTokens, index.idf, index.avgdl, config.k1, config.b),
      }))
      .filter((r) => r.score > 0)
      .sort((a, b) => b.score - a.score || a.source.localeCompare(b.source) || a.node_id.localeCompare(b.node_id))
      .slice(0, limit);
    return scored.length > 0 ? scored : null;
  } catch {
    return null;
  }
}

module.exports = {
  bm25,
  rankCorpus,
  ROOT,
  CONFIG_PATH,
  INDEX_PATH,
  DEFAULT_CONFIG,
  loadConfig,
  tokenize,
  extractChunks,
  listSourceFiles,
  buildIndex,
  loadOrBuildIndex,
  isStale,
  rank,
};

if (require.main === module) {
  const query = process.argv[2];
  if (!query || !query.trim()) {
    console.error('Usage: node scripts/memory-rank.cjs "<query>"');
    process.exit(1);
  }
  console.log(JSON.stringify(rank(query)));
  process.exit(0);
}
