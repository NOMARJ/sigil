#!/usr/bin/env node
'use strict';
/**
 * F-067 follow-up — reconcile instinct index.json against on-disk reality.
 *
 * The C-1/C-3 loop closure stamped surviving index entries with bookkeeping
 * statuses (conflict-resolved / consolidated) and could leave entries for files
 * that were retired, so an index.json can disagree with the .md files on disk.
 * The insights engine reads levels from DIRECTORIES (pending/proven/promoted), so
 * this mismatch is cosmetic — but the index should still tell the truth.
 *
 * Authoritative source = the subdirectory a `<id>.md` lives in. For each id in an
 * index: if the file exists, set status to its directory and refresh
 * confidence/observations/updated from frontmatter; if it no longer exists,
 * drop the entry. Then recompute `stats`. Non-destructive: --dry-run shows the
 * delta; malformed indexes are skipped with a warning, never rewritten.
 *
 * Usage:
 *   node scripts/instinct-index-reconcile.cjs <instincts-dir>...   # apply
 *   node scripts/instinct-index-reconcile.cjs --dry-run <dir>...
 */
const fs = require('node:fs');
const path = require('node:path');

const LEVELS = ['pending', 'proven', 'promoted', 'dormant'];

function parseFrontmatter(text) {
  const m = text.match(/^---\n([\s\S]*?)\n---/);
  if (!m) return {};
  const out = {};
  for (const line of m[1].split('\n')) {
    const kv = line.match(/^([A-Za-z0-9_]+):\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    let val = kv[2].trim();
    if (/^\[.*\]$/.test(val)) {
      val = val.slice(1, -1).split(',').map((s) => s.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
    }
    out[key] = val;
  }
  return out;
}

/** Find which level-dir holds `<id>.md`; returns the highest-ranked if several. */
function findLevel(dir, id) {
  let found = null;
  for (const lvl of LEVELS) {
    if (fs.existsSync(path.join(dir, lvl, `${id}.md`))) found = lvl; // later levels rank higher
  }
  return found;
}

/** Build the index entry for one on-disk instinct from its frontmatter + level. */
function entryFromFile(dir, level, id) {
  const fm = parseFrontmatter(fs.readFileSync(path.join(dir, level, `${id}.md`), 'utf8'));
  const entry = { status: level };
  if (fm.confidence !== undefined && fm.confidence !== '') entry.confidence = Number(fm.confidence);
  if (fm.observations !== undefined && fm.observations !== '') entry.observations = Number(fm.observations);
  // The index is what `## instinct-index` in progress.md renders from, so it must carry
  // the record's own pattern. Without it the generator falls back to tags, and a set of
  // instincts sharing one tag renders as N identical rows.
  if (fm.pattern) entry.pattern = fm.pattern;
  if (fm.domain) entry.domain = fm.domain;
  if (fm.tags) entry.tags = Array.isArray(fm.tags) ? fm.tags : [fm.tags];
  if (fm.type) entry.type = fm.type;
  if (fm.source_session) entry.source_session = fm.source_session;
  if (fm.updated) entry.updated = fm.updated;
  return entry;
}

/**
 * Rebuild index.instincts as a faithful mirror of the on-disk level dirs:
 * every `<id>.md` gets an entry (added if missing), stale entries are dropped,
 * statuses are set from the directory, and stats are recomputed from disk.
 */
function reconcileIndex(dir) {
  const indexPath = path.join(dir, 'index.json');
  if (!fs.existsSync(indexPath)) return { dir, skipped: 'no index.json' };
  let data;
  try {
    data = JSON.parse(fs.readFileSync(indexPath, 'utf8'));
  } catch {
    return { dir, skipped: 'malformed JSON' };
  }
  const oldMap = data.instincts && typeof data.instincts === 'object' ? data.instincts : {};

  // Authoritative set = every .md across the level dirs (later levels win on dup id).
  const onDisk = {};
  for (const lvl of LEVELS) {
    let files = [];
    try { files = fs.readdirSync(path.join(dir, lvl)); } catch { continue; }
    for (const f of files) {
      if (f.endsWith('.md')) onDisk[f.slice(0, -3)] = lvl;
    }
  }

  const changes = { added: 0, statusFixed: 0, dropped: 0, unchanged: 0 };
  const next = {};
  for (const [id, lvl] of Object.entries(onDisk)) {
    const entry = entryFromFile(dir, lvl, id);
    const prev = oldMap[id];
    if (!prev) changes.added++;
    else if (prev.status !== lvl) changes.statusFixed++;
    else changes.unchanged++;
    next[id] = entry;
  }
  for (const id of Object.keys(oldMap)) if (!onDisk[id]) changes.dropped++;

  const stats = { pending: 0, proven: 0, promoted: 0, dormant: 0 };
  for (const e of Object.values(next)) if (stats[e.status] !== undefined) stats[e.status]++;

  return { dir, indexPath, data, next, stats, changes };
}

function main() {
  const args = process.argv.slice(2);
  const dryRun = args.includes('--dry-run');
  const dirs = args.filter((a) => a !== '--dry-run');
  if (!dirs.length) {
    process.stderr.write('usage: instinct-index-reconcile.cjs [--dry-run] <instincts-dir>...\n');
    process.exit(1);
  }

  let totalStatus = 0, totalDropped = 0, totalAdded = 0, skipped = 0;
  for (const dir of dirs) {
    const r = reconcileIndex(dir);
    if (r.skipped) {
      process.stdout.write(`SKIP  ${dir} — ${r.skipped}\n`);
      skipped++;
      continue;
    }
    totalStatus += r.changes.statusFixed;
    totalDropped += r.changes.dropped;
    totalAdded += r.changes.added;
    process.stdout.write(
      `${dryRun ? 'DRY  ' : 'FIX  '}${dir} — added ${r.changes.added}, status-fixed ${r.changes.statusFixed}, dropped ${r.changes.dropped}, unchanged ${r.changes.unchanged}\n`
    );
    if (!dryRun) {
      const out = { ...r.data, instincts: r.next, stats: r.stats };
      fs.writeFileSync(r.indexPath, JSON.stringify(out, null, 2) + '\n');
    }
  }
  process.stdout.write(
    `\n${dryRun ? '[dry-run] ' : ''}total: added ${totalAdded}, status-fixed ${totalStatus}, dropped ${totalDropped}, skipped ${skipped}\n`
  );
}

if (require.main === module) main();
module.exports = { parseFrontmatter, findLevel, reconcileIndex };
