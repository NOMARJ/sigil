#!/usr/bin/env node
'use strict';
/**
 * fork.cjs — park work noticed mid-session as a resurfacing brief (STORY-BM-005).
 *
 * A fork is a JSON record plus a markdown build spec in `.nomark/briefs/`,
 * written for a session with NO memory of the one that noticed the work.
 * The session-start injector resurfaces open forks until they are archived.
 *
 * Commands:
 *   create --title "..." [--project X] [--spec-file <path>]
 *   list
 *   snooze <slug> <days>
 *   archive <slug>
 *
 * Writes are atomic (temp file + rename). Status changes never touch the
 * spec body — only the JSON record's status/resurface_at fields.
 */

const fs = require('node:fs');
const path = require('node:path');

// The nomark-paths seam (LES-004: never derive a root from __dirname). The
// distributed harness copy may resolve this path differently, so require
// defensively per the seam's own contract.
let paths;
try {
  paths = require(path.join(__dirname, '..', 'claude-harness', 'hooks', 'nomark-paths.cjs'));
} catch {
  paths = {
    projectDir: () => process.env.CLAUDE_PROJECT_DIR || process.cwd(),
    nomarkDir: (root) => path.join(root, '.nomark'),
  };
}

const SPEC_SECTIONS = ['What this is', 'Why it was deferred', 'Where the work starts', 'Acceptance'];
const MAX_SLUG_LENGTH = 60;
const MAX_SLUG_ATTEMPTS = 100;

function briefsDir(root) {
  return path.join(paths.nomarkDir(root || paths.projectDir()), 'briefs');
}

function slugify(title) {
  return String(title || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, MAX_SLUG_LENGTH)
    .replace(/-+$/g, '');
}

function uniqueSlug(dir, base) {
  if (!fs.existsSync(path.join(dir, `fork-${base}.json`))) return base;
  for (let n = 2; n <= MAX_SLUG_ATTEMPTS; n += 1) {
    const candidate = `${base}-${n}`;
    if (!fs.existsSync(path.join(dir, `fork-${candidate}.json`))) return candidate;
  }
  return `${base}-${Date.now()}`;
}

// Atomic write: per-PID temp file, exclusive create, rename over the target.
// Mirrors writeJsonAtomic in claude-harness/hooks/session-evidence.cjs.
function writeTextAtomic(file, text) {
  const temp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(temp, text, { flag: 'wx' });
  fs.renameSync(temp, file);
}

function writeJsonAtomic(file, value) {
  writeTextAtomic(file, JSON.stringify(value, null, 2) + '\n');
}

function specTemplate(id, title, project) {
  return [
    `# ${id}: ${title}`,
    '',
    '## What this is',
    '',
    `TODO: one paragraph a cold session can act on. Area: ${project}.`,
    '',
    '## Why it was deferred',
    '',
    'TODO: what the originating session was doing instead.',
    '',
    '## Where the work starts',
    '',
    'TODO: files, functions, line numbers.',
    '',
    '## Acceptance',
    '',
    'TODO: the command or check that proves this is done.',
    '',
  ].join('\n');
}

function missingSections(specText) {
  return SPEC_SECTIONS.filter(
    (section) => !new RegExp(`^##\\s+${section}\\s*$`, 'm').test(specText)
  );
}

function createFork(options) {
  const { title, project, specFile, root, now } = options || {};
  if (!title || !slugify(title)) {
    return { ok: false, error: 'create requires --title with at least one alphanumeric character' };
  }
  const dir = briefsDir(root);
  const created = (now ? new Date(now) : new Date()).toISOString();

  let specBody = null;
  if (specFile) {
    try {
      specBody = fs.readFileSync(specFile, 'utf8');
    } catch (err) {
      return { ok: false, error: `cannot read --spec-file ${specFile}: ${err.message}` };
    }
    const missing = missingSections(specBody);
    if (missing.length > 0) {
      return { ok: false, error: `spec file is missing required section(s): ${missing.map((s) => `'${s}'`).join(', ')}` };
    }
  }

  try {
    fs.mkdirSync(dir, { recursive: true });
    const slug = uniqueSlug(dir, slugify(title));
    const record = {
      id: `FORK-${created.slice(0, 10)}-${slug}`,
      kind: 'fork',
      slug,
      title,
      project: project || '.',
      spec_path: `.nomark/briefs/fork-${slug}.md`,
      status: 'open',
      created,
      resurface_at: created,
    };
    const recordPath = path.join(dir, `fork-${slug}.json`);
    const specPath = path.join(dir, `fork-${slug}.md`);
    writeTextAtomic(specPath, specBody !== null ? specBody : specTemplate(record.id, title, record.project));
    writeJsonAtomic(recordPath, record);
    return { ok: true, record, recordPath, specPath, templated: specBody === null };
  } catch (err) {
    return { ok: false, error: `create failed: ${err.message}` };
  }
}

function readFork(dir, slug) {
  const recordPath = path.join(dir, `fork-${slug}.json`);
  let raw;
  try {
    raw = fs.readFileSync(recordPath, 'utf8');
  } catch {
    return { ok: false, error: `no fork record for slug '${slug}' (${recordPath})` };
  }
  try {
    const record = JSON.parse(raw);
    if (!record || typeof record !== 'object' || record.kind !== 'fork') {
      return { ok: false, error: `record for '${slug}' is not a fork record` };
    }
    return { ok: true, record, recordPath };
  } catch (err) {
    return { ok: false, error: `record for '${slug}' is malformed JSON: ${err.message}` };
  }
}

function listForks(root) {
  const dir = briefsDir(root);
  let names;
  try {
    names = fs.readdirSync(dir);
  } catch {
    return { forks: [], malformed: [] };
  }
  const forks = [];
  const malformed = [];
  for (const name of names.sort()) {
    if (!/^fork-.+\.json$/.test(name)) continue;
    const slug = name.slice('fork-'.length, -'.json'.length);
    const result = readFork(dir, slug);
    if (result.ok) forks.push(result.record);
    else malformed.push({ file: path.join(dir, name), error: result.error });
  }
  forks.sort((a, b) => String(a.created).localeCompare(String(b.created)));
  return { forks, malformed };
}

// Update status/resurface_at on the JSON record only. The spec body is never
// touched on a status change.
function updateFork(root, slug, mutate) {
  const dir = briefsDir(root);
  const found = readFork(dir, slug);
  if (!found.ok) return found;
  try {
    const record = mutate(found.record);
    writeJsonAtomic(found.recordPath, record);
    return { ok: true, record, recordPath: found.recordPath };
  } catch (err) {
    return { ok: false, error: `update failed for '${slug}': ${err.message}` };
  }
}

function snoozeFork(root, slug, days, now) {
  const parsed = Number(days);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return { ok: false, error: `snooze requires a positive number of days, got '${days}'` };
  }
  const base = now ? new Date(now).getTime() : Date.now();
  return updateFork(root, slug, (record) => ({
    ...record,
    resurface_at: new Date(base + parsed * 86400000).toISOString(),
  }));
}

function archiveFork(root, slug) {
  return updateFork(root, slug, (record) => ({ ...record, status: 'archived' }));
}

function parseCreateArgs(argv) {
  const options = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--title') options.title = argv[++i];
    else if (argv[i] === '--project') options.project = argv[++i];
    else if (argv[i] === '--spec-file') options.specFile = argv[++i];
    else return { error: `unknown create argument: ${argv[i]}` };
  }
  return options;
}

function main(argv) {
  const [command, ...rest] = argv;
  const fail = (msg) => {
    process.stderr.write(`fork: ${msg}\n`);
    return 1;
  };

  if (command === 'create') {
    const options = parseCreateArgs(rest);
    if (options.error) return fail(options.error);
    const result = createFork(options);
    if (!result.ok) return fail(result.error);
    process.stdout.write(`forked ${result.record.id}\n  record: ${result.recordPath}\n  spec:   ${result.specPath}\n`);
    if (result.templated) {
      process.stdout.write(`  spec is a TEMPLATE — fill its four sections now, then return to the task.\n`);
    }
    return 0;
  }

  if (command === 'list') {
    const { forks, malformed } = listForks();
    if (forks.length === 0 && malformed.length === 0) {
      process.stdout.write('no forks.\n');
      return 0;
    }
    for (const record of forks) {
      process.stdout.write(`${record.id}  [${record.status}]  resurface ${record.resurface_at}  ${record.title}\n`);
    }
    for (const bad of malformed) {
      process.stderr.write(`fork: skipped malformed record ${bad.file}\n`);
    }
    return 0;
  }

  if (command === 'snooze') {
    const [slug, days] = rest;
    if (!slug) return fail('usage: fork snooze <slug> <days>');
    const result = snoozeFork(undefined, slug, days);
    if (!result.ok) return fail(result.error);
    process.stdout.write(`snoozed ${result.record.id} until ${result.record.resurface_at}\n`);
    return 0;
  }

  if (command === 'archive') {
    const [slug] = rest;
    if (!slug) return fail('usage: fork archive <slug>');
    const result = archiveFork(undefined, slug);
    if (!result.ok) return fail(result.error);
    process.stdout.write(`archived ${result.record.id}\n`);
    return 0;
  }

  return fail('usage: fork create --title "..." [--project X] [--spec-file <path>] | list | snooze <slug> <days> | archive <slug>');
}

if (require.main === module) {
  process.exit(main(process.argv.slice(2)));
} else {
  module.exports = {
    SPEC_SECTIONS,
    briefsDir,
    slugify,
    uniqueSlug,
    createFork,
    listForks,
    snoozeFork,
    archiveFork,
    missingSections,
  };
}
