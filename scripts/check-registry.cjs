#!/usr/bin/env node
'use strict';
/**
 * F-097 — the executable half of a governance gate.
 *
 * NOMARK's gate vocabulary was rich and unexecuted. `lifecycle-engine.cjs`
 * understood two criterion kinds (`artifact:`, `trust >= `) and returned
 * `{passed:true}` for everything else, so a stage could declare `tests:pass`
 * and advance without running anything; `knight.yml` says "the turn cannot end
 * while a check is red" while none of its four checks compiles or tests the
 * code the agent just wrote. This module is the missing executor: a named,
 * argv-only command whose exit code — not a model's opinion — is the verdict.
 *
 * The shape is deliberately narrow. A criterion may name a check `id`; it may
 * never carry a command. Commands live only in
 * `.nomark/config/implementation-gates.json`, are spawned as argv with
 * `shell: false`, and take no interpolated input. A manifest author can
 * therefore choose WHICH gate runs and never WHAT it runs.
 *
 * Bounded per docs/reference/fail-closed-evaluation.md:
 *   1  byte + charset cap on the id, applied BEFORE lookup
 *   2  hard wall-clock timeout per check, itself capped
 *   4  any error, timeout, unknown id or unreadable registry DENIES — never
 *      "this rule does not apply"
 *   6  anti-weakening: `optional:` may not wrap `check:` (enforced by the
 *      caller in lifecycle-engine.cjs; see optionalMayNotWrap()).
 *
 * Item 3 (concurrency permit) and item 5 (consecutive-timeout breaker) do not
 * apply: each invocation evaluates a bounded criterion list once in a
 * short-lived process, so there is no live-evaluation pool to bound and no
 * cross-call counter that would survive to trip. A check that times out fails,
 * every time, with no retry path that a breaker would need to interrupt.
 */

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const CONFIG_REL = path.join('.nomark', 'config', 'implementation-gates.json');

/** Checklist item 1 — reject an oversized or malformed id before any lookup. */
const MAX_ID_BYTES = 128;
const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;

/** Checklist item 2 — a declared timeout may raise nothing above this ceiling. */
const TIMEOUT_CEILING_MS = 15 * 60 * 1000;
const DEFAULT_TIMEOUT_MS = 120000;
const OUTPUT_TAIL_BYTES = 4096;

/** `git ls-files -s` over a large monorepo exceeds the 1MB spawn default. */
const LS_FILES_MAX_BYTES = 64 * 1024 * 1024;
/** git's index mode for a symlink — an entry that never carries a content change. */
const SYMLINK_MODE = '120000';

/** Keys the loader understands. Anything else is surfaced, never dropped in silence. */
const KNOWN_ROOT_KEYS = new Set(['version', 'defaults', 'checks', 'scopes']);
const KNOWN_CHECK_KEYS = new Set(['argv', 'timeout_ms', 'description', 'cwd']);
const KNOWN_SCOPE_KEYS = new Set(['id', 'match', 'checks', 'description']);

class RegistryError extends Error {}

/**
 * Read and validate the gate registry.
 *
 * Throws rather than returning a partial registry: a caller that cannot load
 * the rules must deny, and an exception is harder to ignore than a null.
 *
 * @param {{cwd?: string, configPath?: string}} [opts]
 * @returns {{version: string, defaults: object, checks: object, scopes: Array, warnings: string[], path: string}}
 */
function loadRegistry(opts = {}) {
  const cwd = opts.cwd || process.cwd();
  const configPath = opts.configPath || path.join(cwd, CONFIG_REL);

  let raw;
  try {
    raw = fs.readFileSync(configPath, 'utf8');
  } catch (err) {
    throw new RegistryError(`gate registry unreadable at ${configPath}: ${err.message}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new RegistryError(`gate registry is not valid JSON (${configPath}): ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new RegistryError(`gate registry must be a JSON object (${configPath})`);
  }

  const warnings = [];
  for (const key of Object.keys(parsed)) {
    if (key.startsWith('_')) continue; // `_comment` is the repo's documented idiom
    if (!KNOWN_ROOT_KEYS.has(key)) warnings.push(`unknown top-level key '${key}'`);
  }

  const checks = parsed.checks;
  if (!checks || typeof checks !== 'object' || Array.isArray(checks)) {
    throw new RegistryError(`gate registry has no 'checks' object (${configPath})`);
  }

  for (const [id, entry] of Object.entries(checks)) {
    const idError = validateId(id);
    if (idError) throw new RegistryError(`gate registry declares an invalid check id '${id}': ${idError}`);
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new RegistryError(`check '${id}' must be an object`);
    }
    if (!Array.isArray(entry.argv) || entry.argv.length === 0) {
      throw new RegistryError(`check '${id}' must declare a non-empty argv array`);
    }
    if (!entry.argv.every((a) => typeof a === 'string' && a.length > 0)) {
      throw new RegistryError(`check '${id}' argv must be non-empty strings`);
    }
    if (entry.timeout_ms !== undefined && (!Number.isFinite(entry.timeout_ms) || entry.timeout_ms <= 0)) {
      throw new RegistryError(`check '${id}' timeout_ms must be a positive number`);
    }
    for (const key of Object.keys(entry)) {
      if (!KNOWN_CHECK_KEYS.has(key)) warnings.push(`check '${id}': unknown key '${key}'`);
    }
  }

  const scopes = Array.isArray(parsed.scopes) ? parsed.scopes : [];
  for (const scope of scopes) {
    if (!scope || typeof scope !== 'object') throw new RegistryError('each scope must be an object');
    if (typeof scope.id !== 'string' || !scope.id) throw new RegistryError('each scope needs an id');
    if (!Array.isArray(scope.match) || scope.match.length === 0) {
      throw new RegistryError(`scope '${scope.id}' must declare a non-empty match array`);
    }
    if (!Array.isArray(scope.checks) || scope.checks.length === 0) {
      throw new RegistryError(`scope '${scope.id}' must declare a non-empty checks array`);
    }
    for (const id of scope.checks) {
      // A scope may only route to a check that exists. Catching this at load
      // time is Archon's "resolve every reference before you spend" — the
      // alternative is discovering it when the gate is already running.
      if (!Object.prototype.hasOwnProperty.call(checks, id)) {
        throw new RegistryError(`scope '${scope.id}' names undeclared check '${id}'`);
      }
      // A scope that routes to the gate runner itself would re-enter scope
      // resolution and recurse until the process died — a hang dressed as a
      // gate. Refused at load, where it is one error rather than a stack.
      if (isGateRunner(checks[id].argv)) {
        throw new RegistryError(
          `scope '${scope.id}' names '${id}', which re-invokes the gate runner — a scope may not contain the gate`
        );
      }
    }
    for (const key of Object.keys(scope)) {
      if (!KNOWN_SCOPE_KEYS.has(key)) warnings.push(`scope '${scope.id}': unknown key '${key}'`);
    }
  }

  const defaults = parsed.defaults && typeof parsed.defaults === 'object' ? parsed.defaults : {};

  return {
    version: String(parsed.version || '0'),
    defaults,
    checks,
    scopes,
    warnings,
    path: configPath,
  };
}

/**
 * Does this argv re-enter the changed-scope gate?
 *
 * `check:changed-scope` is legitimate as a lifecycle criterion — a stage asking
 * "did everything governing what I touched pass?" — but placing it inside a
 * scope would make scope resolution call itself.
 *
 * @param {string[]} argv
 * @returns {boolean}
 */
function isGateRunner(argv) {
  return argv.some((a) => a.endsWith('check-registry.cjs')) && argv.includes('gate');
}

/** @returns {string|null} why the id is unusable, or null when it is well formed. */
function validateId(id) {
  if (typeof id !== 'string') return 'not a string';
  if (Buffer.byteLength(id, 'utf8') > MAX_ID_BYTES) return `exceeds ${MAX_ID_BYTES} bytes`;
  if (!ID_RE.test(id)) return 'must match /^[a-z0-9][a-z0-9-]{0,63}$/';
  return null;
}

/**
 * Run one registered check.
 *
 * Never throws: the verdict object IS the answer, and every failure mode —
 * bad id, unknown id, spawn error, timeout, non-zero exit — resolves to
 * `passed: false` with a reason. A caller can therefore treat a thrown error
 * as a bug rather than as a policy outcome.
 *
 * @param {string} id
 * @param {{cwd?: string, registry?: object, env?: object}} [opts]
 * @returns {{id: string, passed: boolean, reason: string, exit_code: number|null, timed_out: boolean, duration_ms: number, output_tail: string}}
 */
function runCheck(id, opts = {}) {
  const cwd = opts.cwd || process.cwd();
  const started = Date.now();
  const deny = (reason, extra = {}) => ({
    id: typeof id === 'string' ? id : String(id),
    passed: false,
    reason,
    exit_code: null,
    timed_out: false,
    duration_ms: Date.now() - started,
    output_tail: '',
    ...extra,
  });

  const idError = validateId(id);
  if (idError) return deny(`invalid check id: ${idError}`);

  let registry = opts.registry;
  if (!registry) {
    try {
      registry = loadRegistry({ cwd, configPath: opts.configPath });
    } catch (err) {
      return deny(`gate registry could not be loaded: ${err.message}`);
    }
  }

  const entry = registry.checks[id];
  if (!entry) return deny(`unknown check id '${id}' — not declared in ${path.relative(cwd, registry.path) || registry.path}`);

  const declared = entry.timeout_ms || registry.defaults.timeout_ms || DEFAULT_TIMEOUT_MS;
  const timeout = Math.min(declared, TIMEOUT_CEILING_MS);
  const runCwd = entry.cwd ? path.resolve(cwd, entry.cwd) : cwd;

  let result;
  try {
    result = spawnSync(entry.argv[0], entry.argv.slice(1), {
      cwd: runCwd,
      timeout,
      shell: false, // argv only — nothing here is ever handed to a shell
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      env: opts.env || process.env,
    });
  } catch (err) {
    return deny(`check '${id}' could not be spawned: ${err.message}`);
  }

  const combined = `${result.stdout || ''}${result.stderr || ''}`;
  const tail = combined.length > OUTPUT_TAIL_BYTES ? combined.slice(-OUTPUT_TAIL_BYTES) : combined;
  const duration = Date.now() - started;

  // spawnSync signals a timeout through `error` (ETIMEDOUT) or a kill signal.
  const timedOut =
    (result.error && result.error.code === 'ETIMEDOUT') || result.signal === 'SIGTERM';
  if (timedOut) {
    return {
      id,
      passed: false,
      reason: `check '${id}' timed out after ${timeout}ms`,
      exit_code: null,
      timed_out: true,
      duration_ms: duration,
      output_tail: tail,
    };
  }
  if (result.error) {
    return {
      id,
      passed: false,
      reason: `check '${id}' failed to run: ${result.error.message}`,
      exit_code: null,
      timed_out: false,
      duration_ms: duration,
      output_tail: tail,
    };
  }

  const code = result.status;
  return {
    id,
    passed: code === 0,
    reason: code === 0 ? `check '${id}' passed` : `check '${id}' exited ${code}`,
    exit_code: code,
    timed_out: false,
    duration_ms: duration,
    output_tail: tail,
  };
}

/**
 * A glob dialect deliberately smaller than a library: `*` within a segment,
 * `**` across segments, literal everything else. Big enough for the path
 * families a repo scopes gates by, small enough to read in one sitting.
 */
function globToRegExp(glob) {
  let out = '^';
  for (let i = 0; i < glob.length; i += 1) {
    const ch = glob[i];
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        // `**/` swallows any number of leading segments, including none.
        if (glob[i + 2] === '/') {
          out += '(?:[^/]+/)*';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
      continue;
    }
    if (ch === '?') {
      out += '[^/]';
      continue;
    }
    out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`${out}$`);
}

/** @returns {string[]} the check ids whose scope matches at least one changed path. */
function checksForPaths(registry, files) {
  const selected = [];
  for (const scope of registry.scopes) {
    const patterns = scope.match.map(globToRegExp);
    const hit = files.some((f) => patterns.some((re) => re.test(f)));
    if (!hit) continue;
    for (const id of scope.checks) if (!selected.includes(id)) selected.push(id);
  }
  return selected;
}

/**
 * Files this session has touched: staged, unstaged and untracked.
 *
 * Untracked files count. A gate that only saw tracked changes would miss a
 * brand-new module entirely — which is exactly the shape of most new work.
 */
function changedFiles(opts = {}) {
  const cwd = opts.cwd || process.cwd();
  const base = opts.base;
  const git = (args) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', shell: false, timeout: 30000 });
    if (r.error || r.status !== 0) return null;
    return r.stdout.split('\n').map((s) => s.trim()).filter(Boolean);
  };

  const out = new Set();

  // A repository with no commits has no HEAD, so `git diff HEAD` fails. That is
  // a knowable state, not an ambiguous one — everything the repo knows about is
  // new — so it resolves rather than denies. Fail-closed is for what cannot be
  // determined; treating a first commit as undeterminable would block the BUILD
  // stage of every fresh install of the harness. (Found by running the shipped
  // bundle in an empty repo, which is exactly what a new project is.)
  const hasHead = base
    ? true
    : spawnSync('git', ['rev-parse', '--verify', 'HEAD'], { cwd, encoding: 'utf8', shell: false, timeout: 30000 }).status === 0;

  if (hasHead) {
    const tracked = git(['diff', '--name-only', base || 'HEAD']);
    if (tracked === null) return { files: [], error: 'git diff failed — cannot determine changed scope' };
    tracked.forEach((f) => out.add(f));
  } else {
    const staged = git(['ls-files']);
    if (staged === null) return { files: [], error: 'git ls-files failed — cannot determine changed scope' };
    staged.forEach((f) => out.add(f));
  }

  const untracked = git(['ls-files', '--others', '--exclude-standard']);
  if (untracked === null) return { files: [], error: 'git ls-files failed — cannot determine changed scope' };
  untracked.forEach((f) => out.add(f));

  return { files: [...out].sort(), error: null };
}

/**
 * Scope globs that match nothing in the index.
 *
 * A scope whose glob matches no file is a gate that never fires. It reads as
 * coverage — the scope is declared, the check is named, `validate` says OK —
 * while every file it claims to govern changes freely. That is strictly worse
 * than an absent scope, which at least looks absent.
 *
 * Symlink entries (mode 120000) are excluded deliberately. A repo that vendors
 * its harness under a package and symlinks `.claude/` or `.nomark/` at the root
 * has git record a CONTENT change under the target and only a retarget under
 * the link — so a glob matching just the link counts as covered and fires on
 * nothing. Counting it would be the same lie one level down.
 *
 * @returns {Array<{scope: string, glob: string}>|null} null when the question
 * cannot be asked: no git, not a repository, or an index holding no regular
 * file. Those are knowable states, not indeterminate ones — there is nothing
 * for any glob to match yet, so warning would fire on every fresh install.
 */
function unmatchedGlobs(registry, opts = {}) {
  const cwd = opts.cwd || process.cwd();
  const r = spawnSync('git', ['ls-files', '-s'], {
    cwd,
    encoding: 'utf8',
    shell: false,
    timeout: 30000,
    maxBuffer: LS_FILES_MAX_BYTES,
  });
  if (r.error || r.status !== 0 || typeof r.stdout !== 'string') return null;

  const files = [];
  for (const line of r.stdout.split('\n')) {
    const tab = line.indexOf('\t');
    if (tab < 0) continue;
    if (line.slice(0, 6) === SYMLINK_MODE) continue;
    files.push(line.slice(tab + 1));
  }
  if (files.length === 0) return null;

  const dead = [];
  for (const scope of registry.scopes) {
    for (const glob of scope.match) {
      const re = globToRegExp(glob);
      if (!files.some((f) => re.test(f))) dead.push({ scope: scope.id, glob });
    }
  }
  return dead;
}

/**
 * The changed-scope gate: work out what moved, run the checks that govern it.
 *
 * Fails closed on an indeterminate scope. "I could not tell what changed" is
 * not "nothing changed" — the first is a reason to stop, the second is a pass,
 * and conflating them is the defect this whole module exists to remove.
 */
function gate(opts = {}) {
  const cwd = opts.cwd || process.cwd();
  let registry;
  try {
    registry = opts.registry || loadRegistry({ cwd, configPath: opts.configPath });
  } catch (err) {
    return { passed: false, reason: err.message, files: [], results: [] };
  }

  // An explicit `only` list is the caller stating what to run, so scope
  // discovery is skipped entirely — asking git what changed would only be able
  // to veto a decision that has already been made.
  let files = [];
  let ids = opts.only && opts.only.length ? [...opts.only] : null;

  if (ids === null) {
    const discovered = changedFiles({ cwd, base: opts.base });
    if (discovered.error) return { passed: false, reason: discovered.error, files: [], results: [] };
    files = discovered.files;
    if (files.length === 0) {
      return { passed: true, reason: 'no changed files in scope', files: [], results: [] };
    }
    ids = checksForPaths(registry, files);
    if (ids.length === 0) {
      return { passed: true, reason: 'no gate scope matched the changed files', files, results: [] };
    }
  }

  const results = ids.map((id) => runCheck(id, { cwd, registry, env: opts.env }));
  const failed = results.filter((r) => !r.passed);
  return {
    passed: failed.length === 0,
    reason: failed.length === 0
      ? `${results.length} check(s) passed over ${files.length} changed file(s)`
      : `${failed.length} of ${results.length} check(s) failed: ${failed.map((r) => r.id).join(', ')}`,
    files,
    results,
  };
}

module.exports = {
  CONFIG_REL,
  MAX_ID_BYTES,
  TIMEOUT_CEILING_MS,
  RegistryError,
  loadRegistry,
  validateId,
  runCheck,
  isGateRunner,
  globToRegExp,
  checksForPaths,
  unmatchedGlobs,
  changedFiles,
  gate,
};

if (require.main === module) {
  const [cmd, ...rest] = process.argv.slice(2);
  const json = rest.includes('--json');
  const baseIdx = rest.indexOf('--base');
  const base = baseIdx >= 0 ? rest[baseIdx + 1] : undefined;

  const fail = (msg) => {
    console.error(msg);
    process.exit(1);
  };

  if (cmd === 'validate' || cmd === 'list') {
    let reg;
    try {
      reg = loadRegistry({});
    } catch (err) {
      fail(`FAIL — ${err.message}`);
    }
    if (cmd === 'validate') {
      const dead = unmatchedGlobs(reg, {});
      if (dead === null) {
        console.error('note: scope globs not checked — no git index to check them against');
      } else {
        for (const d of dead) {
          reg.warnings.push(
            `scope '${d.scope}' declares match '${d.glob}', which matches no tracked file — ` +
              'a scope that matches nothing is a gate that never fires'
          );
        }
      }
    }
    reg.warnings.forEach((w) => console.error(`warn: ${w}`));
    if (cmd === 'list') {
      for (const [id, entry] of Object.entries(reg.checks)) {
        console.log(`${id}\t${entry.argv.join(' ')}\t${entry.description || ''}`);
      }
      for (const scope of reg.scopes) {
        console.log(`scope ${scope.id}\t${scope.match.join(',')}\t-> ${scope.checks.join(',')}`);
      }
    } else {
      console.log(`OK — ${Object.keys(reg.checks).length} check(s), ${reg.scopes.length} scope(s), ${reg.warnings.length} warning(s)`);
    }
    process.exit(reg.warnings.length > 0 && cmd === 'validate' ? 1 : 0);
  }

  if (cmd === 'run') {
    const id = rest.find((a) => !a.startsWith('--'));
    if (!id) fail('usage: check-registry.cjs run <check-id> [--json]');
    const verdict = runCheck(id, {});
    if (json) console.log(JSON.stringify(verdict, null, 2));
    else {
      console.log(`${verdict.passed ? 'PASS' : 'FAIL'} — ${verdict.reason} (${verdict.duration_ms}ms)`);
      if (!verdict.passed && verdict.output_tail) console.error(verdict.output_tail);
    }
    process.exit(verdict.passed ? 0 : 1);
  }

  if (cmd === 'gate') {
    const result = gate({ base });
    if (json) console.log(JSON.stringify(result, null, 2));
    else {
      console.log(`${result.passed ? 'PASS' : 'FAIL'} — ${result.reason}`);
      for (const r of result.results) {
        console.log(`  ${r.passed ? 'pass' : 'FAIL'}  ${r.id}  (${r.duration_ms}ms)`);
        if (!r.passed && r.output_tail) console.error(r.output_tail);
      }
    }
    process.exit(result.passed ? 0 : 1);
  }

  console.log('usage: check-registry.cjs {validate|list|run <id>|gate} [--base <ref>] [--json]');
  process.exit(1);
}
