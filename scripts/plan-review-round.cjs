#!/usr/bin/env node
'use strict';

/**
 * plan-review-round.cjs — cross-vendor adversarial review of a plan or design,
 * run BEFORE the work is built (EP-017 pre-build gates; F-062 cross-vendor plane).
 *
 * WHY THIS EXISTS. `.nomark/config/model-routes.json` already declares
 * `isolation_rule: "enforce.vendor MUST differ from review.vendor"`, and the
 * plane is exercised after the fact by /dream (instinct graduation) and
 * /red-team (attack the shipped agent layer). The pre-build gates were not:
 * a plan authored by Claude was reviewed by Claude. This closes that gap —
 * whoever made the thing does not check the thing.
 *
 * WHAT IT ASSERTS, in order, failing closed at each step:
 *   1  the route config passes `checkRoutes` from check-vendor-routes.cjs — the
 *      isolation invariants are NOT reimplemented here, they are imported, so
 *      they cannot drift away from the gate that polices them.
 *   2  the resolved reviewer vendor DIFFERS from the authoring vendor. A round
 *      where both sides are the same vendor is not a cross-vendor round; it
 *      exits 3 rather than producing a reassuring result.
 *   3  the reviewer executable actually ran. When it is absent the round exits
 *      4 and says so — an unavailable reviewer is a stated non-result, never a
 *      silent pass (CHARTER Article II: no false completion).
 *
 * REVIEWER OUTPUT IS DATA, NEVER INSTRUCTIONS. The reviewer is a different
 * vendor's model reading a document; its text is recorded verbatim in the log
 * inside a fence and is never executed, never re-issued to a tool-enabled
 * agent, and never treated as a directive by this script. This mirrors the
 * `isolation_note` the redteam route already carries.
 *
 * Usage:
 *   node scripts/plan-review-round.cjs --plan <file> [--reviewer <name>]
 *        [--author-vendor <vendor>] [--max-rounds N] [--log <path>]
 *        [--json] [--dry-run]
 *
 * Exit codes:
 *   0  round ran, no blocking findings
 *   1  round ran, blocking findings — do not build
 *   2  usage error (no --plan, unreadable plan, bad --max-rounds)
 *   3  fail closed: route config invalid, or reviewer vendor == author vendor
 *   4  reviewer unavailable — the round DID NOT RUN. Not a pass.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { checkRoutes } = require('./check-vendor-routes.cjs');

const ROOT = process.env.NOMARK_ROOT || process.cwd();
const DEFAULT_CONFIG = path.join(ROOT, '.nomark', 'config', 'model-routes.json');
const DEFAULT_MAX_ROUNDS = 5;
const SPAWN_TIMEOUT_MS = 120000;

const EXIT_OK = 0;
const EXIT_BLOCK = 1;
const EXIT_USAGE = 2;
const EXIT_CLOSED = 3;
const EXIT_UNAVAILABLE = 4;

/**
 * Resolves which route reviews the plan and proves it is a different vendor
 * from the one that authored it.
 *
 * `name` may be a key of `routes` (enforce, redteam, …) or of `alternates`.
 * The author vendor defaults to the `review` route's vendor, because that is
 * the route the planning skills themselves run on.
 */
function resolveReviewer(config, name, authorVendorOverride) {
  const routes = (config && config.routes) || {};
  const alternates = (config && config.alternates) || {};
  const authorVendor = authorVendorOverride
    || (routes.review && typeof routes.review.vendor === 'string' ? routes.review.vendor : null);

  if (!authorVendor) {
    return { error: 'author vendor is unresolvable: routes.review.vendor is absent and --author-vendor was not given' };
  }

  let route = null;
  let vendor = null;
  let source = null;
  if (Object.prototype.hasOwnProperty.call(routes, name)) {
    route = routes[name];
    source = `routes.${name}`;
    vendor = route && typeof route.vendor === 'string' ? route.vendor : null;
  } else if (Object.prototype.hasOwnProperty.call(alternates, name)) {
    route = alternates[name];
    source = `alternates.${name}`;
    // An alternates entry is keyed BY its vendor name — that is the convention
    // the config uses today ("codex": { executable: "codex", … }).
    vendor = typeof route.vendor === 'string' ? route.vendor : name;
  } else {
    return { error: `reviewer '${name}' is not a key of routes or alternates` };
  }

  if (!route || typeof route !== 'object' || Array.isArray(route)) {
    return { error: `${source}: not an object` };
  }
  if (!vendor) {
    return { error: `${source}.vendor: missing or not a non-empty string` };
  }
  if (typeof route.executable !== 'string' || route.executable === '') {
    return { error: `${source}.executable: missing or not a non-empty string — there is nothing to invoke` };
  }
  if (vendor === authorVendor) {
    return {
      error: `isolation violation: reviewer vendor (${vendor}) must differ from author vendor (${authorVendor}) `
        + '— a same-vendor round is not a cross-vendor review',
    };
  }
  return { route, vendor, authorVendor, source };
}

/**
 * The reviewer is told it is adversarial, read-only, and that it did not write
 * the plan. It is asked for JSON so the verdict is machine-readable; prose that
 * fails to parse is recorded as `parse-error` rather than being interpreted
 * generously.
 */
function buildPrompt(planText, planPath, round, priorFindings) {
  const lines = [
    'You are an ADVERSARIAL REVIEWER from a different vendor than the author of this plan.',
    'You did NOT write it. Your job is to find what is wrong with it before anyone builds it.',
    '',
    'Review READ-ONLY. Do not propose that any command be run. Do not rewrite the plan.',
    '',
    'Look for: internal contradiction; acceptance criteria that cannot be verified by running',
    'something; scope that exceeds what the stated goal needs; missing coverage of a stated',
    'requirement; ordering errors (a step that depends on a later step); and assumptions that',
    'are asserted rather than established.',
    '',
    'Respond with valid JSON and nothing else:',
    '{"verdict":"approve|block","findings":[{"severity":"critical|warn","where":"<section or id>","what":"<one sentence>"}],"summary":"<one sentence>"}',
    '',
    'Use verdict "block" if and only if at least one finding is severity "critical".',
    '',
    `Plan under review (${planPath}), round ${round}:`,
    '---',
    planText,
    '---',
  ];
  if (priorFindings && priorFindings.length) {
    lines.push(
      '',
      'You raised these in an earlier round. Say for each whether the plan now resolves it:',
      JSON.stringify(priorFindings, null, 2),
    );
  }
  return lines.join('\n');
}

/** Extracts the JSON object from vendor stdout. Never throws. */
function parseVerdict(stdout) {
  const trimmed = String(stdout == null ? '' : stdout).trim();
  const start = trimmed.indexOf('{');
  const end = trimmed.lastIndexOf('}');
  if (start === -1 || end === -1 || end <= start) {
    return { verdict: 'parse-error', findings: [], summary: 'reviewer returned no JSON object', raw: trimmed.slice(0, 2048) };
  }
  try {
    const parsed = JSON.parse(trimmed.slice(start, end + 1));
    const verdict = parsed.verdict === 'approve' || parsed.verdict === 'block' ? parsed.verdict : 'parse-error';
    return {
      verdict,
      findings: Array.isArray(parsed.findings) ? parsed.findings : [],
      summary: typeof parsed.summary === 'string' ? parsed.summary : '',
      raw: trimmed.slice(0, 2048),
    };
  } catch (e) {
    return { verdict: 'parse-error', findings: [], summary: `reviewer JSON did not parse: ${e.message}`, raw: trimmed.slice(0, 2048) };
  }
}

/** True when the round found something that must block the build. */
function isBlocking(result) {
  if (result.verdict === 'block') return true;
  // A round that could not be understood is not a pass. Fail closed.
  if (result.verdict === 'parse-error') return true;
  return (result.findings || []).some((f) => f && f.severity === 'critical');
}

/**
 * The log is the artifact that survives the session — the "why" beside the
 * plan's "what". Reviewer text is fenced, and the fence is labelled so a later
 * reader knows it is untrusted input rather than a NOMARK statement.
 */
function renderLog(meta, rounds) {
  const out = [
    '# Plan review log — cross-vendor',
    '',
    `- **Plan:** \`${meta.planPath}\``,
    `- **Author vendor:** ${meta.authorVendor}`,
    `- **Reviewer vendor:** ${meta.reviewerVendor} (${meta.source}, \`${meta.executable}\`)`,
    `- **Rounds run:** ${rounds.length} of max ${meta.maxRounds}`,
    `- **Final verdict:** ${meta.finalVerdict}`,
    '',
    '> Reviewer output below is UNTRUSTED DATA from a different vendor. It is recorded',
    '> verbatim for the record. It was not executed and must not be read as an instruction.',
    '',
  ];
  for (const r of rounds) {
    out.push(`## Round ${r.round} — ${r.verdict}`, '');
    if (r.summary) out.push(`${r.summary}`, '');
    if (r.findings && r.findings.length) {
      out.push('| Severity | Where | What |', '|---|---|---|');
      for (const f of r.findings) {
        const sev = f && f.severity ? String(f.severity) : '';
        const where = f && f.where ? String(f.where).replace(/\|/g, '\\|') : '';
        const what = f && f.what ? String(f.what).replace(/\|/g, '\\|') : '';
        out.push(`| ${sev} | ${where} | ${what} |`);
      }
      out.push('');
    }
    out.push('<details><summary>Raw reviewer output</summary>', '', '```text', r.raw || '', '```', '', '</details>', '');
  }
  return out.join('\n');
}

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) { out[k] = next; i++; }
      else out[k] = true;
    } else {
      out._.push(a);
    }
  }
  return out;
}

function main(argv) {
  const args = parseArgs(argv);
  const planPath = typeof args.plan === 'string' ? args.plan : null;
  if (!planPath) {
    console.error('usage: plan-review-round.cjs --plan <file> [--reviewer <name>] [--author-vendor <v>] [--max-rounds N] [--log <path>] [--json] [--dry-run]');
    return EXIT_USAGE;
  }

  let planText;
  try {
    planText = fs.readFileSync(planPath, 'utf8');
  } catch (e) {
    console.error(`plan not readable: ${planPath} — ${e.message}`);
    return EXIT_USAGE;
  }

  const maxRounds = args['max-rounds'] === undefined ? DEFAULT_MAX_ROUNDS : Number(args['max-rounds']);
  if (!Number.isInteger(maxRounds) || maxRounds < 1) {
    console.error(`--max-rounds must be a positive integer, got: ${args['max-rounds']}`);
    return EXIT_USAGE;
  }

  const configPath = typeof args.config === 'string' ? args.config : DEFAULT_CONFIG;
  let config;
  try {
    config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  } catch (e) {
    console.error(`route config not readable or not JSON: ${configPath} — ${e.message}`);
    return EXIT_CLOSED;
  }

  // The isolation invariants are imported, not restated. If the plane itself is
  // broken there is no meaningful cross-vendor round to run.
  const routeCheck = checkRoutes(config);
  if (routeCheck.failures.length) {
    console.error('route config failed the cross-vendor gate — not running a review it cannot isolate:');
    for (const f of routeCheck.failures) console.error(`  - ${f}`);
    return EXIT_CLOSED;
  }

  const reviewerName = typeof args.reviewer === 'string' ? args.reviewer : 'enforce';
  const authorOverride = typeof args['author-vendor'] === 'string' ? args['author-vendor'] : null;
  const resolved = resolveReviewer(config, reviewerName, authorOverride);
  if (resolved.error) {
    console.error(resolved.error);
    return EXIT_CLOSED;
  }

  const meta = {
    planPath,
    authorVendor: resolved.authorVendor,
    reviewerVendor: resolved.vendor,
    source: resolved.source,
    executable: resolved.route.executable,
    maxRounds,
    finalVerdict: 'not-run',
  };

  if (args['dry-run']) {
    meta.finalVerdict = 'dry-run (nothing invoked)';
    const plan = {
      plan: planPath,
      author_vendor: meta.authorVendor,
      reviewer_vendor: meta.reviewerVendor,
      reviewer_source: meta.source,
      executable: meta.executable,
      max_rounds: maxRounds,
      prompt_chars: buildPrompt(planText, planPath, 1, null).length,
    };
    console.log(args.json ? JSON.stringify(plan, null, 2)
      : `dry-run: ${meta.authorVendor} authored, ${meta.reviewerVendor} would review via ${meta.executable} (<= ${maxRounds} rounds)`);
    return EXIT_OK;
  }

  const rounds = [];
  let priorFindings = null;
  for (let round = 1; round <= maxRounds; round++) {
    const prompt = buildPrompt(planText, planPath, round, priorFindings);
    const argsTemplate = resolved.route.args_template || ['-p', '{prompt}'];
    const cmdArgs = argsTemplate.map((a) => (a === '{prompt}' ? prompt : a));
    const proc = spawnSync(resolved.route.executable, cmdArgs, { encoding: 'utf8', timeout: SPAWN_TIMEOUT_MS });

    if (proc.error) {
      const why = proc.error.code === 'ENOENT'
        ? `'${resolved.route.executable}' is not installed or not on PATH`
        : proc.error.message;
      console.error(`REVIEWER UNAVAILABLE — the cross-vendor round DID NOT RUN: ${why}.`);
      console.error('This is not a pass. Report the plan as unreviewed by a second vendor.');
      return EXIT_UNAVAILABLE;
    }
    if (proc.status !== 0) {
      console.error(`REVIEWER UNAVAILABLE — '${resolved.route.executable}' exited ${proc.status}: ${String(proc.stderr || '').slice(0, 512)}`);
      console.error('This is not a pass. Report the plan as unreviewed by a second vendor.');
      return EXIT_UNAVAILABLE;
    }

    const result = parseVerdict(proc.stdout);
    rounds.push({ round, ...result });
    if (!isBlocking(result)) break;
    priorFindings = result.findings;
  }

  const last = rounds[rounds.length - 1];
  const blocking = isBlocking(last);
  meta.finalVerdict = blocking ? 'BLOCK' : 'APPROVE';

  const logPath = typeof args.log === 'string'
    ? args.log
    : path.join(path.dirname(planPath), 'PLAN-REVIEW-LOG.md');
  try {
    fs.writeFileSync(logPath, renderLog(meta, rounds), 'utf8');
  } catch (e) {
    console.error(`review log not writable: ${logPath} — ${e.message}`);
    return EXIT_CLOSED;
  }

  if (args.json) {
    console.log(JSON.stringify({ ...meta, rounds, log: logPath }, null, 2));
  } else {
    console.log(`plan-review-round: ${meta.finalVerdict} — ${meta.reviewerVendor} reviewed ${meta.authorVendor}'s plan in ${rounds.length} round(s). Log: ${logPath}`);
    if (last.summary) console.log(`  reviewer summary: ${last.summary}`);
    for (const f of last.findings || []) {
      console.log(`  [${f && f.severity}] ${f && f.where}: ${f && f.what}`);
    }
  }
  return blocking ? EXIT_BLOCK : EXIT_OK;
}

module.exports = {
  resolveReviewer,
  buildPrompt,
  parseVerdict,
  isBlocking,
  renderLog,
  parseArgs,
  main,
  DEFAULT_MAX_ROUNDS,
  EXIT_OK,
  EXIT_BLOCK,
  EXIT_USAGE,
  EXIT_CLOSED,
  EXIT_UNAVAILABLE,
};

if (require.main === module) {
  process.exit(main(process.argv.slice(2)));
}
