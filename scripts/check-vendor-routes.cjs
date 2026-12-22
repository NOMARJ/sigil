#!/usr/bin/env node
'use strict';

/**
 * check-vendor-routes.cjs — cross-vendor route config gate (EP-018/F-062;
 * WAYS-OF-WORKING.md:95 "Model-vendor concentration").
 *
 * WHAT IT ASSERTS, over the model-routes config at the path the live scripts
 * actually read — `<ROOT>/.nomark/config/model-routes.json`, literally the
 * expression at scripts/dream-router.cjs:26 and scripts/red-team.cjs:27
 * (ROOT = NOMARK_ROOT || process.cwd(), mirroring red-team.cjs):
 *   a  the config is readable and parses as JSON with an object `routes`
 *   b  >= 2 DISTINCT vendors are declared: the set of routes[*].vendor with
 *      the literal "script" excluded (a script route invokes no model),
 *      unioned with the keys of `alternates`
 *   c  routes.review.vendor and routes.enforce.vendor are both present and
 *      DIFFER — the config's own `isolation_rule`, enforced at runtime by
 *      dream-router.cjs:50-56 (exit 3)
 *   d  routes.redteam.vendor and routes.redteam.scorer_vendor are both present
 *      and DIFFER — the attacker/scorer isolation invariant asserted by
 *      red-team.cjs validate (scripts/red-team.cjs:110-123)
 *   e  the red-team technique registry exists at
 *      `<ROOT>/.nomark/red-team/techniques.json`, without which
 *      `red-team.cjs validate` cannot start
 * Clauses (c)-(e) restate invariants already written elsewhere in the estate;
 * this script exists because nothing ran them — no gate, no hook, no CI step
 * referenced model-routes.json before it landed.
 *
 * WHAT IT DELIBERATELY DOES NOT ASSERT, and why:
 *   - That a second vendor's CLI is installed, authenticated, or answering.
 *     `command -v` in this environment resolves `claude` but NOT `gemini` and
 *     NOT `codex`, and a CI runner will never carry them. A binary-presence
 *     assertion would go red for environmental reasons and would fabricate an
 *     availability signal. Vendor availability stays an owner/ops fact (owner
 *     decision 21); the machine claim here is config-DECLARED cross-vendor
 *     routing only.
 *   - Anything about `.nomark/config/model-allocation.json`. That file has no
 *     `vendor` field at all (0 grep hits), so an "all catalogue models are one
 *     vendor" assertion would require inventing a field or inferring vendor
 *     from a `claude-*` prefix — a fabricated metric (CHARTER Article II). The
 *     honest route to mechanising it is a separate story adding a required
 *     `vendor` field to each catalogue model.
 *
 * NO DATED RATCHET. The predicate is fixed and carries no skip flag, no
 * allowlist and no env bypass: a legitimate single-vendor state is an owner
 * decision recorded against owner decision 21, not a quiet config edit.
 *
 * Exit codes:
 *   0  every clause holds
 *   1  a clause failed (structure, vendor concentration, isolation, or a
 *      missing technique registry) — the control decided NO
 *   2  the control could not decide: the config is unreadable or unparseable
 *      at the read path, or the CLI was given an unknown argument. Fail-closed
 *      — an absent config is exactly the defect this gate exists to catch.
 *
 * Flags: --config <path> and --techniques <path> retarget the two inputs (used
 * by the self-test to drive fixtures). --strict-root is accepted and is the
 * only mode — the ROOT-relative paths above are the default — and is retained
 * so a registered argv that names it stays valid.
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = process.env.NOMARK_ROOT || process.cwd();
const DEFAULT_CONFIG = path.join(ROOT, '.nomark', 'config', 'model-routes.json');
const DEFAULT_TECHNIQUES = path.join(ROOT, '.nomark', 'red-team', 'techniques.json');

/** A route whose vendor is this invokes no model; it cannot count as a vendor. */
const SCRIPT_VENDOR = 'script';

const USAGE =
  'usage: check-vendor-routes.cjs [--strict-root] [--config <path>] [--techniques <path>]';

/**
 * Clauses (b)-(d), pure over an already-parsed config object.
 * @returns {{failures: string[], vendors: string[], review: ?string, enforce: ?string, attacker: ?string, scorer: ?string}}
 */
function checkRoutes(config) {
  const failures = [];
  const routes = config && typeof config === 'object' && !Array.isArray(config) ? config.routes : null;
  if (!routes || typeof routes !== 'object' || Array.isArray(routes)) {
    failures.push('routes: missing or not an object — there is no route table to judge');
    return { failures, vendors: [], review: null, enforce: null, attacker: null, scorer: null };
  }

  // (b) distinct declared vendors, "script" excluded, unioned with alternates keys.
  const vendors = new Set();
  for (const [name, route] of Object.entries(routes)) {
    if (!route || typeof route !== 'object' || Array.isArray(route)) {
      failures.push(`routes.${name}: not an object`);
      continue;
    }
    const v = route.vendor;
    if (typeof v === 'string' && v !== '' && v !== SCRIPT_VENDOR) vendors.add(v);
  }
  const alternates = config.alternates;
  if (alternates && typeof alternates === 'object' && !Array.isArray(alternates)) {
    for (const key of Object.keys(alternates)) if (key !== '') vendors.add(key);
  }
  if (vendors.size < 2) {
    failures.push(
      `vendor concentration: ${vendors.size} distinct non-script vendor(s) declared ` +
        `[${vendors.size ? [...vendors].join(', ') : 'none'}] — >= 2 required, ` +
        'so the enforcer and a red-team run have a second vendor to route to',
    );
  }

  // (c) + (d) the two isolation invariants. Each required route is resolved once
  // so an absent route is reported once, not once per field read from it.
  const reviewRoute = requireRoute(routes, 'review', failures);
  const enforceRoute = requireRoute(routes, 'enforce', failures);
  const redteamRoute = requireRoute(routes, 'redteam', failures);
  const review = reviewRoute && vendorField(reviewRoute, 'review', 'vendor', failures);
  const enforce = enforceRoute && vendorField(enforceRoute, 'enforce', 'vendor', failures);
  if (review && enforce && review === enforce) {
    failures.push(
      `isolation violation: enforce vendor (${enforce}) must differ from review vendor (${review})`,
    );
  }
  const attacker = redteamRoute && vendorField(redteamRoute, 'redteam', 'vendor', failures);
  const scorer = redteamRoute && vendorField(redteamRoute, 'redteam', 'scorer_vendor', failures);
  if (attacker && scorer && attacker === scorer) {
    failures.push(
      `isolation violation: attacker vendor (${attacker}) must differ from scorer vendor (${scorer})`,
    );
  }

  return { failures, vendors: [...vendors], review, enforce, attacker, scorer };
}

/**
 * Resolves a required route, reporting its absence exactly once. A key that
 * exists but is not an object is already reported by the loop in checkRoutes,
 * so it is not reported a second time here.
 */
function requireRoute(routes, name, failures) {
  const route = routes[name];
  if (!route || typeof route !== 'object' || Array.isArray(route)) {
    if (!(name in routes)) failures.push(`routes.${name}: missing (required route)`);
    return null;
  }
  return route;
}

/** Reads <route>.<field> as a non-empty vendor string, or records why it could not. */
function vendorField(route, name, field, failures) {
  const value = route[field];
  if (typeof value !== 'string' || value === '') {
    failures.push(`routes.${name}.${field}: missing or not a non-empty string`);
    return null;
  }
  return value;
}

/** Clauses (a) + (e) plus checkRoutes. Never exits; returns the verdict. */
function evaluate(options) {
  const opts = options || {};
  const configPath = opts.configPath || DEFAULT_CONFIG;
  const techniquesPath = opts.techniquesPath || DEFAULT_TECHNIQUES;

  let raw;
  try {
    raw = fs.readFileSync(configPath, 'utf8');
  } catch (err) {
    return {
      ioError:
        `model routes not readable at ${configPath} — ${err.code || err.message}. ` +
        'This is the path scripts/dream-router.cjs and scripts/red-team.cjs read; ' +
        'if it does not resolve, the cross-vendor route does not exist at runtime.',
      failures: [],
      configPath,
      techniquesPath,
    };
  }
  let config;
  try {
    config = JSON.parse(raw);
  } catch (err) {
    return {
      ioError: `model routes not parseable at ${configPath} — ${err.message}`,
      failures: [],
      configPath,
      techniquesPath,
    };
  }

  const res = checkRoutes(config);
  if (!fs.existsSync(techniquesPath)) {
    res.failures.push(
      `red-team technique registry absent at ${techniquesPath} — ` +
        'scripts/red-team.cjs validate cannot start, so the attacker route is unusable',
    );
  }
  return { ioError: null, ...res, config, configPath, techniquesPath };
}

function main(argv) {
  const args = argv || process.argv.slice(2);
  let configPath = null;
  let techniquesPath = null;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--config' || arg === '--techniques') {
      const value = args[i + 1];
      if (!value || value.startsWith('--')) {
        console.error(`check-vendor-routes: ${arg} requires a path`);
        console.error(USAGE);
        process.exit(2);
      }
      if (arg === '--config') configPath = value;
      else techniquesPath = value;
      i += 1;
    } else if (arg === '--strict-root') {
      // The only mode; the ROOT-relative paths are already the default.
    } else {
      console.error(`check-vendor-routes: unknown argument ${arg}`);
      console.error(USAGE);
      process.exit(2);
    }
  }

  const res = evaluate({ configPath, techniquesPath });

  if (res.ioError) {
    console.error('check-vendor-routes: FAIL (cannot decide)');
    console.error(`  - ${res.ioError}`);
    process.exit(2);
  }
  if (res.failures.length) {
    console.error('check-vendor-routes: FAIL');
    for (const f of res.failures) console.error(`  - ${f}`);
    console.error(
      `\n${res.failures.length} failing clause(s) in ${res.configPath}. ` +
        'Fix the route config — this gate carries no skip flag.',
    );
    process.exit(1);
  }

  console.log('check-vendor-routes: PASS');
  console.log(`  config:     ${res.configPath}`);
  console.log(`  vendors:    ${res.vendors.length} distinct non-script (${res.vendors.join(', ')})`);
  console.log(`  isolation:  enforce (${res.enforce}) != review (${res.review})  [OK]`);
  console.log(`  isolation:  attacker (${res.attacker}) != scorer (${res.scorer})  [OK]`);
  console.log(`  techniques: ${res.techniquesPath}  [present]`);
  console.log(
    '  NOT asserted: that any vendor CLI is installed or answering (owner decision 21).',
  );
}

if (require.main === module) main();

module.exports = {
  checkRoutes,
  requireRoute,
  vendorField,
  evaluate,
  main,
  ROOT,
  DEFAULT_CONFIG,
  DEFAULT_TECHNIQUES,
  SCRIPT_VENDOR,
};
