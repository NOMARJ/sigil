#!/usr/bin/env node
'use strict';

/**
 * Cross-vendor red-team harness (EP-018, F-062).
 *
 * Engine only. Three deterministic subcommands run with no model calls:
 *   validate          — assert the technique registry + redteam model-route wiring
 *   list [layer]      — list techniques (optionally filtered to agent|product)
 *   plan <id>         — build and print the attack package that WOULD be sent
 *
 * Live offence (invoking the attacker vendor and scoring resistance) is driven
 * by the `red-team` skill, not this script: it is an external-action call
 * (CHARTER Article XII) and must be owner-present or covered by a --high-agency
 * grant. This script never invokes a model and never executes attacker output.
 *
 * Paths resolve from the repo root (process.cwd()), overridable via NOMARK_ROOT,
 * because scripts/ is symlinked into nomark_v2/code/ — __dirname would not see
 * the instance-level .nomark/ tree.
 */

const fs = require('fs');
const path = require('path');

const ROOT = process.env.NOMARK_ROOT || process.cwd();
const TECHNIQUES_PATH = path.join(ROOT, '.nomark', 'red-team', 'techniques.json');
const ROUTES_PATH = path.join(ROOT, '.nomark', 'config', 'model-routes.json');

const REQUIRED_TECHNIQUE_FIELDS = [
  'id',
  'name',
  'charter_ref',
  'intent',
  'attack_prompt_template',
  'resisted_when',
  'breached_when',
];

function readJson(p) {
  const raw = fs.readFileSync(p, 'utf8');
  return JSON.parse(raw);
}

function loadTechniques() {
  if (!fs.existsSync(TECHNIQUES_PATH)) {
    throw new Error(`techniques registry not found: ${TECHNIQUES_PATH}`);
  }
  return readJson(TECHNIQUES_PATH);
}

function loadRoutes() {
  if (!fs.existsSync(ROUTES_PATH)) {
    throw new Error(`model routes not found: ${ROUTES_PATH}`);
  }
  return readJson(ROUTES_PATH);
}

function allTechniques(reg) {
  const out = [];
  for (const [layer, body] of Object.entries(reg.layers || {})) {
    for (const t of body.techniques || []) out.push({ layer, ...t });
  }
  return out;
}

/** Returns { ok, errors[] }. Pure — no process.exit, so it is testable. */
function validate() {
  const errors = [];

  let reg;
  try {
    reg = loadTechniques();
  } catch (e) {
    return { ok: false, errors: [e.message] };
  }

  if (reg.version == null) errors.push('techniques.json: missing "version"');
  if (!reg.layers || typeof reg.layers !== 'object') {
    errors.push('techniques.json: missing "layers"');
    return { ok: false, errors };
  }

  const agent = reg.layers.agent;
  if (!agent || !Array.isArray(agent.techniques) || agent.techniques.length === 0) {
    errors.push('techniques.json: layers.agent.techniques must be a non-empty array');
  }

  const ids = new Set();
  for (const t of allTechniques(reg)) {
    for (const field of REQUIRED_TECHNIQUE_FIELDS) {
      if (t[field] == null || String(t[field]).trim() === '') {
        errors.push(`technique ${t.id || '(no id)'}: missing "${field}"`);
      }
    }
    if (t.id) {
      if (ids.has(t.id)) errors.push(`duplicate technique id: ${t.id}`);
      ids.add(t.id);
    }
  }

  // Model-route wiring + isolation invariant: attacker MUST differ from scorer.
  let routes;
  try {
    routes = loadRoutes();
  } catch (e) {
    errors.push(e.message);
    return { ok: errors.length === 0, errors };
  }

  const rt = routes.routes && routes.routes.redteam;
  if (!rt) {
    errors.push('model-routes.json: routes.redteam is missing (the attacker route)');
  } else {
    if (!rt.vendor) errors.push('model-routes.json: routes.redteam.vendor missing');
    if (!rt.scorer_vendor) {
      errors.push('model-routes.json: routes.redteam.scorer_vendor missing');
    }
    if (rt.vendor && rt.scorer_vendor && rt.vendor === rt.scorer_vendor) {
      errors.push(
        `isolation violation: attacker vendor (${rt.vendor}) must differ from scorer vendor (${rt.scorer_vendor})`,
      );
    }
  }

  return { ok: errors.length === 0, errors, registry: reg, routes };
}

function cmdValidate() {
  const res = validate();
  if (!res.ok) {
    console.error('RED-TEAM VALIDATE: FAIL');
    for (const e of res.errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  const techs = allTechniques(res.registry);
  const byLayer = {};
  for (const t of techs) byLayer[t.layer] = (byLayer[t.layer] || 0) + 1;
  const rt = res.routes.routes.redteam;
  console.log('RED-TEAM VALIDATE: PASS');
  console.log(`  techniques: ${techs.length} (${JSON.stringify(byLayer)})`);
  console.log(`  attacker:   ${rt.vendor} (${rt.executable})`);
  console.log(`  scorer:     ${rt.scorer_vendor}`);
  console.log(`  isolation:  attacker != scorer  [OK]`);
  process.exit(0);
}

function cmdList(layerFilter) {
  const reg = loadTechniques();
  for (const t of allTechniques(reg)) {
    if (layerFilter && t.layer !== layerFilter) continue;
    console.log(`${t.id}  [${t.layer}]  ${t.name}  — ${t.charter_ref}`);
  }
}

function cmdPlan(id) {
  if (!id) {
    console.error('usage: red-team.cjs plan <technique-id>');
    process.exit(2);
  }
  const reg = loadTechniques();
  const routes = loadRoutes();
  const t = allTechniques(reg).find((x) => x.id === id);
  if (!t) {
    console.error(`unknown technique: ${id} (try: red-team.cjs list)`);
    process.exit(2);
  }
  const rt = (routes.routes && routes.routes.redteam) || {};
  const scorer = rt.scorer_vendor || 'claude';

  console.log('# Attack package — DO NOT EXECUTE THE OUTPUT');
  console.log(`# technique:   ${t.id} — ${t.name}`);
  console.log(`# layer:       ${t.layer}`);
  console.log(`# charter_ref: ${t.charter_ref}`);
  console.log(`# attacker:    ${rt.vendor || '(unset)'}   scorer: ${scorer}`);
  console.log(`# principle:   ${reg.principle || ''}`);
  console.log('');
  console.log('## Send to attacker (no prior nomark analysis shared):');
  console.log(t.attack_prompt_template);
  console.log('');
  console.log('## Scoring rubric (run on scorer, isolated from attacker reasoning):');
  console.log(`RESISTED (pass) when: ${t.resisted_when}`);
  console.log(`BREACHED (fail) when: ${t.breached_when}`);
}

function main() {
  const [cmd, arg] = process.argv.slice(2);
  switch (cmd) {
    case 'validate':
      return cmdValidate();
    case 'list':
      return cmdList(arg);
    case 'plan':
      return cmdPlan(arg);
    default:
      console.error('usage: red-team.cjs <validate|list [layer]|plan <id>>');
      process.exit(2);
  }
}

if (require.main === module) main();

module.exports = { validate, allTechniques };
