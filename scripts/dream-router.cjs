#!/usr/bin/env node
// dream-router.cjs
// Vendor-routing layer for the dream pipeline (PROP-003 STORY-D-003).
//
// Reads .nomark/config/model-routes.json, dispatches a phase (review|enforce)
// to the configured vendor CLI with a phase-specific prompt, parses the
// response into a verdict, and writes it to .nomark/dream/verdicts/.
//
// The config is generated, not hand-edited: `route.cjs dream-routes
// --write` builds it from the provider catalog rows the router policy's P3 role rows
// name (STORY-R14), and `--check` fails when the committed file has drifted. Each
// phase route carries route_id and canonical_model_id from its catalog row.
//
// Cross-model isolation rule: enforce vendor MUST differ from reviewer vendor.
// With --reviewer-model <id> (enforce only; the canonical_model_id the review verdict
// records) it must also differ by model (D12, the router's sameModel, kept here because the
// router is not shipped with this file): the reviewer id is looked up, any case, as a
// canonical_model_id or model_id in the config's generated identities table, and the enforce
// route's own canonical_model_id likewise. An unknown reviewer, an unknown or absent enforce
// identity, or no identities table is exit 3: an unreadable identity is the same model. A CLI
// default (id <name>-cli-default) is the same model as any model of its provider. The vendor
// check is unchanged and still required.
// Cost cap rule: refuse with non-zero exit if projected cost exceeds the
// route's max_cost (or the --cost-cap override, which logs a reason).
//
// After a successful non-dry-run phase the verdict gains route_decision: what the
// router (route.cjs dream-decision, no ledger write) decides for the phase's role,
// {decision_id, action, route_id, reason}, or {error} when that could not be had.
// It is recorded after the vendor call, in a child bounded by --route-timeout-ms
// (default 5000), and never changes the exit code. It is a record beside the
// route this file read, not a gate: the route taken is still the config's.
//
// Exit codes: 2 usage/missing input, 3 isolation, 4 cost cap, 5 vendor could not
// be invoked, 6 vendor exited non-zero.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');

const args = parseArgs(process.argv.slice(2));
const phase = args._[0];

if (!phase || !['review', 'enforce'].includes(phase)) {
  console.error('usage: dream-router.cjs <review|enforce> --input <staged-file> [--config <path>] [--reviewer-vendor <name>] [--reviewer-model <canonical id>] [--route-timeout-ms <n>] [--dry-run] [--cost-cap <amount>] [--cost-cap-reason <text>] [--output-dir <dir>]');
  process.exit(2);
}

const CONFIG_PATH = args.config || path.join(process.cwd(), '.nomark/config/model-routes.json');
const INPUT = args.input;
const OUTPUT_DIR = args['output-dir'] || path.join(process.cwd(), '.nomark/dream/verdicts');
const DRY_RUN = !!args['dry-run'];
const REVIEWER_VENDOR = args['reviewer-vendor'];
const REVIEWER_MODEL = args['reviewer-model'];
const ROUTE_TIMEOUT_MS = args['route-timeout-ms'] != null ? Number(args['route-timeout-ms']) : 5000;
const COST_CAP_OVERRIDE = args['cost-cap'] != null ? parseFloat(args['cost-cap']) : null;
const COST_CAP_REASON = args['cost-cap-reason'];

if (!INPUT) { console.error('--input is required'); process.exit(2); }
if (REVIEWER_MODEL !== undefined && (typeof REVIEWER_MODEL !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:+@/-]{0,127}$/.test(REVIEWER_MODEL))) { console.error('--reviewer-model needs a canonical model id'); process.exit(2); }
if (REVIEWER_MODEL !== undefined && phase !== 'enforce') { console.error('--reviewer-model applies to the enforce phase only'); process.exit(2); }
if (!Number.isInteger(ROUTE_TIMEOUT_MS) || ROUTE_TIMEOUT_MS < 100 || ROUTE_TIMEOUT_MS > 30000) { console.error('--route-timeout-ms must be an integer from 100 to 30000'); process.exit(2); }
if (!fs.existsSync(CONFIG_PATH)) { console.error(`config not found at ${CONFIG_PATH}`); process.exit(2); }
if (!fs.existsSync(INPUT)) { console.error(`staged input not found at ${INPUT}`); process.exit(2); }

const config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
const route = config.routes && config.routes[phase];
if (!route) { console.error(`no route configured for phase=${phase}`); process.exit(2); }

const CLI_DEFAULT_ID = /^[a-z0-9]+-cli-default$/i;
const lower = (v) => String(v).toLowerCase();
const isCliDefault = (r) => CLI_DEFAULT_ID.test(String(r.canonical_model_id)) || CLI_DEFAULT_ID.test(String(r.model_id));

main();

function main() {
  const staged = JSON.parse(fs.readFileSync(INPUT, 'utf8'));

  if (phase === 'enforce') {
    if (!REVIEWER_VENDOR) {
      console.error('enforce phase requires --reviewer-vendor <name> (cross-model isolation)');
      process.exit(2);
    }
    if (REVIEWER_VENDOR === route.vendor) {
      console.error(`isolation violation: enforce vendor (${route.vendor}) must differ from reviewer vendor (${REVIEWER_VENDOR})`);
      process.exit(3);
    }
    if (REVIEWER_MODEL !== undefined) checkModelIsolation();
  }

  const prompt = buildPrompt(phase, staged);
  const projected = estimateCost(route, prompt);
  const cap = COST_CAP_OVERRIDE != null ? COST_CAP_OVERRIDE : (route.max_cost != null ? route.max_cost : config.default_cost_cap);

  if (projected.total > cap) {
    if (COST_CAP_OVERRIDE != null && COST_CAP_REASON) {
      // explicit override permitted; fall through, log on verdict
    } else {
      console.error(`cost cap exceeded: projected $${projected.total.toFixed(4)} > cap $${cap.toFixed(4)}. Override with --cost-cap <amount> --cost-cap-reason "..."`);
      process.exit(4);
    }
  }

  if (DRY_RUN) {
    console.log(`[dry-run] phase=${phase} vendor=${route.vendor} executable=${route.executable}`);
    console.log(`[dry-run] projected_cost=$${projected.total.toFixed(4)} (cap=$${cap.toFixed(4)})`);
    console.log(`[dry-run] prompt_chars=${prompt.length}`);
    process.exit(0);
  }

  const exec = invokeVendor(route, prompt);
  const parsed = parseVerdict(exec.stdout, route.vendor);

  if (!fs.existsSync(OUTPUT_DIR)) fs.mkdirSync(OUTPUT_DIR, { recursive: true });
  const verdict = {
    schema: 'dream.verdict.v1',
    phase,
    vendor: route.vendor,
    executable: route.executable,
    canonical_model_id: typeof route.canonical_model_id === 'string' ? route.canonical_model_id : null,
    reviewer_vendor: phase === 'enforce' ? REVIEWER_VENDOR : null,
    reviewer_model: phase === 'enforce' && REVIEWER_MODEL !== undefined ? REVIEWER_MODEL : null,
    route_decision: recordRouteDecision(),
    staged_input: path.basename(INPUT),
    projected_cost: projected,
    cost_cap_override: COST_CAP_OVERRIDE != null ? { amount: COST_CAP_OVERRIDE, reason: COST_CAP_REASON || null } : null,
    parsed,
    raw_stdout: exec.stdout.slice(0, 4096),
  };
  const sortedVerdict = sortKeys(verdict);
  const json = JSON.stringify(sortedVerdict, null, 2) + '\n';
  const hash = crypto.createHash('sha256').update(`${phase}:${INPUT}:${exec.stdout}`).digest('hex').slice(0, 12);
  const out = path.join(OUTPUT_DIR, `${phase}-${hash}.json`);
  fs.writeFileSync(out, json);
  console.log(`dream-router: wrote ${out} (phase=${phase} vendor=${route.vendor})`);
}

function recordRouteDecision() {
  const cmd = ['dream-decision', '--phase', phase];
  if (REVIEWER_MODEL !== undefined) cmd.push('--reviewer-model', REVIEWER_MODEL);
  try {
    const res = spawnSync(process.execPath, [path.join(__dirname, 'route.cjs'), ...cmd], { encoding: 'utf8', timeout: ROUTE_TIMEOUT_MS, maxBuffer: 65536 });
    if (res.error) return { error: res.error.code === 'ETIMEDOUT' ? `timed out after ${ROUTE_TIMEOUT_MS}ms` : res.error.message };
    if (res.status !== 0) return { error: `route.cjs dream-decision exited ${res.status}: ${String(res.stderr).split('\n')[0].slice(0, 300)}` };
    const d = JSON.parse(res.stdout);
    return { decision_id: d.decision_id, action: d.action, route_id: d.route_id, reason: d.reason };
  } catch (e) {
    return { error: String(e && e.message).slice(0, 300) };
  }
}

// The router's sameModel (packages/router src/route.ts), over identity rows {provider, model_id,
// canonical_model_id}; dream-router-route.test.cjs holds the two to the same answers.
function sameModel(a, b) {
  if (!a.canonical_model_id || !b.canonical_model_id) return true;
  if (lower(a.model_id) === lower(b.model_id) || lower(a.canonical_model_id) === lower(b.canonical_model_id)) return true;
  return (isCliDefault(a) || isCliDefault(b)) && lower(a.provider) === lower(b.provider);
}

function identitiesFor(table, id) {
  return table.filter((r) => lower(r.canonical_model_id) === lower(id) || lower(r.model_id) === lower(id));
}

function checkModelIsolation() {
  const table = Array.isArray(config.identities) ? config.identities.filter((r) => r && typeof r === 'object') : [];
  if (typeof route.canonical_model_id !== 'string' || route.canonical_model_id === '') {
    console.error(`isolation cannot be established: the enforce route has no canonical_model_id to compare with reviewer model ${REVIEWER_MODEL} (regenerate with route.cjs dream-routes --write)`);
    process.exit(3);
  }
  const reviewers = identitiesFor(table, REVIEWER_MODEL);
  const enforcers = identitiesFor(table, route.canonical_model_id);
  if (reviewers.length === 0) {
    console.error(`isolation cannot be established: reviewer model ${REVIEWER_MODEL} is not in the config's identities table, so it counts as the same model (regenerate with route.cjs dream-routes --write)`);
    process.exit(3);
  }
  if (enforcers.length === 0) {
    console.error(`isolation cannot be established: enforce model ${route.canonical_model_id} is not in the config's identities table, so it counts as the same model (regenerate with route.cjs dream-routes --write)`);
    process.exit(3);
  }
  if (reviewers.some((r) => enforcers.some((e) => sameModel(r, e)))) {
    console.error(`isolation violation: enforce model (${route.canonical_model_id}) must differ from reviewer model (${REVIEWER_MODEL}); same model, or a CLI default of the same provider`);
    process.exit(3);
  }
}

function buildPrompt(phase, staged) {
  const header = phase === 'review'
    ? 'You are reviewing a clustered candidate from the dream pipeline. Decide whether to graduate it into a skill.'
    : 'You are independently enforcing a prior reviewer\'s decision on a dream candidate. You did NOT see the review. Validate against the staged candidate alone.';
  return [
    header,
    'Respond with valid JSON: {"verdict":"approve|reject|confirm|flag", "reasoning":"...", "skill_name":"..."}',
    '',
    'Staged candidate:',
    JSON.stringify(staged, null, 2),
  ].join('\n');
}

function estimateCost(route, prompt) {
  const inputTokens = Math.ceil(prompt.length / 4);
  const outputTokens = 512;
  const inputCost = (inputTokens / 1000) * (route.cost_per_1k_input_tokens || 0);
  const outputCost = (outputTokens / 1000) * (route.cost_per_1k_output_tokens || 0);
  return {
    input_tokens: inputTokens,
    output_tokens_estimate: outputTokens,
    input_cost: round4(inputCost),
    output_cost: round4(outputCost),
    total: round4(inputCost + outputCost),
  };
}

function invokeVendor(route, prompt) {
  const argsTemplate = route.args_template || ['-p', '{prompt}'];
  const cmdArgs = argsTemplate.map((a) => a === '{prompt}' ? prompt : a);
  const result = spawnSync(route.executable, cmdArgs, { encoding: 'utf8', timeout: 120000 });
  if (result.error) {
    console.error(`vendor invocation failed: ${result.error.message}`);
    process.exit(5);
  }
  if (result.status !== 0) {
    console.error(`vendor exited non-zero (${result.status}): ${result.stderr}`);
    process.exit(6);
  }
  return { stdout: result.stdout, stderr: result.stderr };
}

function parseVerdict(stdout, vendor) {
  const trimmed = stdout.trim();
  const start = trimmed.indexOf('{');
  const end = trimmed.lastIndexOf('}');
  if (start === -1 || end === -1) {
    return { verdict: 'parse-error', raw: trimmed };
  }
  try {
    return JSON.parse(trimmed.slice(start, end + 1));
  } catch (e) {
    return { verdict: 'parse-error', error: e.message, raw: trimmed.slice(0, 1024) };
  }
}

function sortKeys(obj) {
  if (Array.isArray(obj)) return obj.map(sortKeys);
  if (obj && typeof obj === 'object') {
    return Object.keys(obj).sort().reduce((acc, k) => { acc[k] = sortKeys(obj[k]); return acc; }, {});
  }
  return obj;
}

function round4(x) { return Math.round(x * 10000) / 10000; }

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
