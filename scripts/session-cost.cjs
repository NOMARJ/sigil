#!/usr/bin/env node
/**
 * session-cost.cjs — the missing half of the rework instrument.
 *
 * REWORK-INSTRUMENTATION.md defines the success metric as
 * `rework_output_tokens / total_output_tokens`, and then records that it cannot be
 * computed: `output_tokens` and `cost_usd` are null on every allocation outcome
 * because nothing supplies them, and `.nomark/metrics/costs.jsonl` does not exist.
 *
 * The data was always there. A session transcript carries a per-message `usage`
 * block with exact token counts and the model that produced them; hooks already
 * receive `transcript_path`. This reads that, prices it against the repo's OWN
 * verified catalog (`.nomark/config/model-allocation.json`), and appends a record.
 *
 * INTEGRITY, deliberately:
 *  - Output tokens are EXACT, summed from the transcript. The metric's denominator
 *    is therefore exact, not estimated.
 *  - Cache tokens are recorded but NOT priced. The catalog carries `input_per_mtok`
 *    and `output_per_mtok` only; it has no cache read/write rates. Inventing
 *    multipliers would fabricate a cost figure, so `cache_cost_usd` is null with a
 *    stated reason. This understates true spend and says so.
 *  - An unknown model is recorded with `cost_usd: null` rather than priced at a
 *    guessed tier — a model ID is an infrastructure reference and is never guessed.
 *  - Each record is CUMULATIVE over the whole transcript, and the ledger is
 *    APPEND-ONLY. Re-running mid-session appends a fresh snapshot, so several lines
 *    can carry the same session_id with growing totals; summing `total_cost_usd`
 *    across the file double-counts. Append-only is kept deliberately — it is the
 *    property allocate.cjs's ledger holds too ("append-only; earlier lines
 *    untouched"), and rewriting history to make a naive sum correct would trade an
 *    audit trail for one reader's convenience. Instead the cumulative-ness is
 *    declared in-band on every record (`cumulative: true`) and `latestBySession()`
 *    below is the authoritative reader: LAST record per session wins.
 *
 * Usage:
 *   node scripts/session-cost.cjs --transcript <path> [--session-id ID] [--json]
 *   node scripts/session-cost.cjs --transcript <path> --dry-run   # print, write nothing
 *
 * Exit: 0 success (including "no usage found") · 2 usage/IO error.
 */
"use strict";

const fs = require("fs");
const path = require("path");
const readline = require("readline");

const REPO_ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const CATALOG = path.join(REPO_ROOT, ".nomark", "config", "model-allocation.json");
const COSTS = path.join(REPO_ROOT, ".nomark", "metrics", "costs.jsonl");

function loadPricing() {
  try {
    const models = JSON.parse(fs.readFileSync(CATALOG, "utf8")).models || {};
    const byId = {};
    for (const [alias, m] of Object.entries(models)) {
      if (!m || !m.model_id) continue;
      byId[m.model_id] = {
        alias,
        input_per_mtok: typeof m.input_per_mtok === "number" ? m.input_per_mtok : null,
        output_per_mtok: typeof m.output_per_mtok === "number" ? m.output_per_mtok : null,
      };
    }
    return byId;
  } catch {
    return {};
  }
}

/** Sum usage per model from a transcript. Exact counts; no inference. */
async function readUsage(transcriptPath) {
  const byModel = new Map();
  const stream = fs.createReadStream(transcriptPath, { encoding: "utf8" });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line || line.indexOf('"usage"') === -1) continue;
    let msg;
    try {
      msg = JSON.parse(line).message;
    } catch {
      continue;
    }
    const u = msg && msg.usage;
    if (!u) continue;
    const id = msg.model || "(unknown)";
    const b = byModel.get(id) || {
      messages: 0, input_tokens: 0, output_tokens: 0,
      cache_read_tokens: 0, cache_write_tokens: 0,
    };
    b.messages += 1;
    b.input_tokens += u.input_tokens || 0;
    b.output_tokens += u.output_tokens || 0;
    b.cache_read_tokens += u.cache_read_input_tokens || 0;
    b.cache_write_tokens += u.cache_creation_input_tokens || 0;
    byModel.set(id, b);
  }
  return byModel;
}

function price(byModel, pricing) {
  const models = [];
  let totalOut = 0;
  let totalPriced = 0;
  let anyUnpriced = false;

  for (const [model_id, u] of byModel) {
    const p = pricing[model_id];
    const priceable = p && p.input_per_mtok != null && p.output_per_mtok != null;
    const cost_usd = priceable
      ? Number(
          ((u.input_tokens / 1e6) * p.input_per_mtok +
            (u.output_tokens / 1e6) * p.output_per_mtok).toFixed(6)
        )
      : null;
    if (!priceable) anyUnpriced = true;
    else totalPriced += cost_usd;
    totalOut += u.output_tokens;

    models.push({
      model_id,
      alias: p ? p.alias : null,
      ...u,
      cost_usd,
      cache_cost_usd: null,
      unpriced_reason: priceable
        ? "cache tokens excluded — the catalog carries no cache read/write rates; pricing them would be fabricated"
        : `model_id not in .nomark/config/model-allocation.json — never guessed`,
    });
  }
  return { models, totalOut, totalPriced: Number(totalPriced.toFixed(6)), anyUnpriced };
}

/**
 * Parse a costs.jsonl ledger, skipping unparseable lines rather than throwing on one.
 *
 * Skipping is right — a truncated append must not take the whole ledger down, and a
 * half-line cannot be guessed at — but skipping SILENTLY is not. A ledger with one
 * valid line and one truncated append produced an apparently complete total that a
 * reader had no way to know was short. Pass `diagnostics` to get the count back:
 * { unreadable: bool, malformed_lines: n, malformed_line_numbers: [..] }, capped so a
 * wholly corrupt file cannot turn a note into a wall of numbers. Callers that do not
 * care keep the old one-argument call and the old return value.
 */
const MALFORMED_LINES_REPORTED = 10;

function readLedger(file, diagnostics = null) {
  if (diagnostics) {
    diagnostics.unreadable = false;
    diagnostics.malformed_lines = 0;
    diagnostics.malformed_line_numbers = [];
  }
  let raw;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch {
    if (diagnostics) diagnostics.unreadable = true;
    return [];
  }
  const out = [];
  let lineNo = 0;
  for (const line of raw.split(/\r?\n/)) {
    lineNo += 1;
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line));
    } catch {
      // A corrupt line is skipped, never guessed at — and never silently.
      if (diagnostics) {
        diagnostics.malformed_lines += 1;
        if (diagnostics.malformed_line_numbers.length < MALFORMED_LINES_REPORTED) {
          diagnostics.malformed_line_numbers.push(lineNo);
        }
      }
    }
  }
  return out;
}

/**
 * The authoritative view of an append-only ledger of CUMULATIVE snapshots: the
 * last record per session. Summing every line instead double-counts, because each
 * line already includes the tokens of the lines before it.
 *
 * Records with no session_id cannot be keyed by session; they are keyed by their
 * transcript instead, so two distinct transcripts never collapse into one another.
 */
function latestBySession(records) {
  const byKey = new Map();
  for (const r of records) {
    if (!r || r.type !== "session_cost") continue;
    const key = r.session_id != null ? `session:${r.session_id}` : `transcript:${r.transcript || ""}`;
    const prev = byKey.get(key);
    if (!prev || String(r.ts || "") >= String(prev.ts || "")) byKey.set(key, r);
  }
  return [...byKey.values()];
}

function parseArgs(argv) {
  const a = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (!argv[i].startsWith("--")) continue;
    const k = argv[i].slice(2);
    const v = argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[(i += 1)] : true;
    a[k] = v;
  }
  return a;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const transcript = args.transcript;
  if (!transcript || transcript === true) {
    process.stderr.write("usage: session-cost.cjs --transcript <path> [--session-id ID] [--json] [--dry-run]\n");
    process.exit(2);
  }
  if (!fs.existsSync(transcript)) {
    process.stderr.write(`no such transcript: ${transcript}\n`);
    process.exit(2);
  }

  const byModel = await readUsage(transcript);
  if (byModel.size === 0) {
    if (args.json) process.stdout.write(`${JSON.stringify({ ok: true, models: [], note: "no usage records" })}\n`);
    else process.stdout.write("session-cost: no usage records in transcript\n");
    process.exit(0);
  }

  const { models, totalOut, totalPriced, anyUnpriced } = price(byModel, loadPricing());
  const record = {
    ts: new Date().toISOString(),
    type: "session_cost",
    session_id: args["session-id"] && args["session-id"] !== true ? args["session-id"] : null,
    transcript: path.basename(transcript),
    cumulative: true,
    total_output_tokens: totalOut,
    total_cost_usd: anyUnpriced ? null : totalPriced,
    priced_cost_usd: totalPriced,
    models,
    method:
      "exact token counts summed from the session transcript's per-message usage blocks; " +
      "priced against .nomark/config/model-allocation.json input_per_mtok/output_per_mtok. " +
      "Cache tokens counted but NOT priced (no catalog rates) — total spend is understated. "
      + "Record is CUMULATIVE over the whole transcript and the ledger is append-only: "
      + "take the LAST record per session_id; summing the column double-counts.",
  };

  if (args["dry-run"]) {
    process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
    process.exit(0);
  }

  fs.mkdirSync(path.dirname(COSTS), { recursive: true });
  fs.appendFileSync(COSTS, `${JSON.stringify(record)}\n`);

  if (args.json) process.stdout.write(`${JSON.stringify(record)}\n`);
  else {
    process.stdout.write(
      `session-cost: ${totalOut.toLocaleString()} output tokens, $${totalPriced} priced ` +
        `(cache excluded, unpriced) -> ${path.relative(REPO_ROOT, COSTS)}\n`
    );
  }
  process.exit(0);
}

if (require.main === module) {
  main().catch((err) => {
    process.stderr.write(`session-cost: ${err.message}\n`);
    process.exit(2);
  });
}

module.exports = { readUsage, price, loadPricing, readLedger, latestBySession };
