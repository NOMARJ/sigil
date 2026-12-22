#!/usr/bin/env node
/**
 * cost-report.cjs — join spend to model choice, per model.
 *
 * "Track the costs so we can check cost, quality and outcome for model selection."
 * The two ledgers needed already carry the join key. `.nomark/metrics/costs.jsonl`
 * records session_id (and a per-model breakdown inside each record);
 * `.nomark/metrics/allocations.jsonl` records session_id on every allocation and
 * pairs each allocation_id with an outcome carrying `actual.verified`. This reads
 * both — it never writes — and reports per model:
 *   allocations       how often the model was chosen
 *   verified rate     quality: verified outcomes / outcomes with a verdict
 *   spend             cost: actual USD attributed to that model
 *
 * Intent: give model selection an evidence base, from ledgers only.
 *
 * Failure Mode: honest degradation, never invention. An absent or empty
 *   allocations ledger yields `allocation_data: false`, `allocations: null` and
 *   `verified_rate: null` with a stated note — cost is still reported. An outcome
 *   that was never recorded, or recorded `unresolved`, is excluded from the
 *   denominator and counted separately rather than scored as a pass or a fail. A
 *   cost record whose model the catalog cannot price contributes tokens but no
 *   dollars, and the count of such records is reported. A record this reader cannot
 *   classify is EXCLUDED and named in notes with its apparent magnitude, never
 *   dropped in silence — silent under-reporting reads exactly like a real zero. No
 *   number here is ever estimated, extrapolated or defaulted.
 *
 * Validation: node scripts/__tests__/cost-report.test.cjs
 *
 * Invariants:
 *   - a rate with a zero denominator is null, never 0.
 *   - costs.jsonl is append-only and its `session_cost` records are CUMULATIVE, so
 *     the LAST record per session is authoritative (session-cost.cjs
 *     `latestBySession`). `turn_cost` records are per-turn and are summed.
 *   - the two producers OVERLAP when both wrote for one session, and summing both is a
 *     silent multiple-count. The `session_cost` snapshot wins: it is cumulative over
 *     the whole transcript and so already contains those turns, and it is priced from
 *     exact per-message usage rather than from whatever a single Stop payload offered.
 *     That session's `turn_cost` records are withheld, and the overlap — including the
 *     turns that may post-date the snapshot — is stated in notes, never resolved
 *     silently.
 *   - allocations are keyed by catalog alias (allocate.cjs writes `selected.model`
 *     as an alias); cost records carry both alias and model_id, so rows are keyed
 *     by alias and the catalog resolves model_id -> alias.
 *
 * Evidence Contract: every figure traces to a ledger line. `sources` in the output
 *   names each file, whether it was present, and how many records were read, so a
 *   zero can be told apart from a missing file.
 *
 * Usage:
 *   node scripts/cost-report.cjs [--costs <path>] [--allocations <path>]
 *                                [--config <path>] [--json]
 *
 * Exit: 0 success (including fully degraded) · 2 usage error.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { readLedger, latestBySession } = require("./session-cost.cjs");

const REPO_ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const DEFAULT_COSTS = path.join(".nomark", "metrics", "costs.jsonl");
const DEFAULT_ALLOCATIONS = path.join(".nomark", "metrics", "allocations.jsonl");
const DEFAULT_CONFIG = path.join(".nomark", "config", "model-allocation.json");

const NO_ALLOCATION_NOTE =
  "no allocation data: the allocations ledger is absent or holds no allocation records, " +
  "so allocation counts and verified-outcome rates CANNOT be computed and are reported as " +
  "null. Cost below is real; quality below is unknown, not zero.";

/** model_id -> alias, from the catalog. {} when the catalog is absent or malformed. */
function loadAliases(configPath) {
  let models;
  try {
    models = JSON.parse(fs.readFileSync(configPath, "utf8")).models;
  } catch {
    return {};
  }
  if (!models || typeof models !== "object") return {};
  const byId = {};
  for (const [alias, m] of Object.entries(models)) {
    if (m && typeof m === "object" && typeof m.model_id === "string" && m.model_id) byId[m.model_id] = alias;
  }
  return byId;
}

function emptyRow(model) {
  return {
    model,
    model_ids: new Set(),
    allocations: 0,
    outcomes_recorded: 0,
    verified: 0,
    unresolved: 0,
    cost_usd: 0,
    unpriced_records: 0,
    output_tokens: 0,
    cost_sessions: new Set(),
    allocation_sessions: new Set(),
  };
}

function rowFor(rows, model) {
  if (!rows.has(model)) rows.set(model, emptyRow(model));
  return rows.get(model);
}

/**
 * Summarise the records this reader cannot classify. Their dollars are never added to
 * any total — the shape that carried them is unknown, so reading their fields would be
 * a guess — but the count, the shapes, the sessions and the apparent magnitude are
 * carried out so the gap is named rather than silent.
 */
function summariseUnrecognised(records) {
  const shapes = new Set();
  const sessions = new Set();
  let cost = 0;
  let tokens = 0;
  let costFields = 0;
  let tokenFields = 0;
  for (const r of records) {
    if (!r || typeof r !== "object") {
      shapes.add("(not a JSON object)");
      continue;
    }
    shapes.add(typeof r.type === "string" && r.type ? `type="${r.type}"` : "(no type field)");
    if (r.session_id != null) sessions.add(String(r.session_id));
    for (const k of ["estimated_cost_usd", "cost_usd", "total_cost_usd", "priced_cost_usd"]) {
      if (typeof r[k] === "number") {
        cost += r[k];
        costFields += 1;
        break;
      }
    }
    for (const k of ["output_tokens", "total_output_tokens"]) {
      if (typeof r[k] === "number") {
        tokens += r[k];
        tokenFields += 1;
        break;
      }
    }
  }
  return {
    count: records.length,
    shapes: [...shapes].sort(),
    sessions: [...sessions].sort(),
    // null, not 0, when no record surfaced a top-level cost field. A record whose
    // spend lives somewhere this reader does not look — a nested models[] array,
    // say — would otherwise be reported as carrying $0, which is a stronger claim
    // than the evidence supports and reads as "nothing to see here".
    apparent_cost_usd: costFields === 0 ? null : Number(cost.toFixed(6)),
    apparent_output_tokens: tokenFields === 0 ? null : tokens,
    records_with_cost_field: costFields,
  };
}

/**
 * Fold cost ledger records into per-model rows.
 *
 * Two producers append to this one ledger and the `type` discriminator tells them
 * apart. Cumulative `session_cost` snapshots are deduped to the last per session;
 * per-turn `turn_cost` records are summed. When BOTH wrote for the same session the
 * two overlap, and adding them is a silent multiple-count — so the snapshot wins and
 * that session's turn records are withheld and reported. Anything this reader cannot
 * classify is withheld and reported too, never dropped in silence.
 */
function foldCosts(records, aliases, rows) {
  const sessions = new Set();
  const turnCosts = [];
  const unrecognised = [];
  let sessionCostRecords = 0;
  for (const r of records) {
    if (r && typeof r === "object" && r.type === "session_cost") sessionCostRecords += 1;
    else if (r && typeof r === "object" && r.type === "turn_cost") turnCosts.push(r);
    else unrecognised.push(r);
  }

  const allSnapshots = latestBySession(records);

  // latestBySession keys a snapshot by session_id when it has one and by transcript
  // otherwise, so ONE transcript lands under TWO keys the moment one producer call
  // carried a session_id and another did not — which the shipped producer does:
  // session-cost-emit passes `--session-id ''`, and that parses as no value. Both
  // snapshots then survive, and because each is cumulative over the whole transcript,
  // counting both counts the entire session twice. Measured on the real ledger, that
  // turned $9.7174 into $19.4347 — with no note, because the only guard here was
  // conditioned on turn_cost records, of which that ledger has none.
  //
  // Two snapshots naming one transcript are one session by the definition of the
  // field, so the later one supersedes the earlier. That is not a guess about whose
  // they are: it is the rule latestBySession already applies WITHIN a key, applied
  // across the two keys it split them into. The superseded one is reported, never
  // dropped in silence, and when it was the one carrying the session_id the note says
  // that attribution was lost with it.
  // A snapshot that HAS a session_id is keyed by it, so only an id-less one can be a
  // second view of a session already counted. Two DIFFERENT session_ids sharing a
  // transcript stay two sessions: the session_id is the stronger key, and collapsing
  // them would be the over-merge that keying by transcript exists to prevent.
  const idBearingByTranscript = new Map();
  for (const s of allSnapshots) {
    if (s.session_id == null || !s.transcript) continue;
    const t = String(s.transcript);
    if (!idBearingByTranscript.has(t)) idBearingByTranscript.set(t, []);
    idBearingByTranscript.get(t).push(s);
  }

  const supersededSnapshots = [];
  const ambiguousSnapshots = [];
  const dropped = new Set();
  for (const s of allSnapshots) {
    if (s.session_id != null || !s.transcript) continue;
    const twins = idBearingByTranscript.get(String(s.transcript)) || [];
    if (twins.length === 0) continue;
    if (twins.length > 1) {
      // More than one session_id claims this transcript, so which session this record
      // is a second view of cannot be told apart. Counting it is a ceiling; excluding
      // it on a guess would be a silent under-report. Say so instead.
      ambiguousSnapshots.push({
        transcript: String(s.transcript),
        ts: String(s.ts || "(no ts)"),
        candidates: twins.map((t) => String(t.session_id)).sort(),
      });
      continue;
    }
    // Snapshots are cumulative over the whole transcript, so the LATER one contains
    // the earlier: it wins regardless of which of the two carries the session_id.
    // Preferring the id-bearing record because it is more attributable would
    // under-report whenever the id-less one is the later of the pair.
    const twin = twins[0];
    const loser = String(s.ts || "") > String(twin.ts || "") ? twin : s;
    const winner = loser === s ? twin : s;
    dropped.add(loser);
    supersededSnapshots.push({
      transcript: String(s.transcript),
      ts: String(loser.ts || "(no ts)"),
      session_id: loser.session_id != null ? String(loser.session_id) : null,
      kept_ts: String(winner.ts || "(no ts)"),
      kept_session_id: winner.session_id != null ? String(winner.session_id) : null,
    });
  }
  const snapshots = allSnapshots.filter((s) => !dropped.has(s));

  const snapshotOf = new Map();
  const unattributableSnapshots = [];
  for (const s of snapshots) {
    if (s.session_id != null) snapshotOf.set(String(s.session_id), String(s.ts || "(no ts)"));
    // latestBySession keys a session_id-less snapshot by transcript, but turn_cost
    // records carry session_id and no transcript, so there is NO key to match them
    // on. Such a snapshot therefore cannot be known to supersede any turn record.
    // Adding both silently is the double-count this reader exists to prevent, and
    // withholding turns on a guess would under-report just as silently — so the
    // ambiguity is surfaced instead of resolved.
    else unattributableSnapshots.push({ transcript: String(s.transcript || "(no transcript)"), ts: String(s.ts || "(no ts)") });
  }

  const overlaps = new Map();
  const keptTurns = [];
  for (const t of turnCosts) {
    const sid = t.session_id != null ? String(t.session_id) : null;
    if (sid === null || !snapshotOf.has(sid)) {
      keptTurns.push(t);
      continue;
    }
    const o = overlaps.get(sid) || { session: sid, turn_records: 0, turn_cost_usd: 0, snapshot_ts: snapshotOf.get(sid) };
    o.turn_records += 1;
    if (typeof t.estimated_cost_usd === "number") o.turn_cost_usd += t.estimated_cost_usd;
    overlaps.set(sid, o);
  }

  const authoritative = [...snapshots, ...keptTurns];

  for (const r of authoritative) {
    if (r.session_id != null) sessions.add(String(r.session_id));

    if (r.type === "turn_cost") {
      const model = r.model_alias || aliases[r.model] || r.model || "unknown";
      const row = rowFor(rows, model);
      if (r.model) row.model_ids.add(r.model);
      if (r.session_id != null) row.cost_sessions.add(String(r.session_id));
      row.output_tokens += r.output_tokens || 0;
      if (typeof r.estimated_cost_usd === "number") row.cost_usd += r.estimated_cost_usd;
      else row.unpriced_records += 1;
      continue;
    }

    for (const m of Array.isArray(r.models) ? r.models : []) {
      const model = m.alias || aliases[m.model_id] || m.model_id || "unknown";
      const row = rowFor(rows, model);
      if (m.model_id) row.model_ids.add(m.model_id);
      if (r.session_id != null) row.cost_sessions.add(String(r.session_id));
      row.output_tokens += m.output_tokens || 0;
      if (typeof m.cost_usd === "number") row.cost_usd += m.cost_usd;
      else row.unpriced_records += 1;
    }
  }
  return {
    sessions,
    records: authoritative.length,
    session_cost_records: sessionCostRecords,
    deduped_session_records: sessionCostRecords - snapshots.length,
    turn_cost_records: turnCosts.length,
    superseded_turn_records: turnCosts.length - keptTurns.length,
    overlaps: [...overlaps.values()].sort((a, b) => a.session.localeCompare(b.session)),
    // The note this feeds is specifically about turn_cost records this snapshot may
    // supersede, so with no turn records there is nothing it could be true about. The
    // snapshot-against-snapshot double count is a DIFFERENT ambiguity and is reported
    // through superseded_snapshots, which is never gated on turn records.
    unattributable_snapshots: turnCosts.length > 0 ? unattributableSnapshots : [],
    superseded_snapshots: supersededSnapshots,
    ambiguous_snapshots: ambiguousSnapshots,
    unrecognised: summariseUnrecognised(unrecognised),
  };
}

/** Fold the allocation ledger into the same rows. Returns false when there is nothing to fold. */
function foldAllocations(records, rows) {
  const allocations = records.filter((r) => r && r.type !== "outcome" && r.allocation_id);
  const outcomes = records.filter((r) => r && r.type === "outcome" && r.allocation_id);
  if (allocations.length === 0) return { present: false, sessions: new Set(), allocations: 0, outcomes: 0 };

  const modelOf = new Map();
  const sessions = new Set();
  for (const a of allocations) {
    const model = (a.selected && a.selected.model) || "unknown";
    modelOf.set(a.allocation_id, model);
    const row = rowFor(rows, model);
    row.allocations += 1;
    if (a.session_id != null) {
      sessions.add(String(a.session_id));
      row.allocation_sessions.add(String(a.session_id));
    }
  }

  // The ledger is append-only and `allocate.cjs outcome` will record a second result
  // for the same allocation — a retry, or a correction of an earlier one. Counting
  // every event made ONE allocation corrected from true to false read as two outcomes
  // and a 50% verified rate, which is a number about the retry, not about the work.
  // The LAST record per allocation wins, exactly as joinOutcomes does for tune.
  const lastOutcome = new Map();
  let supersededOutcomes = 0;
  for (const o of outcomes) {
    if (lastOutcome.has(o.allocation_id)) supersededOutcomes += 1;
    lastOutcome.set(o.allocation_id, o);
  }

  for (const o of lastOutcome.values()) {
    const model = modelOf.get(o.allocation_id);
    if (!model) continue;
    const row = rowFor(rows, model);
    const verified = o.actual ? o.actual.verified : undefined;
    if (verified === true || verified === false) {
      row.outcomes_recorded += 1;
      if (verified === true) row.verified += 1;
    } else {
      row.unresolved += 1;
    }
  }

  return {
    present: true,
    sessions,
    allocations: allocations.length,
    outcomes: lastOutcome.size,
    outcome_records: outcomes.length,
    superseded_outcomes: supersededOutcomes,
  };
}

function buildReport(opts) {
  const costsPath = opts.costsPath;
  const allocationsPath = opts.allocationsPath;
  const aliases = loadAliases(opts.configPath);

  const costsPresent = fs.existsSync(costsPath);
  const allocationsPresent = fs.existsSync(allocationsPath);
  // A skipped corrupt line is right; a SILENTLY skipped one is not. One truncated
  // append among valid lines produced an apparently complete total with nothing to
  // mark it short, because the only "no parseable record" note fires at zero.
  const costParse = {};
  const allocParse = {};
  const costRecords = costsPresent ? readLedger(costsPath, costParse) : [];
  const allocationRecords = allocationsPresent ? readLedger(allocationsPath, allocParse) : [];

  const rows = new Map();
  const cost = foldCosts(costRecords, aliases, rows);
  const alloc = foldAllocations(allocationRecords, rows);

  const notes = [];
  if (!costsPresent) notes.push(`no cost data: ${costsPath} does not exist. Spend is unknown, not zero.`);
  // readLedger swallows both an unreadable path and a corrupt line, so a present
  // ledger that yields nothing reads exactly like a real $0. Name the difference.
  else if (cost.records === 0) {
    notes.push(
      `${costsPath} EXISTS but yielded no parseable cost record. That is not the same as a spend of ` +
        "zero: an unreadable path, a directory, or a wholly corrupt ledger all reach this state. Every " +
        "figure below is UNKNOWN, not measured."
    );
  }
  if (!alloc.present) notes.push(NO_ALLOCATION_NOTE);

  for (const o of cost.overlaps) {
    notes.push(
      `session ${o.session}: BOTH cost producers wrote for this session — ${o.turn_records} per-turn turn_cost ` +
        `record(s) totalling $${o.turn_cost_usd.toFixed(6)}, and a cumulative session_cost snapshot taken at ` +
        `${o.snapshot_ts}. The SNAPSHOT WINS and those turn_cost records are EXCLUDED from every figure above, ` +
        "because a session_cost record is cumulative over the whole transcript and so already contains those " +
        "turns — adding both counts the same tokens twice. Residual ambiguity, stated rather than resolved: any " +
        "turn that ran AFTER that snapshot is NOT in the total above, so this session's figure is a floor."
    );
  }

  for (const d of cost.superseded_snapshots) {
    notes.push(
      `transcript ${d.transcript} carries TWO cumulative session_cost snapshots — one taken ${d.ts} ` +
        `(session_id ${d.session_id === null ? "ABSENT" : d.session_id}) and one taken ${d.kept_ts} ` +
        `(session_id ${d.kept_session_id === null ? "ABSENT" : d.kept_session_id}). They are one session: a ` +
        "snapshot is cumulative over the whole transcript, so counting both counts that session's whole spend " +
        `TWICE. The ${d.kept_ts} snapshot is kept and the ${d.ts} one is EXCLUDED from every figure above.` +
        (d.session_id !== null && d.kept_session_id === null
          ? ` The excluded record was the only one carrying a session_id, so this session's spend is counted but ` +
            `is NO LONGER attributed to session ${d.session_id}.`
          : "") +
        " Fix at the source — a producer that writes one snapshot with a session_id and one without cannot be " +
        "reconciled by key."
    );
  }

  for (const a of cost.ambiguous_snapshots) {
    notes.push(
      `transcript ${a.transcript} carries a cumulative session_cost snapshot with NO session_id (taken ${a.ts}) ` +
        `AND snapshots naming ${a.candidates.length} different sessions (${a.candidates.join(", ")}). Which of ` +
        "those sessions the id-less record is a second view of cannot be told from the ledger, so it is counted " +
        "IN FULL: if it duplicates any of them, the total above DOUBLE-COUNTS that session and is a ceiling. " +
        "Stated rather than resolved — excluding it on a guess would under-report just as silently."
    );
  }

  for (const u of cost.unattributable_snapshots) {
    notes.push(
      `a cumulative session_cost snapshot (transcript ${u.transcript}, taken ${u.ts}) carries NO session_id, ` +
        "and turn_cost records carry no transcript, so there is no key on which this reader can tell which " +
        "per-turn records it supersedes. It is counted IN FULL alongside every turn_cost record, so if those " +
        "turns belong to this snapshot's session the total above DOUBLE-COUNTS them and is a ceiling, not a " +
        "figure. Stated rather than resolved: withholding turns on a guess would under-report just as silently. " +
        "Fix at the source — a session_cost record without a session_id cannot be reconciled."
    );
  }

  for (const [label, path_, parse, effect] of [
    [
      "cost",
      costsPath,
      costParse,
      "so the spend above is a FLOOR: whatever those lines recorded is missing from it",
    ],
    [
      "allocation",
      allocationsPath,
      allocParse,
      "so the allocation counts and verified rates above are computed over an INCOMPLETE set",
    ],
  ]) {
    if (!parse || !parse.malformed_lines) continue;
    const shown = parse.malformed_line_numbers.join(", ");
    const more = parse.malformed_lines > parse.malformed_line_numbers.length ? ", …" : "";
    notes.push(
      `${parse.malformed_lines} line(s) of the ${label} ledger (${path_}) could not be parsed and were ` +
        `SKIPPED — line(s) ${shown}${more}. A half-written line cannot be guessed at, ${effect}. ` +
        "Fix at the source: this is ledger damage, most often a truncated append."
    );
  }

  const unknown = cost.unrecognised;
  if (unknown.count > 0) {
    notes.push(
      `${unknown.count} cost record(s) carry no recognised producer discriminator ` +
        `(${unknown.shapes.join(", ")}) and are EXCLUDED from every figure above — this reader cannot tell which ` +
        "producer wrote them, so reading their fields would be a guess. They APPEAR to carry " +
        `${unknown.apparent_cost_usd === null ? "an UNKNOWN amount" : "$" + unknown.apparent_cost_usd.toFixed(6)} and ` +
        `${unknown.apparent_output_tokens === null ? "an UNKNOWN number of" : unknown.apparent_output_tokens.toLocaleString()} output ` +
        `token(s)${unknown.sessions.length ? ` across session(s) ${unknown.sessions.join(", ")}` : ""}. That spend ` +
        "is MISSING from the TOTAL above: the total is a FLOOR on real spend, not the whole of it."
    );
  }

  const models = [...rows.values()]
    .map((r) => ({
      model: r.model,
      model_ids: [...r.model_ids].sort(),
      allocations: alloc.present ? r.allocations : null,
      outcomes_recorded: alloc.present ? r.outcomes_recorded : null,
      verified: alloc.present ? r.verified : null,
      unresolved_outcomes: alloc.present ? r.unresolved : null,
      verified_rate:
        alloc.present && r.outcomes_recorded > 0
          ? Number((r.verified / r.outcomes_recorded).toFixed(4))
          : null,
      cost_usd: Number(r.cost_usd.toFixed(6)),
      output_tokens: r.output_tokens,
      unpriced_records: r.unpriced_records,
      cost_sessions: r.cost_sessions.size,
      allocation_sessions: alloc.present ? r.allocation_sessions.size : null,
      joined_sessions: alloc.present
        ? [...r.cost_sessions].filter((s) => r.allocation_sessions.has(s)).length
        : null,
    }))
    .sort((a, b) => b.cost_usd - a.cost_usd || a.model.localeCompare(b.model));

  for (const m of models) {
    if (m.unpriced_records > 0) {
      notes.push(
        `${m.model}: ${m.unpriced_records} cost record(s) carry no price (model absent from the catalog, ` +
          `or cache-only tokens). Their tokens are counted; their dollars are NOT estimated.`
      );
    }
  }
  if (alloc.present) {
    const openOutcomes = [...rows.values()].reduce((a, r) => a + r.unresolved, 0);
    if (openOutcomes > 0) {
      notes.push(
        `${openOutcomes} allocation(s) have an outcome recorded as unresolved. They are EXCLUDED from ` +
          "every verified rate above rather than counted as a pass or a fail — an unresolved outcome is " +
          "an open loop, not a result."
      );
    }
    if (alloc.superseded_outcomes > 0) {
      notes.push(
        `${alloc.superseded_outcomes} outcome record(s) were SUPERSEDED by a later outcome for the same ` +
          "allocation — a retry or a correction. Only the last per allocation is counted, so a corrected " +
          "result cannot appear alongside the result it corrected and halve that model's verified rate."
      );
    }
    // Per ROW, not just globally. The global check below is satisfied by ANY one
    // model joining, which is how a model whose spend and outcomes came from
    // entirely different sessions was shown as cost-and-quality with no warning at
    // all. Disjointness is a property of the row the reader is looking at.
    for (const m of models) {
      if (m.joined_sessions !== 0 || m.cost_sessions === 0 || m.allocation_sessions === 0) continue;
      notes.push(
        `${m.model}: its ${m.cost_sessions} cost session(s) and ${m.allocation_sessions} allocation ` +
          "session(s) DO NOT INTERSECT. The spend and the verified rate on this row therefore describe " +
          "different work and must not be read as one figure — this model's cost per verified outcome is " +
          "UNKNOWN, not what dividing the two would give."
      );
    }
    const joined = [...cost.sessions].filter((s) => alloc.sessions.has(s)).length;
    if (joined === 0 && cost.sessions.size > 0 && alloc.sessions.size > 0) {
      notes.push(
        "no session_id appears in BOTH ledgers, so per-model cost and per-model quality " +
          "below come from disjoint sessions and must not be read as the same work."
      );
    }
  }

  return {
    generated_at: new Date().toISOString(),
    sources: {
      costs: {
        path: costsPath,
        present: costsPresent,
        records: costRecords.length,
        authoritative_records: cost.records,
        session_cost_records: cost.session_cost_records,
        deduped_session_records: cost.deduped_session_records,
        turn_cost_records: cost.turn_cost_records,
        superseded_turn_records: cost.superseded_turn_records,
        malformed_lines: costParse.malformed_lines || 0,
        unrecognised_records: cost.unrecognised.count,
        unrecognised: cost.unrecognised,
        overlapping_sessions: cost.overlaps,
        unattributable_snapshots: cost.unattributable_snapshots,
        superseded_snapshots: cost.superseded_snapshots,
        ambiguous_snapshots: cost.ambiguous_snapshots,
        sessions: cost.sessions.size,
      },
      allocations: {
        path: allocationsPath,
        present: allocationsPresent,
        records: allocationRecords.length,
        allocations: alloc.allocations,
        outcomes: alloc.outcomes,
        outcome_records: alloc.present ? alloc.outcome_records : 0,
        superseded_outcomes: alloc.present ? alloc.superseded_outcomes : 0,
        malformed_lines: allocParse.malformed_lines || 0,
        sessions: alloc.sessions.size,
      },
    },
    allocation_data: alloc.present,
    joined_sessions: alloc.present ? [...cost.sessions].filter((s) => alloc.sessions.has(s)).length : null,
    models,
    totals: {
      cost_usd: Number(models.reduce((a, m) => a + m.cost_usd, 0).toFixed(6)),
      output_tokens: models.reduce((a, m) => a + m.output_tokens, 0),
      allocations: alloc.present ? models.reduce((a, m) => a + m.allocations, 0) : null,
    },
    notes,
  };
}

function pad(s, n) {
  const v = String(s);
  return v.length >= n ? v : v + " ".repeat(n - v.length);
}
function padL(s, n) {
  const v = String(s);
  return v.length >= n ? v : " ".repeat(n - v.length) + v;
}

function formatReport(rep) {
  const lines = [];
  lines.push("cost-report — spend and verified-outcome rate per model");
  lines.push(
    `  costs:       ${rep.sources.costs.path} — ${rep.sources.costs.present ? `${rep.sources.costs.records} record(s), ${rep.sources.costs.sessions} session(s)` : "ABSENT"}`
  );
  lines.push(
    `  allocations: ${rep.sources.allocations.path} — ${rep.sources.allocations.present ? `${rep.sources.allocations.allocations} allocation(s), ${rep.sources.allocations.outcomes} outcome(s)` : "ABSENT"}`
  );
  const w = Math.max(7, ...rep.models.map((m) => m.model.length));
  const rule = "-".repeat(w + 51);
  lines.push("");
  lines.push(
    `  ${pad("model", w)}${padL("allocs", 8)}${padL("verified", 10)}${padL("rate", 8)}${padL("spend USD", 12)}${padL("out tokens", 13)}`
  );
  lines.push(`  ${rule}`);
  for (const m of rep.models) {
    lines.push(
      `  ${pad(m.model, w)}${padL(m.allocations == null ? "n/a" : m.allocations, 8)}` +
        `${padL(m.allocations == null ? "n/a" : `${m.verified}/${m.outcomes_recorded}`, 10)}` +
        `${padL(m.verified_rate == null ? "n/a" : `${(m.verified_rate * 100).toFixed(0)}%`, 8)}` +
        `${padL(m.cost_usd.toFixed(4), 12)}${padL(m.output_tokens.toLocaleString(), 13)}`
    );
  }
  lines.push(`  ${rule}`);
  lines.push(
    `  ${pad("TOTAL", w)}${padL(rep.totals.allocations == null ? "n/a" : rep.totals.allocations, 8)}${padL("", 10)}${padL("", 8)}` +
      `${padL(rep.totals.cost_usd.toFixed(4), 12)}${padL(rep.totals.output_tokens.toLocaleString(), 13)}`
  );
  if (rep.allocation_data) {
    lines.push("");
    lines.push(`  sessions present in BOTH ledgers: ${rep.joined_sessions}`);
  }
  if (rep.notes.length) {
    lines.push("");
    for (const n of rep.notes) lines.push(`  ! ${n}`);
  }
  return lines.join("\n");
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const val = () => argv[(i += 1)];
    switch (a) {
      case "--costs": args.costs = val(); break;
      case "--allocations": args.allocations = val(); break;
      case "--config": args.config = val(); break;
      case "--json": args.json = true; break;
      case "-h":
      case "--help": args.help = true; break;
      default:
        args.unknown = args.unknown || [];
        args.unknown.push(a);
        break;
    }
  }
  return args;
}

const USAGE =
  "usage: cost-report.cjs [--costs <costs.jsonl>] [--allocations <allocations.jsonl>] " +
  "[--config <model-allocation.json>] [--json]";

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(`${USAGE}\n`);
    process.exit(0);
  }
  if (args.unknown && args.unknown.length) {
    process.stderr.write(`error: unknown argument "${args.unknown[0]}"\n${USAGE}\n`);
    process.exit(2);
  }
  for (const k of ["costs", "allocations", "config"]) {
    if (Object.prototype.hasOwnProperty.call(args, k) && !args[k]) {
      process.stderr.write(`error: --${k} requires a path\n`);
      process.exit(2);
    }
  }

  const report = buildReport({
    costsPath: path.resolve(REPO_ROOT, args.costs || DEFAULT_COSTS),
    allocationsPath: path.resolve(REPO_ROOT, args.allocations || DEFAULT_ALLOCATIONS),
    configPath: path.resolve(REPO_ROOT, args.config || DEFAULT_CONFIG),
  });

  if (args.json) process.stdout.write(`${JSON.stringify(report)}\n`);
  else process.stdout.write(`${formatReport(report)}\n`);
  process.exit(0);
}

if (require.main === module) main();

module.exports = { buildReport, formatReport, loadAliases, foldCosts, foldAllocations };
