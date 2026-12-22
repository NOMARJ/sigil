#!/usr/bin/env node
/**
 * portfolio-flow.cjs — the commitment layer above /kitt (F-067 US-010, EP-020).
 *
 * /kitt orchestrates one goal. Nothing above it decided WHICH goal is funded,
 * in what order, against what budget, on what claim, or when to stop. This is
 * that layer, and it is built out of NOMARK's own decision ontology rather than
 * ported from anyone else's framework.
 *
 * The unit is a COMMITMENT: an NDO Composite Decision that binds a budget to a
 * falsifiable outcome claim, and closes with an Outcome that judges it. That is
 * not a coincidence of naming — the ontology already carried every primitive
 * this layer needs, and an earlier draft of this file duplicated them in foreign
 * vocabulary (see docs/plans/2026-08-30-kitt-upscale-commitment-layer-design.md §8):
 *
 *   ontology/entities/decision.md            a governed selection of ACTION,
 *                                            ALLOCATION … under authority,
 *                                            policy, risk, reversibility,
 *                                            verification path and EXPECTED
 *                                            OUTCOME  ← a funding gate, exactly
 *   ontology/entities/composite-decision.md   child decisions, "scale-invariant
 *                                            reasoning … local work to
 *                                            system-level governance"  ← the
 *                                            portfolio→run hierarchy
 *   ontology/entities/authorization.md        scoped, revocable, adjudicable
 *                                            grant; Axiom 007 "capability does
 *                                            not create authority"  ← funding IS
 *                                            an authorisation
 *   ontology/entities/outcome.md              expected_outcome vs
 *                                            observed_outcome  ← the claim test
 *   ontology/entities/risk.md                 "Risk determines how much policy,
 *                                            evidence, review, and verification
 *                                            are required"  ← the ceremony dial
 *
 * Lifecycle: proposed → framed → evidenced → authorised → executing → adjudicated.
 *
 * Fail-closed throughout (docs/reference/fail-closed-evaluation.md): a missing
 * input refuses the transition. An unranked commitment is never treated as
 * rank-zero, a commitment without a falsifiable claim never reaches
 * authorisation, and a reserve breach is an owner decision with a recorded
 * reason — never an agent's.
 *
 * Exit codes: 0 success · 1 refused (gate, limit, rank, budget, reserve) · 2 usage.
 * Output: single-line JSON on stdout; errors on stderr.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");

const REPO_ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const DEFAULT_BASE = path.join(".nomark", "portfolio");

// The commitment lifecycle. Order is the only legal direction of travel, except
// that any state may move to `adjudicated` — stopping is always legal, and it is
// usually the decision that was hardest to make.
const STATES = ["proposed", "framed", "evidenced", "authorised", "executing", "adjudicated"];

// Default concurrency limits. A limit an agent cannot argue past is the whole
// point: it converts "stop starting, start finishing" from advice into a refusal.
const DEFAULT_LIMITS = {
  proposed: 0,
  framed: 3,
  evidenced: 2,
  authorised: 0,
  executing: 3,
  adjudicated: 0,
};

// What a commitment is for. `capability` work is the runway — exploration,
// architecture, infrastructure and compliance — and it is what the reserve
// floors exist to protect from being crowded out by outcome work.
const KINDS = ["outcome", "capability", "maintenance"];
const CAPABILITY_TYPES = ["exploration", "architecture", "infrastructure", "compliance"];

// A bounded ranking scale. A free integer invites invented precision, and the
// point of a relative rank is that it is relative.
const RANK_SCALE = [1, 2, 3, 5, 8, 13, 20];

/**
 * The outcome claim. Every field is an element of the NDO Decision contract
 * (ontology/entities/decision.md) or an Outcome/Risk property — none is invented
 * for this file, and none is borrowed from an external framework's template.
 */
const CLAIM_FIELDS = [
  "purpose", // Decision contract 1
  "beneficiary", // who bears the outcome — Decision `context`
  "expected_outcome", // Outcome property; must be measurable (Article II)
  "verification_path", // Decision contract 7
  "reversibility", // Decision contract 6
  "unwanted_state_if_wrong", // Risk: "may produce an unwanted state"
];

// Reversibility governs how much scrutiny the claim needs before money moves.
const REVERSIBILITY = ["reversible", "costly-to-reverse", "irreversible"];

// How a commitment's claim was judged against reality.
const ADJUDICATIONS = ["sustain", "redirect", "halt"];

// A commitment is a Composite Decision: its children are the KITT runs recorded
// by `spend --run`, and the parent may not claim more than they support.
const {
  COMPOSITION_RULE,
  AGGREGATION_METHOD,
  ROLLUP_STATUSES,
  ROLLUP_RISK,
  rollup,
  refreshRollup,
} = require("./portfolio-rollup.cjs");

const NDO = {
  composite: "standards/intelligence-platform/ontology/entities/composite-decision.md",
  authorization: "standards/intelligence-platform/ontology/entities/authorization.md",
  outcome: "standards/intelligence-platform/ontology/entities/outcome.md",
};

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) args[key] = true;
      else {
        args[key] = next;
        i += 1;
      }
    } else args._.push(a);
  }
  return args;
}

function fail(code, message) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}

function str(v) {
  return typeof v === "string" && v.trim() !== "" ? v.trim() : null;
}

// ── store ────────────────────────────────────────────────────────

function portfolioPath(base) {
  return path.join(base, "portfolio.json");
}
function commitmentPath(base, id) {
  return path.join(base, "commitments", `${id}.json`);
}
function decisionLogPath(base) {
  return path.join(base, "decisions.jsonl");
}

function initPortfolio(base, opts) {
  const p = portfolioPath(base);
  if (fs.existsSync(p)) throw new Error(`portfolio already exists: ${p}`);
  const portfolio = {
    schema: "nomark-portfolio/1",
    created_at: opts.now || new Date().toISOString(),
    concurrency_limits: { ...DEFAULT_LIMITS, ...(opts.limits || {}) },
    envelopes: opts.envelopes || {},
  };
  fs.mkdirSync(path.join(base, "commitments"), { recursive: true });
  fs.writeFileSync(p, `${JSON.stringify(portfolio, null, 2)}\n`);
  return portfolio;
}

function readPortfolio(base) {
  const p = portfolioPath(base);
  if (!fs.existsSync(p)) throw new Error(`no portfolio at ${p} — run 'init' first`);
  return JSON.parse(fs.readFileSync(p, "utf8"));
}

function writePortfolio(base, portfolio) {
  fs.writeFileSync(portfolioPath(base), `${JSON.stringify(portfolio, null, 2)}\n`);
  return portfolio;
}

function readCommitment(base, id) {
  const p = commitmentPath(base, id);
  if (!fs.existsSync(p)) throw new Error(`unknown commitment: ${id} (no ${p})`);
  return JSON.parse(fs.readFileSync(p, "utf8"));
}

function writeCommitment(base, c) {
  fs.mkdirSync(path.join(base, "commitments"), { recursive: true });
  fs.writeFileSync(commitmentPath(base, c.id), `${JSON.stringify(c, null, 2)}\n`);
  return c;
}

function allCommitments(base) {
  const dir = path.join(base, "commitments");
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")))
    .sort((a, b) => a.id.localeCompare(b.id));
}

/**
 * Append an NDO-shaped decision record. Every transition is a governed Decision,
 * so the flow log is not a convenience — it is the traceability the ontology
 * requires, in the same record shape kitt-run.cjs validates.
 */
function logDecision(base, record, now) {
  fs.mkdirSync(base, { recursive: true });
  const entry = { ts: now || new Date().toISOString(), ...record };
  fs.appendFileSync(decisionLogPath(base), `${JSON.stringify(entry)}\n`);
  return entry;
}

// ── envelopes, budgets, reserve floors ───────────────────────────

/**
 * A funding envelope carries a budget and reserve floors. The floors are what
 * stop an estate spending its whole budget on outcome work and nothing on the
 * capability runway that makes the next outcome cheap.
 */
function addEnvelope(portfolio, name, budgetUsd, reserves) {
  if (!str(name)) throw new Error("envelope: name required");
  if (typeof budgetUsd !== "number" || !Number.isFinite(budgetUsd) || budgetUsd <= 0) {
    throw new Error("envelope: --budget-usd must be a positive number");
  }
  const floors = reserves || { outcome: 0.6, capability: 0.3, maintenance: 0.1 };
  const sum = Object.values(floors).reduce((a, b) => a + b, 0);
  if (Math.abs(sum - 1) > 1e-6) {
    throw new Error(`reserve floors must sum to 1.0, got ${sum} (${JSON.stringify(floors)})`);
  }
  for (const [k, v] of Object.entries(floors)) {
    if (typeof v !== "number" || v < 0 || v > 1) throw new Error(`reserve floor ${k}: must be in [0,1]`);
  }
  portfolio.envelopes[name] = { budget_usd: budgetUsd, reserve_floors: floors };
  return portfolio;
}

/**
 * Committed and spent money per envelope, plus the realised mix. An envelope
 * that does not exist yields UNKNOWN, never a permissive zero — "$0 committed"
 * and "I could not find the budget" are different facts, and a funding check
 * must not pass on the second.
 */
function envelopeState(portfolio, commitments, envelope) {
  const env = portfolio.envelopes[envelope];
  if (!env) return { envelope, known: false, reason: "envelope not defined in portfolio" };

  const active = commitments.filter((c) => c.envelope === envelope && c.state === "executing");
  const committed = active.reduce((sum, c) => sum + (c.committed_usd || 0), 0);
  const spent = commitments
    .filter((c) => c.envelope === envelope)
    .reduce((sum, c) => sum + (c.spent_usd || 0), 0);

  const byBucket = { outcome: 0, capability: 0, maintenance: 0 };
  for (const c of active) byBucket[bucketOf(c)] += c.committed_usd || 0;
  const total = Object.values(byBucket).reduce((a, b) => a + b, 0);
  const realised = {};
  for (const k of Object.keys(byBucket)) realised[k] = total === 0 ? 0 : byBucket[k] / total;

  return {
    envelope,
    known: true,
    budget_usd: env.budget_usd,
    committed_usd: Math.round(committed * 100) / 100,
    spent_usd: Math.round(spent * 100) / 100,
    headroom_usd: Math.round((env.budget_usd - committed) * 100) / 100,
    reserve_floors: env.reserve_floors,
    realised_mix: realised,
    committed_by_bucket: byBucket,
    active_commitments: active.length,
  };
}

function bucketOf(commitment) {
  if (commitment.kind === "capability") return "capability";
  if (commitment.kind === "maintenance") return "maintenance";
  return "outcome";
}

/**
 * Would authorising this commitment put a reserve floor OUT OF REACH?
 *
 * The naive test — compare the running mix against the floors on every
 * authorisation — deadlocks: into an empty envelope, whichever bucket goes first
 * leaves every other at 0%, so nothing can ever start. A reserve constrains the
 * BUDGET over a horizon, not each individual transaction.
 *
 * So the test is reachability. After this authorisation, could the remaining
 * headroom still take bucket b to its floor? If yes, no refusal — the capability
 * work can still be funded later. If no, the floor has become unreachable and
 * refusing is exactly the point: it stops an outcome commitment from quietly
 * spending the runway.
 *
 *   reachable(b) = committed[b] + (budget − committed_total_after)
 *   required(b)  = floor[b] × budget
 *   refuse       ⟺ reachable(b) < required(b)
 *
 * Checked at the authorisation, not after the spend — a reserve enforced
 * retrospectively is a report.
 */
function reserveCheck(portfolio, commitments, commitment) {
  const state = envelopeState(portfolio, commitments, commitment.envelope);
  if (!state.known) {
    return { ok: false, reason: `envelope '${commitment.envelope}' is not defined — funding is UNKNOWN, not unlimited` };
  }
  const cost = commitment.committed_usd || 0;
  if (cost > state.headroom_usd) {
    return {
      ok: false,
      reason: `budget: committing $${cost} exceeds $${state.headroom_usd} headroom in '${commitment.envelope}' (budget $${state.budget_usd}, committed $${state.committed_usd})`,
    };
  }

  const projected = { ...state.committed_by_bucket };
  projected[bucketOf(commitment)] += cost;
  const totalAfter = Object.values(projected).reduce((a, b) => a + b, 0);
  const remaining = state.budget_usd - totalAfter;

  const starved = [];
  for (const [bucket, floor] of Object.entries(state.reserve_floors)) {
    if (floor <= 0) continue;
    const required = floor * state.budget_usd;
    const reachable = (projected[bucket] || 0) + remaining;
    if (reachable < required - 1e-6) {
      starved.push({
        bucket,
        floor,
        required_usd: Math.round(required * 100) / 100,
        reachable_usd: Math.round(reachable * 100) / 100,
        shortfall_usd: Math.round((required - reachable) * 100) / 100,
      });
    }
  }
  if (starved.length > 0) {
    return {
      ok: false,
      breach: "reserve-floor",
      starved,
      reason:
        `reserve floor: committing $${cost} to a '${bucketOf(commitment)}' commitment would put ` +
        starved
          .map(
            (s) =>
              `${s.bucket} beyond reach — it needs $${s.required_usd} (${(s.floor * 100).toFixed(0)}% of the $${state.budget_usd} budget) but only $${s.reachable_usd} would remain available`
          )
          .join("; ") +
        `. Fund the starved bucket first, or have the owner override with a recorded reason.`,
      projected_mix: projected,
      remaining_usd: Math.round(remaining * 100) / 100,
    };
  }
  return { ok: true, projected_mix: projected, remaining_usd: Math.round(remaining * 100) / 100 };
}

// ── ranking ──────────────────────────────────────────────────────

/**
 * Delay-cost ranking: (value + urgency + risk_reduction) / effort.
 *
 * Dividing cost of delay by job duration to sequence a queue is Reinertsen's
 * result (*The Principles of Product Development Flow*, 2009) — stated here in
 * NOMARK's own terms and cited because it is prior art, not because anything is
 * borrowed from a framework that later adopted it.
 *
 * Components are restricted to a bounded scale: a free integer invites invented
 * precision, and the value of a relative rank is that it is relative.
 */
function setRank(commitment, components) {
  const { value, urgency, risk_reduction, effort } = components;
  const named = {
    value: "value to the beneficiary",
    urgency: "cost of being late",
    risk_reduction: "risk retired or option opened",
    effort: "effort",
  };
  for (const [key, v] of Object.entries({ value, urgency, risk_reduction, effort })) {
    if (v === undefined || v === null) {
      throw new Error(`rank: --${key} (${named[key]}) is required — an unscored component is never assumed`);
    }
    if (!RANK_SCALE.includes(v)) {
      throw new Error(`rank: --${key} must be on the scale ${RANK_SCALE.join(",")}, got ${v}`);
    }
  }
  commitment.rank = {
    value,
    urgency,
    risk_reduction,
    effort,
    delay_cost: value + urgency + risk_reduction,
    score: Math.round(((value + urgency + risk_reduction) / effort) * 1000) / 1000,
  };
  return commitment;
}

function isRanked(commitment) {
  return Boolean(commitment.rank && typeof commitment.rank.score === "number");
}

/**
 * Order the authorised queue by delay-cost score, descending. Unranked
 * commitments are reported separately rather than sorted to the bottom — an
 * unranked commitment has no rank, and pretending otherwise is the fabrication
 * CHARTER Article II forbids.
 */
function rankQueue(commitments) {
  const queued = commitments.filter((c) => c.state === "authorised");
  const ranked = queued.filter(isRanked).sort((a, b) => {
    if (b.rank.score !== a.rank.score) return b.rank.score - a.rank.score;
    return a.id.localeCompare(b.id);
  });
  const unranked = queued.filter((c) => !isRanked(c)).map((c) => c.id);
  return {
    ranked: ranked.map((c, i) => ({
      position: i + 1,
      id: c.id,
      title: c.title,
      score: c.rank.score,
      delay_cost: c.rank.delay_cost,
      effort: c.rank.effort,
      kind: c.kind,
    })),
    unranked,
  };
}

// ── the claim gate ───────────────────────────────────────────────

/**
 * A claim must be falsifiable before it can be funded.
 *
 * `expected_outcome` must carry a number. "Adoption improves" cannot fail;
 * "weekly active teams >= 12 within 60 days" can. Only the second is a claim,
 * and CHARTER Article II — no unsupported assertion, "should work" is not
 * evidence — is the reason, applied at funding altitude rather than at a commit.
 *
 * `strict` adds the elements the Decision contract requires before authority is
 * exercised: reversibility and the unwanted state. An irreversible commitment
 * additionally has to say what would make it wrong, because irreversibility is
 * the case where finding out later is worthless.
 */
function claimErrors(commitment, { strict }) {
  const errors = [];
  const claim = commitment.claim || {};

  for (const field of ["purpose", "beneficiary", "expected_outcome", "verification_path"]) {
    if (!str(claim[field])) {
      errors.push(`claim.${field}: required — a commitment that cannot state this is a wish, not a decision`);
    }
  }

  if (str(claim.expected_outcome) && !/\d/.test(claim.expected_outcome)) {
    errors.push(
      `claim.expected_outcome: "${claim.expected_outcome}" carries no number — an expectation without a threshold cannot fail, so it cannot be tested (CHARTER Article II)`
    );
  }

  if (strict) {
    if (!REVERSIBILITY.includes(claim.reversibility)) {
      errors.push(`claim.reversibility: must be one of ${REVERSIBILITY.join("|")} (NDO Decision contract)`);
    }
    if (!str(claim.unwanted_state_if_wrong)) {
      errors.push("claim.unwanted_state_if_wrong: required before authorisation — name the state this commitment risks producing (NDO Risk)");
    }
    if (claim.reversibility === "irreversible" && !str(claim.stop_condition)) {
      errors.push(
        "claim.stop_condition: required for an irreversible commitment — say now what would make you stop, because after the fact there is nothing left to decide"
      );
    }
  }
  return errors;
}

// ── transitions ──────────────────────────────────────────────────

function stateCount(commitments, state) {
  return commitments.filter((c) => c.state === state).length;
}

/**
 * Every gate, in one place. Each returns the specific thing to fix — a gate
 * whose message is "not allowed" teaches nothing and gets routed around.
 */
function transitionErrors(portfolio, commitments, commitment, to) {
  const errors = [];
  const from = commitment.state;
  const fromIdx = STATES.indexOf(from);
  const toIdx = STATES.indexOf(to);

  if (toIdx === -1) return [`unknown state: ${to} (expected ${STATES.join("|")})`];
  if (to === from) return [`commitment ${commitment.id} is already in '${to}'`];

  if (to !== "adjudicated" && toIdx !== fromIdx + 1) {
    errors.push(
      `illegal transition ${from} → ${to}: the commitment lifecycle advances one state at a time (${STATES.join(" → ")}); only 'adjudicated' may be reached directly`
    );
    return errors;
  }

  const limit = (portfolio.concurrency_limits || {})[to] || 0;
  if (limit > 0) {
    const occupancy = stateCount(commitments.filter((c) => c.id !== commitment.id), to);
    if (occupancy >= limit) {
      errors.push(
        `concurrency limit: '${to}' holds ${occupancy} of ${limit}. Finish something before starting ${commitment.id} — stop starting, start finishing.`
      );
    }
  }

  if (to === "evidenced") {
    errors.push(...claimErrors(commitment, { strict: false }));
  }

  if (to === "authorised") {
    errors.push(...claimErrors(commitment, { strict: true }));
    if (!isRanked(commitment)) {
      errors.push(
        `rank: ${commitment.id} is unranked — run 'rank --id ${commitment.id} --value N --urgency N --risk-reduction N --effort N' before it can be sequenced`
      );
    }
    if (!str(commitment.envelope)) errors.push("envelope: required before a commitment can be funded");
  }

  if (to === "executing") {
    if (!isRanked(commitment)) errors.push(`rank: ${commitment.id} is unranked and cannot start`);
    if (typeof commitment.committed_usd !== "number" || commitment.committed_usd <= 0) {
      errors.push(`committed_usd: required to start ${commitment.id} — funding without a number is not a budget`);
    }
    if (rollup(commitment).rollup_status !== "none") {
      errors.push(
        `rollup: ${commitment.id} already has child runs (${(commitment.child_decision_ids || []).join(", ")}) recorded before authority was exercised — capability does not create authority (Axiom 007). A run that happened before 'executing' must be explained, not started over.`
      );
    }
    const { ranked } = rankQueue(commitments);
    if (ranked.length > 0 && ranked[0].id !== commitment.id) {
      errors.push(
        `sequence: ${ranked[0].id} ranks higher (${ranked[0].score} vs ${isRanked(commitment) ? commitment.rank.score : "unranked"}). ` +
          `Start ${ranked[0].id} first, or re-rank with evidence — delay-cost order is the only sanctioned sequence.`
      );
    }
  }

  if (to === "adjudicated" && from === "executing") {
    if (!commitment.adjudication) {
      errors.push(
        `adjudication: ${commitment.id} reached its outcome without a recorded judgement. Record one with 'adjudicate --id ${commitment.id} --verdict sustain|redirect|halt --observed "<what actually happened>"' — a commitment that closes without judging its own claim teaches nothing.`
      );
    }
    const rolled = rollup(commitment).rollup_status;
    if (commitment.adjudication && !ROLLUP_STATUSES.includes(rolled)) {
      errors.push(`rollup_status: '${rolled}' is not one of ${ROLLUP_STATUSES.join("|")} — the roll-up record is corrupt, do not close on it`);
    }
  }

  return errors;
}

function advance(base, id, to, opts) {
  const portfolio = readPortfolio(base);
  const commitments = allCommitments(base);
  const commitment = commitments.find((c) => c.id === id);
  if (!commitment) throw new Error(`unknown commitment: ${id}`);

  const errors = transitionErrors(portfolio, commitments, commitment, to);

  // The reserve is separate from the gates because it is the one refusal an
  // owner may override — with a recorded reason, which the board then shows.
  let reserve = null;
  if (to === "executing" && errors.length === 0) {
    reserve = reserveCheck(portfolio, commitments, commitment);
    if (!reserve.ok) {
      if (!opts.override) {
        const err = new Error(reserve.reason);
        err.refusal = { kind: "reserve", detail: reserve };
        throw err;
      }
      if (!str(opts.ownerReason)) {
        throw new Error("--override requires --owner-reason: a reserve floor is overridden by an owner with a stated reason, never silently");
      }
    }
  }

  if (errors.length > 0) {
    const err = new Error(`REFUSED ${commitment.state} → ${to} for ${commitment.id}:\n  - ${errors.join("\n  - ")}`);
    err.refusal = { kind: "gate", errors };
    throw err;
  }

  const from = commitment.state;
  commitment.state = to;
  refreshRollup(commitment);
  const at = opts.now || new Date().toISOString();
  commitment.history = [
    ...(commitment.history || []),
    {
      from,
      to,
      at,
      ...(reserve && !reserve.ok ? { reserve_override: { reason: opts.ownerReason, starved: reserve.starved || null } } : {}),
    },
  ];
  writeCommitment(base, commitment);

  // Crossing into `authorised` is the exercise of authority, so it is recorded
  // as an Authorization rather than a plain transition (Axiom 007: capability
  // does not create authority).
  logDecision(
    base,
    {
      type: to === "authorised" ? "authorization" : "transition",
      decision_id: `cm-${commitment.id}-${to}`,
      commitment_id: commitment.id,
      from,
      to,
      purpose: (commitment.claim || {}).purpose || null,
      reversibility: (commitment.claim || {}).reversibility || null,
      verification_path: (commitment.claim || {}).verification_path || null,
      rank: isRanked(commitment) ? commitment.rank.score : null,
      reserve_override: reserve && !reserve.ok ? opts.ownerReason : null,
      ndo_source: to === "authorised" ? NDO.authorization : NDO.composite,
    },
    at
  );
  return { commitment, reserve };
}

// ── commitment lifecycle ─────────────────────────────────────────

function createCommitment(base, opts) {
  const { id, title, kind, capabilityType, envelope, now } = opts;
  if (!str(id)) throw new Error("commitment: --id required");
  if (!str(title)) throw new Error("commitment: --title required");
  if (!KINDS.includes(kind)) throw new Error(`commitment: --kind must be one of ${KINDS.join("|")}`);
  if (kind === "capability" && !CAPABILITY_TYPES.includes(capabilityType)) {
    throw new Error(
      `commitment: capability work needs --capability-type ${CAPABILITY_TYPES.join("|")} — that is what the reserve floor governs`
    );
  }
  if (fs.existsSync(commitmentPath(base, id))) throw new Error(`commitment already exists: ${id}`);

  const commitment = {
    schema: "nomark-commitment/1",
    id,
    title,
    kind,
    ...(kind === "capability" ? { capability_type: capabilityType } : {}),
    envelope: str(envelope),
    state: "proposed",
    created_at: now || new Date().toISOString(),
    claim: null,
    rank: null,
    committed_usd: null,
    spent_usd: 0,
    adjudication: null,
    child_decision_ids: [],
    composition_rule: COMPOSITION_RULE,
    aggregation_method: AGGREGATION_METHOD,
    rollup_status: "none",
    rollup_evidence_ids: [],
    rollup_risk_level: null,
    rollup_confidence: null,
    kitt_runs: [],
    history: [],
    ndo_source: NDO.composite,
  };
  writeCommitment(base, commitment);
  logDecision(base, { type: "created", decision_id: `cm-${id}-created`, commitment_id: id, kind, envelope: commitment.envelope, ndo_source: NDO.composite }, now);
  return commitment;
}

function setClaim(base, id, claim) {
  const commitment = readCommitment(base, id);
  commitment.claim = { ...(commitment.claim || {}), ...claim };
  refreshRollup(commitment);
  writeCommitment(base, commitment);
  return commitment;
}

/**
 * Close the loop: an NDO Outcome, expected against observed. This is the same
 * record shape the ontology defines, at funding altitude.
 */
function adjudicate(base, id, verdict, observed, now) {
  if (!ADJUDICATIONS.includes(verdict)) {
    throw new Error(`--verdict must be one of ${ADJUDICATIONS.join("|")}`);
  }
  if (!str(observed)) {
    throw new Error("--observed required: a judgement without what actually happened is a preference, not an adjudication");
  }
  const commitment = readCommitment(base, id);
  if (commitment.state !== "executing") {
    throw new Error(`commitment ${id} is in '${commitment.state}' — a claim is adjudicated from 'executing', against what the work produced`);
  }
  const at = now || new Date().toISOString();
  commitment.adjudication = {
    verdict,
    expected_outcome: (commitment.claim || {}).expected_outcome || null,
    observed_outcome: observed,
    at,
  };
  refreshRollup(commitment);
  writeCommitment(base, commitment);
  logDecision(
    base,
    {
      type: "outcome",
      outcome_id: `cm-${id}-outcome`,
      commitment_id: id,
      status: verdict,
      rollup_status: commitment.rollup_status,
      expected_outcome: commitment.adjudication.expected_outcome,
      observed_outcome: observed,
      ndo_source: NDO.outcome,
    },
    at
  );
  return commitment;
}

function recordSpend(base, id, amountUsd, runId, now) {
  if (typeof amountUsd !== "number" || !Number.isFinite(amountUsd) || amountUsd < 0) {
    throw new Error("--spent-usd must be a non-negative number");
  }
  const commitment = readCommitment(base, id);
  commitment.spent_usd = Math.round(amountUsd * 100) / 100;
  if (str(runId) && !commitment.kitt_runs.includes(runId)) {
    commitment.kitt_runs.push(runId);
    if (!commitment.child_decision_ids.includes(runId)) commitment.child_decision_ids.push(runId);
  }
  refreshRollup(commitment);
  writeCommitment(base, commitment);
  logDecision(base, { type: "spend", decision_id: `cm-${id}-spend`, commitment_id: id, spent_usd: commitment.spent_usd, run_id: str(runId), ndo_source: NDO.composite }, now);
  return commitment;
}

// ── board ────────────────────────────────────────────────────────

function board(base) {
  const portfolio = readPortfolio(base);
  const commitments = allCommitments(base);
  const columns = {};
  for (const state of STATES) {
    const inState = commitments.filter((c) => c.state === state);
    const limit = (portfolio.concurrency_limits || {})[state] || 0;
    columns[state] = {
      count: inState.length,
      limit: limit || null,
      over_limit: limit > 0 && inState.length > limit,
      commitments: inState.map((c) => ({
        id: c.id,
        title: c.title,
        kind: c.kind,
        envelope: c.envelope,
        rank: c.rank ? c.rank.score : null,
        committed_usd: c.committed_usd,
        spent_usd: c.spent_usd,
        reversibility: (c.claim || {}).reversibility || null,
        adjudication: c.adjudication ? c.adjudication.verdict : null,
        rollup_status: c.rollup_status || null,
      })),
    };
  }
  const envelopes = Object.keys(portfolio.envelopes).map((e) => envelopeState(portfolio, commitments, e));
  const overrides = commitments.flatMap((c) =>
    (c.history || [])
      .filter((h) => h.reserve_override)
      .map((h) => ({ commitment_id: c.id, at: h.at, reason: h.reserve_override.reason }))
  );
  return { columns, ...rankQueue(commitments), envelopes, reserve_overrides: overrides, total_commitments: commitments.length };
}

// ── CLI ──────────────────────────────────────────────────────────

function readJsonArg(args, key) {
  if (args[`${key}-file`] && args[`${key}-file`] !== true) {
    const p = path.resolve(REPO_ROOT, args[`${key}-file`]);
    if (!fs.existsSync(p)) throw new Error(`--${key}-file not found: ${args[`${key}-file`]}`);
    return JSON.parse(fs.readFileSync(p, "utf8"));
  }
  if (args[key] && args[key] !== true) return JSON.parse(args[key]);
  return null;
}

function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  const args = parseArgs(argv.slice(1));
  const base = path.resolve(REPO_ROOT, args.base || DEFAULT_BASE);
  const now = args.now && args.now !== true ? args.now : undefined;

  try {
    switch (cmd) {
      case "init": {
        const portfolio = initPortfolio(base, { now, limits: readJsonArg(args, "limits") || undefined });
        process.stdout.write(`${JSON.stringify({ created: portfolioPath(base), concurrency_limits: portfolio.concurrency_limits })}\n`);
        break;
      }

      case "envelope": {
        const portfolio = readPortfolio(base);
        addEnvelope(portfolio, args.name === true ? null : args.name, Number(args["budget-usd"]), readJsonArg(args, "reserves") || undefined);
        writePortfolio(base, portfolio);
        process.stdout.write(`${JSON.stringify({ envelopes: portfolio.envelopes })}\n`);
        break;
      }

      case "commit": {
        const c = createCommitment(base, {
          id: args.id === true ? null : args.id,
          title: args.title === true ? null : args.title,
          kind: args.kind === true || !args.kind ? "outcome" : args.kind,
          capabilityType: args["capability-type"] === true ? null : args["capability-type"],
          envelope: args.envelope === true ? null : args.envelope,
          now,
        });
        process.stdout.write(`${JSON.stringify({ id: c.id, state: c.state, kind: c.kind, envelope: c.envelope })}\n`);
        break;
      }

      case "claim": {
        if (!args.id || args.id === true) fail(2, "usage: claim --id CM-x (--json '{...}' | --json-file path)");
        const payload = readJsonArg(args, "json");
        if (!payload) fail(2, "claim: --json or --json-file required");
        const c = setClaim(base, args.id, payload);
        const blocking = claimErrors(c, { strict: true });
        process.stdout.write(
          `${JSON.stringify({ id: c.id, ready_for_evidence: claimErrors(c, { strict: false }).length === 0, ready_for_authorisation: blocking.length === 0, blocking })}\n`
        );
        break;
      }

      case "rank": {
        if (args.queue) {
          process.stdout.write(`${JSON.stringify(rankQueue(allCommitments(base)))}\n`);
          break;
        }
        if (!args.id || args.id === true) fail(2, "usage: rank --id CM-x --value N --urgency N --risk-reduction N --effort N  |  rank --queue");
        const c = readCommitment(base, args.id);
        setRank(c, {
          value: Number(args.value),
          urgency: Number(args.urgency),
          risk_reduction: Number(args["risk-reduction"]),
          effort: Number(args.effort),
        });
        writeCommitment(base, c);
        process.stdout.write(`${JSON.stringify({ id: c.id, rank: c.rank })}\n`);
        break;
      }

      case "fund": {
        if (!args.id || args.id === true) fail(2, "usage: fund --id CM-x --usd N");
        const usd = Number(args.usd);
        if (!Number.isFinite(usd) || usd <= 0) fail(2, "fund: --usd must be a positive number");
        const c = readCommitment(base, args.id);
        c.committed_usd = usd;
        writeCommitment(base, c);
        process.stdout.write(`${JSON.stringify({ id: c.id, committed_usd: c.committed_usd })}\n`);
        break;
      }

      case "advance": {
        if (!args.id || args.id === true || !args.to || args.to === true) {
          fail(2, 'usage: advance --id CM-x --to <state> [--override --owner-reason "..."]');
        }
        let result;
        try {
          result = advance(base, args.id, args.to, {
            override: Boolean(args.override),
            ownerReason: args["owner-reason"] === true ? null : args["owner-reason"],
            now,
          });
        } catch (err) {
          if (err.refusal) {
            process.stdout.write(`${JSON.stringify({ refused: true, ...err.refusal })}\n`);
            fail(1, err.message);
          }
          throw err;
        }
        process.stdout.write(
          `${JSON.stringify({ id: result.commitment.id, state: result.commitment.state, reserve: result.reserve ? { ok: result.reserve.ok, overridden: !result.reserve.ok } : null })}\n`
        );
        break;
      }

      case "adjudicate": {
        if (!args.id || args.id === true) fail(2, 'usage: adjudicate --id CM-x --verdict sustain|redirect|halt --observed "<what happened>"');
        const c = adjudicate(base, args.id, args.verdict === true ? null : args.verdict, args.observed === true ? null : args.observed, now);
        process.stdout.write(`${JSON.stringify({ id: c.id, adjudication: c.adjudication })}\n`);
        break;
      }

      case "spend": {
        if (!args.id || args.id === true) fail(2, "usage: spend --id CM-x --spent-usd N [--run <kitt_run_id>]");
        const c = recordSpend(base, args.id, Number(args["spent-usd"]), args.run === true ? null : args.run, now);
        process.stdout.write(`${JSON.stringify({ id: c.id, spent_usd: c.spent_usd, kitt_runs: c.kitt_runs })}\n`);
        break;
      }

      case "budget": {
        const portfolio = readPortfolio(base);
        const commitments = allCommitments(base);
        if (args.envelope && args.envelope !== true) {
          const state = envelopeState(portfolio, commitments, args.envelope);
          process.stdout.write(`${JSON.stringify(state)}\n`);
          if (!state.known) fail(1, `UNKNOWN budget for '${args.envelope}' — not defined in the portfolio; funding is UNKNOWN, not unlimited`);
          break;
        }
        process.stdout.write(`${JSON.stringify(Object.keys(portfolio.envelopes).map((e) => envelopeState(portfolio, commitments, e)))}\n`);
        break;
      }

      case "board": {
        process.stdout.write(`${JSON.stringify(board(base))}\n`);
        break;
      }

      case "show": {
        if (!args.id || args.id === true) fail(2, "usage: show --id CM-x");
        process.stdout.write(`${JSON.stringify(readCommitment(base, args.id))}\n`);
        break;
      }

      default:
        fail(2, "usage: portfolio-flow.cjs <init|envelope|commit|claim|rank|fund|advance|adjudicate|spend|budget|board|show> [args]");
    }
  } catch (err) {
    fail(2, err.message);
  }
}

if (require.main === module) main();

module.exports = {
  STATES,
  DEFAULT_LIMITS,
  KINDS,
  CAPABILITY_TYPES,
  RANK_SCALE,
  CLAIM_FIELDS,
  REVERSIBILITY,
  ADJUDICATIONS,
  COMPOSITION_RULE,
  AGGREGATION_METHOD,
  ROLLUP_STATUSES,
  ROLLUP_RISK,
  rollup,
  refreshRollup,
  initPortfolio,
  readPortfolio,
  writePortfolio,
  addEnvelope,
  createCommitment,
  readCommitment,
  writeCommitment,
  allCommitments,
  setClaim,
  claimErrors,
  setRank,
  isRanked,
  rankQueue,
  envelopeState,
  bucketOf,
  reserveCheck,
  transitionErrors,
  advance,
  adjudicate,
  recordSpend,
  board,
};
