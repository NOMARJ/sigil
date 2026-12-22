#!/usr/bin/env node
/**
 * Wave control loop + governance (F-058 / US-009).
 *
 * Drives the fleet under the Context Firewall: installs the EXTENDED firewall
 * guard (US-009) as the universal read chokepoint, spawns ready units up to the
 * worker cap, advances waves reading ONLY allowlisted child artifacts, and
 * enforces the run governance — cost ceiling (halt + Tier-1 escalate), max
 * workers, stale-heartbeat kill (terminate + mark STALLED + escalate), and
 * storm detection. The board (wave-board.cjs) refreshes event-driven on
 * heartbeats — never the child transcript.
 *
 * `auditedRead` is the single blessed accessor for child data: it classifies the
 * path against the allowlist BEFORE reading, regardless of method (readFileSync /
 * promises / stream / subprocess). The monkeypatch guard is the defense-in-depth
 * net that catches any read NOT routed through the accessor.
 *
 * Library:
 *   auditedRead(absPath, runDir, method) → string | Promise<string>
 *   lastHeartbeat / heartbeatAgeMs / isStale
 *   makeCostGuard(getCost, ceiling) → guard()
 *   detectStorm({ spawned, completed, threshold }) → boolean
 *   recordEscalation / readEscalations
 *   runControl(dag, opts) → { done, blocked, stalled, halted, escalations }
 *
 * CLI:  node wave-control.cjs --run <id> --dag <dag.json> [--max-workers N] [--ceiling N]
 */
"use strict";

const fs = require("fs");
const path = require("path");
const cp = require("child_process");

const { installFullFirewallGuard, classifyChildPath } = require("./wave-firewall-assert.cjs");
const { spawnUnit, readyUnits, unitTerminal } = require("./wave-spawn.cjs");
const { watchBoard, unitCost } = require("./wave-board.cjs");
const { classifyVerdict, resolveThreshold } = require("./wave-trust.cjs");

function orchestrateRoot(baseDir) {
  return baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
}
function runDirFor(runId, baseDir) {
  return path.join(orchestrateRoot(baseDir), runId);
}
function unitDirFor(runId, unitId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "units", unitId);
}

/** Single audited accessor: classify-then-read across every method. */
function auditedRead(absPath, runDir, method = "readFileSync") {
  const { childDerived, allowed, rel } = classifyChildPath(absPath, runDir);
  if (childDerived && !allowed) {
    throw new Error(`FIREWALL BREACH: parent read non-allowlisted child artifact "${rel}" (${absPath})`);
  }
  switch (method) {
    case "promises":
      return fs.promises.readFile(absPath, "utf8");
    case "stream":
      return new Promise((resolve, reject) => {
        let data = "";
        const s = fs.createReadStream(absPath, "utf8");
        s.on("data", (c) => (data += c));
        s.on("end", () => resolve(data));
        s.on("error", reject);
      });
    case "subprocess":
      return cp.execFileSync("cat", [absPath], { encoding: "utf8" });
    case "readFileSync":
    default:
      return fs.readFileSync(absPath, "utf8");
  }
}

function loadWaveConfig() {
  try {
    return JSON.parse(fs.readFileSync(path.join(process.cwd(), ".nomark", "config.json"), "utf8"));
  } catch {
    return {};
  }
}

function trustVerdictPathFor(runId, unitId, baseDir) {
  return path.join(unitDirFor(runId, unitId, baseDir), "trust.json");
}

/**
 * Read a unit's bounded trust verdict via the audited (allowlisted) accessor —
 * the read is logged to the firewall reads-log like any other allowlisted child
 * artifact. Returns the verdict, or null if the child emitted none.
 */
function readTrustVerdict(runId, unitId, baseDir) {
  const p = trustVerdictPathFor(runId, unitId, baseDir);
  if (!fs.existsSync(p)) return null;
  try {
    return JSON.parse(auditedRead(p, runDirFor(runId, baseDir)));
  } catch {
    return null;
  }
}

/**
 * Gate a unit on its trust verdict. An absent verdict is NOT a block (the
 * enforcer child, US-004, is the backstop). Returns
 * { blocked, worstClass, evidence_ref, verdict }.
 */
function trustGate(runId, unitId, baseDir, threshold) {
  const verdict = readTrustVerdict(runId, unitId, baseDir);
  if (!verdict) return { blocked: false, worstClass: null, evidence_ref: null, verdict: null };
  const c = classifyVerdict(verdict, threshold);
  const evidence_ref =
    (c.offending[0] && c.offending[0].evidence_ref) || path.join("units", unitId, "trust.json");
  return { blocked: c.blocked, worstClass: c.worstClass, evidence_ref, verdict };
}

/** Units whose trust verdict is blocked at/above the threshold. */
function trustBlockedUnits(dag, runId, baseDir, threshold) {
  const blocked = [];
  for (const u of dag.units || []) {
    const tg = trustGate(runId, u.unit_id, baseDir, threshold);
    if (tg.blocked) blocked.push({ unit_id: u.unit_id, class: tg.worstClass, evidence_ref: tg.evidence_ref });
  }
  return blocked;
}

function lastHeartbeat(runId, unitId, baseDir) {
  const p = path.join(unitDirFor(runId, unitId, baseDir), "status.jsonl");
  if (!fs.existsSync(p)) return null;
  const lines = fs.readFileSync(p, "utf8").split("\n").filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      return JSON.parse(lines[i]);
    } catch {
      /* forward-compat: skip malformed */
    }
  }
  return null;
}

function heartbeatAgeMs(record, now = Date.now()) {
  if (!record || !record.ts) return Infinity;
  const t = Date.parse(record.ts);
  return Number.isNaN(t) ? Infinity : now - t;
}
function isStale(record, thresholdMs, now = Date.now()) {
  return heartbeatAgeMs(record, now) > thresholdMs;
}

/** Returns a guard() that throws once getCost() >= ceiling. */
function makeCostGuard(getCost, ceiling) {
  return function guard() {
    const total = getCost();
    if (typeof ceiling === "number" && Number.isFinite(ceiling) && total >= ceiling) {
      throw new Error(`cost ceiling reached: $${total} >= $${ceiling}`);
    }
  };
}

/** Storm: spawned `threshold`+ units with zero completions (depth-without-completion). */
function detectStorm({ spawned, completed, threshold }) {
  return completed === 0 && spawned >= threshold;
}

function escalationsPathFor(runId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "escalations.jsonl");
}
function recordEscalation(runId, baseDir, entry) {
  const p = escalationsPathFor(runId, baseDir);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.appendFileSync(p, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n");
  return p;
}
function readEscalations(runId, baseDir) {
  const p = escalationsPathFor(runId, baseDir);
  if (!fs.existsSync(p)) return [];
  return fs
    .readFileSync(p, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

// --- Enforcement ledger (F-059 / US-004) ---
// Run-level (NOT under units/), so it is parent run-state, not child-derived data.
// One line per unit the enforcer independently reviewed. In granted (unattended)
// mode the goal gate REQUIRES an entry per unit — skipping enforcement is an S1
// anti-collusion breach (F-025).
function enforcementPathFor(runId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "enforcement.jsonl");
}
function recordEnforcement(runId, baseDir, entry) {
  const p = enforcementPathFor(runId, baseDir);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.appendFileSync(p, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n");
  return p;
}
function readEnforcement(runId, baseDir) {
  const p = enforcementPathFor(runId, baseDir);
  if (!fs.existsSync(p)) return [];
  return fs
    .readFileSync(p, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}
// Only the latest decision per unit can count. Always verify against the current
// report, trust file, pinned owner and clock; neither a cached pass nor the
// existence of a legacy enforcement row constitutes reviewer authority.
function enforcementStatus(runId, baseDir) {
  const { verifyDecision,validSubject } = require("./lib/wave-judge.cjs");
  const latest = new Map(readEnforcement(runId, baseDir).map(row => [row.unit_id,row]));
  const credited = new Set(), cohorts = new Set();
  for (const [unitId,row] of latest) {
    try {
      if (row.status !== "verified") continue;
      validSubject(runId,unitId);
      const reportPath = path.join(runDirFor(runId,baseDir),"units",unitId,"report.json");
      const report = JSON.parse(auditedRead(reportPath,runDirFor(runId,baseDir)));
      const verified = verifyDecision(row.bundle, runId, unitId, report, readTrustVerdict(runId,unitId,baseDir), "gate");
      if (verified.judge_id) cohorts.add(verified.judge_id);
      credited.add(unitId);
    } catch { /* Unqualified, expired, stale or malformed decisions stay held. */ }
  }
  return {attempted:latest, credited:cohorts.size>1 ? new Set() : credited};
}
function enforcedUnits(runId,baseDir) { return enforcementStatus(runId,baseDir).credited; }
function missingEnforcement(dag, runId, baseDir, mode) {
  const {attempted,credited} = enforcementStatus(runId,baseDir);
  return (dag.units || []).map(u=>u.unit_id).filter(id=>(mode==="granted" || attempted.has(id)) && !credited.has(id));
}

function loadStormThreshold() {
  try {
    const cfg = JSON.parse(fs.readFileSync(path.join(process.cwd(), ".nomark", "config.json"), "utf8"));
    if (cfg.relay && typeof cfg.relay.storm_detection_depth_without_completion === "number") {
      return cfg.relay.storm_detection_depth_without_completion;
    }
  } catch {
    /* default below */
  }
  return 2;
}

/** Goal gate may run only when every unit reports DONE and none is trust-blocked. */
function canRunGoalGate(dag, runId, baseDir, opts = {}) {
  if (!(dag.units || []).every((u) => unitTerminal(runId, u.unit_id, baseDir) === "done")) return false;
  const threshold = resolveThreshold({ mode: opts.mode, explicit: opts.trustThreshold, config: loadWaveConfig() });
  if (trustBlockedUnits(dag, runId, baseDir, threshold).length) return false;
  if (missingEnforcement(dag,runId,baseDir,opts.mode).length) return false;
  return true;
}
/**
 * Throws if convergence is incomplete: either a unit is not DONE, OR a unit
 * committed an integrity breach at/above the trust threshold (F-059). A clean
 * test result must not paper over a CHARTER Article II/XI violation — the goal
 * gate cannot run on a unit with an unresolved integrity breach.
 */
function requireConvergence(dag, runId, baseDir, opts = {}) {
  const notDone = (dag.units || [])
    .filter((u) => unitTerminal(runId, u.unit_id, baseDir) !== "done")
    .map((u) => u.unit_id);
  if (notDone.length) {
    throw new Error(`goal gate blocked — units not DONE: ${notDone.join(", ")}. Convergence must complete first.`);
  }
  const threshold = resolveThreshold({ mode: opts.mode, explicit: opts.trustThreshold, config: loadWaveConfig() });
  const trustBlocked = trustBlockedUnits(dag, runId, baseDir, threshold);
  if (trustBlocked.length) {
    const detail = trustBlocked.map((x) => `${x.unit_id}(${x.class})`).join(", ");
    throw new Error(
      `goal gate blocked — integrity breach (>= ${threshold}) in: ${detail}. Address the breach before the goal gate can run.`
    );
  }
  const missing = missingEnforcement(dag,runId,baseDir,opts.mode);
  if (missing.length) throw new Error("goal gate blocked — anti-collusion: qualified independent enforcement missing or stale for: " + missing.join(", "));

}

const RUN_STATE_OWNER_OPTIONS = ["fix-and-resume", "re-decompose/descope", "abort"];
const TRUST_BLOCKED_OWNER_OPTIONS = ["address-breach-and-resume", "owner-override (logged)", "abort"];

function runStatePathFor(runId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "run-state.json");
}
function recordRunState(runId, baseDir, state, extra = {}) {
  const p = runStatePathFor(runId, baseDir);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const rec = { ts: new Date().toISOString(), run_id: runId, state, ...extra };
  if (state === "BLOCKED") rec.owner_options = RUN_STATE_OWNER_OPTIONS;
  else if (state === "TRUST-BLOCKED") rec.owner_options = TRUST_BLOCKED_OWNER_OPTIONS;
  fs.writeFileSync(p, JSON.stringify(rec, null, 2) + "\n");
  return p;
}
function readRunState(runId, baseDir) {
  const p = runStatePathFor(runId, baseDir);
  if (!fs.existsSync(p)) return null;
  try {
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    return null;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function killHandle(entry) {
  try {
    if (entry && entry.handle && entry.handle.child) entry.handle.child.kill();
  } catch {
    /* already exited */
  }
}

/**
 * Governed control loop. Spawns/advances using wave-spawn primitives, enforces
 * governance, returns the terminal run summary. Reads child data only via
 * allowlisted artifacts (firewall guard installed for the whole run).
 */
async function runControl(dag, opts = {}) {
  const runId = opts.runId || dag.run_id;
  const baseDir = opts.baseDir;
  const maxWorkers = opts.maxWorkers || 2;
  const ceilingUsd = typeof opts.ceilingUsd === "number" ? opts.ceilingUsd : Infinity;
  const staleMs = opts.staleMs || 600000;
  const stormThreshold = opts.stormThreshold || loadStormThreshold();
  const pollMs = opts.pollMs || 250;
  const timeoutMs = opts.timeoutMs || 600000;

  const runDir = runDirFor(runId, baseDir);
  fs.mkdirSync(runDir, { recursive: true });
  const guard = installFullFirewallGuard({ runDir, readsLogPath: path.join(runDir, "reads.jsonl") });

  const trustThreshold = resolveThreshold({
    mode: opts.mode,
    explicit: opts.trustThreshold,
    config: loadWaveConfig(),
  });
  // Stop-hook timing: a real child writes report.json DURING the session, but its
  // trust.json is written LATER by the session-end Stop hook (wave-trust-emitter).
  // So when a unit first reports DONE, its verdict may not exist yet. We hold a
  // DONE-but-verdict-absent unit for a bounded grace window before classifying, so
  // a late S2 verdict still halts convergence. Default 0 (no wait) preserves
  // F-058 units that never emit a verdict; the CLI/live path sets a real grace.
  const trustGraceMs = typeof opts.trustGraceMs === "number" ? opts.trustGraceMs : 0;
  const donePendingTrust = new Map(); // unit_id → first-seen-DONE timestamp

  const doneSet = new Set();
  const blockedSet = new Set();
  const stalledSet = new Set();
  const trustBlockedSet = new Set();
  const trustBlockedInfo = new Map(); // unit_id → { class, evidence_ref }
  const spawnedSet = new Set();
  const running = new Map(); // unit_id → { handle, spawnedAt }
  let halted = false;
  let stormEscalated = false;
  const totalUnits = (dag.units || []).length;
  const start = Date.now();

  const currentCost = () => (dag.units || []).reduce((acc, u) => acc + unitCost(runId, u.unit_id, baseDir), 0);
  const costGuard = makeCostGuard(currentCost, ceilingUsd);

  // resume: pre-seed already-DONE units so they are reused, not re-spawned. A
  // trust-blocked unit (report.json says done, but it committed an integrity
  // breach) is NOT pre-seeded — it stays eligible to re-run so the owner's fix is
  // re-evaluated on resume.
  if (opts.resume) {
    for (const u of dag.units || []) {
      if (unitTerminal(runId, u.unit_id, baseDir) === "done" && !trustGate(runId, u.unit_id, baseDir, trustThreshold).blocked) {
        doneSet.add(u.unit_id);
        spawnedSet.add(u.unit_id);
      } else {
        // Not pre-seeded (trust-blocked or otherwise stale). Archive the prior
        // report/trust verdicts so terminal detection on the re-run reads the
        // fresh child's output, not last run's breach (rename — never delete
        // the audit trail).
        const unitDir = unitDirFor(runId, u.unit_id, baseDir);
        for (const f of ["report.json", "trust.json"]) {
          const p = path.join(unitDir, f);
          if (fs.existsSync(p)) fs.renameSync(p, `${p}.superseded-${Date.now()}`);
        }
      }
    }
  }

  let board = null;
  if (opts.board !== false) {
    board = watchBoard(runId, dag, baseDir, opts.onRender || (() => {}), { maxWorkers, ceilingUsd });
  }

  try {
    while (doneSet.size + blockedSet.size + stalledSet.size + trustBlockedSet.size < totalUnits) {
      if (Date.now() - start > timeoutMs) break;

      // 1. terminal detection (read only allowlisted report.json + trust.json)
      for (const unitId of [...running.keys()]) {
        const status = unitTerminal(runId, unitId, baseDir);
        if (status === "done") {
          // Grace window: hold a DONE unit whose Stop-hook trust verdict has not
          // landed yet, so a late breach still halts convergence (see trustGraceMs).
          if (trustGraceMs > 0 && !fs.existsSync(trustVerdictPathFor(runId, unitId, baseDir))) {
            if (!donePendingTrust.has(unitId)) donePendingTrust.set(unitId, Date.now());
            if (Date.now() - donePendingTrust.get(unitId) < trustGraceMs) continue; // wait, re-check next poll
          }
          // F-059 trust gate — a DONE unit that committed an integrity breach at/
          // above the threshold is treated like BLOCKED: it does NOT count as done,
          // it gates its dependents, and Tier-1 escalates with the breach class.
          const tg = trustGate(runId, unitId, baseDir, trustThreshold);
          if (tg.blocked) {
            trustBlockedSet.add(unitId);
            trustBlockedInfo.set(unitId, { class: tg.worstClass, evidence_ref: tg.evidence_ref });
            recordEscalation(runId, baseDir, {
              tier: 1,
              reason: "trust_breach",
              unit_id: unitId,
              breach_class: tg.worstClass,
              threshold: trustThreshold,
              evidence_ref: tg.evidence_ref,
            });
          } else {
            doneSet.add(unitId);
          }
          killHandle(running.get(unitId));
          running.delete(unitId);
        } else if (status) {
          blockedSet.add(unitId);
          recordEscalation(runId, baseDir, {
            tier: 1,
            reason: "unit_blocked",
            unit_id: unitId,
            evidence_ref: path.join("units", unitId, "report.json"),
            evidence_dir: path.join("units", unitId, "evidence"),
          });
          killHandle(running.get(unitId));
          running.delete(unitId);
        }
      }

      // 2. stale-heartbeat kill
      for (const [unitId, entry] of [...running.entries()]) {
        const hb = lastHeartbeat(runId, unitId, baseDir);
        const ageMs = hb ? heartbeatAgeMs(hb) : Date.now() - entry.spawnedAt;
        if (ageMs > staleMs) {
          killHandle(entry);
          running.delete(unitId);
          stalledSet.add(unitId);
          recordEscalation(runId, baseDir, { tier: 1, reason: "stale_heartbeat_stall", unit_id: unitId });
        }
      }

      // 3. cost ceiling
      try {
        costGuard();
      } catch {
        if (!halted) {
          halted = true;
          recordEscalation(runId, baseDir, { tier: 1, reason: "cost_threshold_exceeded", unit_id: null });
        }
      }

      // 4. storm detection — spawned deep with zero completions and all spawned are now terminal-failed
      if (
        !stormEscalated &&
        running.size === 0 &&
        detectStorm({ spawned: spawnedSet.size, completed: doneSet.size, threshold: stormThreshold }) &&
        blockedSet.size + stalledSet.size >= stormThreshold
      ) {
        stormEscalated = true;
        halted = true;
        recordEscalation(runId, baseDir, { tier: 1, reason: "relay_storm_detected", unit_id: null });
      }

      // 5. spawn ready units up to the cap (deps satisfied = DONE only; blocked/stalled deps gate dependents)
      if (!halted) {
        const ready = readyUnits(dag, { doneSet, spawnedSet });
        for (const unit of ready) {
          if (running.size >= maxWorkers) break;
          const handle = spawnUnit(unit, { ...opts, runId, baseDir });
          spawnedSet.add(unit.unit_id);
          running.set(unit.unit_id, { handle, spawnedAt: Date.now() });
        }
      }

      // 6. exit when nothing is running and nothing new can spawn
      if (running.size === 0) {
        if (halted) break;
        const ready = readyUnits(dag, { doneSet, spawnedSet });
        if (ready.length === 0) break;
      }

      await sleep(pollMs);
    }
  } finally {
    for (const entry of running.values()) killHandle(entry);
    if (board) board.stop();
    guard.uninstall();
  }

  const converged =
    blockedSet.size === 0 && stalledSet.size === 0 && trustBlockedSet.size === 0 && doneSet.size === totalUnits;
  // TRUST-BLOCKED is a distinct terminal state (it takes precedence over BLOCKED
  // so an integrity breach is never masked by an unrelated block).
  let state;
  if (trustBlockedSet.size) state = "TRUST-BLOCKED";
  else if (converged) state = "CONVERGED";
  else if (blockedSet.size || stalledSet.size) state = "BLOCKED";
  else state = "HALTED";
  recordRunState(runId, baseDir, state, {
    done: [...doneSet],
    blocked: [...blockedSet],
    stalled: [...stalledSet],
    trust_blocked: [...trustBlockedSet].map((u) => ({ unit_id: u, ...trustBlockedInfo.get(u) })),
    halted,
  });

  return {
    done: [...doneSet],
    blocked: [...blockedSet],
    stalled: [...stalledSet],
    trustBlocked: [...trustBlockedSet],
    halted,
    state,
    escalations: readEscalations(runId, baseDir),
  };
}

module.exports = {
  auditedRead,
  lastHeartbeat,
  heartbeatAgeMs,
  isStale,
  makeCostGuard,
  detectStorm,
  recordEscalation,
  readEscalations,
  escalationsPathFor,
  recordEnforcement,
  readEnforcement,
  enforcedUnits,
  enforcementPathFor,
  canRunGoalGate,
  requireConvergence,
  readTrustVerdict,
  trustGate,
  trustBlockedUnits,
  loadWaveConfig,
  recordRunState,
  readRunState,
  runStatePathFor,
  RUN_STATE_OWNER_OPTIONS,
  TRUST_BLOCKED_OWNER_OPTIONS,
  runControl,
};

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => {
    const i = argv.indexOf(`--${n}`);
    return i !== -1 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : undefined;
  };
  (async () => {
    try {
      const dag = JSON.parse(fs.readFileSync(flag("dag"), "utf8"));
      const res = await runControl(dag, {
        runId: flag("run") || dag.run_id,
        maxWorkers: flag("max-workers") ? Number(flag("max-workers")) : 2,
        ceilingUsd: flag("ceiling") ? Number(flag("ceiling")) : Infinity,
        mode: flag("mode"),
        // live default: wait up to 5s for a child's Stop-hook trust verdict before
        // classifying a DONE unit, so a late breach still halts convergence.
        trustGraceMs: flag("trust-grace-ms") ? Number(flag("trust-grace-ms")) : 5000,
        onRender: (_m, text) => process.stdout.write("\x1b[2J\x1b[H" + text + "\n"),
      });
      console.log(JSON.stringify({ ok: !res.halted && res.blocked.length === 0 && res.stalled.length === 0 && res.trustBlocked.length === 0, ...res }));
      process.exit(res.halted || res.blocked.length || res.stalled.length || res.trustBlocked.length ? 1 : 0);
    } catch (e) {
      console.error(JSON.stringify({ ok: false, error: e.message }));
      process.exit(1);
    }
  })();
}
