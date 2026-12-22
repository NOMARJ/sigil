#!/usr/bin/env node
/**
 * Wave unit helpers + the (retired) `claude -p` spawn shim (F-058 / US-008).
 *
 * The production fan-out is the in-harness Workflow substrate (wave-workflow.cjs).
 * The `claude -p ... --permission-mode bypassPermissions` spawn this module once
 * drove is RETIRED: it is denied by the Claude Code auto-mode permission
 * classifier from inside an agent (tasks/lessons.md INS-014) and must not be
 * routed around. `buildSpawnCommand`, `loadSpawnConfig`, `fanOut`, and the
 * `fanout` CLI went with it.
 *
 * What remains is the unit bookkeeping the rest of /wave still needs, plus
 * `spawnUnit` — now a TEST/SMOKE harness only: it spawns a child solely via an
 * injected `opts.spawnOverride` (the deterministic mock the smoke + wave-control
 * loop use); with no override it throws. Each child's stdout is redirected to a
 * per-unit stdout.log the parent NEVER reads (Context Firewall, US-001); the
 * parent advances by reading only the allowlisted report.json.
 *
 * Library:
 *   materializeBrief(unit, { runId, baseDir, prdRef }) → briefPath
 *   readyUnits(dag, { doneSet, spawnedSet }) → unit[]
 *   unitReport(runId, unitId, baseDir) → report | null
 *   unitTerminal(runId, unitId, baseDir) → "done" | "blocked" | ... | null
 *   spawnUnit(unit, opts) → { child, unitId, stdoutPath, briefPath }   (requires opts.spawnOverride)
 */
"use strict";

const fs = require("fs");
const path = require("path");
const cp = require("child_process");

function orchestrateRoot(baseDir) {
  return baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
}
function runDirFor(runId, baseDir) {
  return path.join(orchestrateRoot(baseDir), runId);
}
function unitDirFor(runId, unitId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "units", unitId);
}
function spawnsPathFor(runId, baseDir) {
  return path.join(runDirFor(runId, baseDir), "spawns.jsonl");
}

/** Materialise a work-brief for a unit (idempotent). Returns the brief path. */
function materializeBrief(unit, { runId, baseDir, prdRef } = {}) {
  if (!runId) throw new Error("runId is required");
  const dir = unitDirFor(runId, unit.unit_id, baseDir);
  fs.mkdirSync(dir, { recursive: true });
  const briefPath = path.join(dir, "brief.json");
  if (fs.existsSync(briefPath)) return briefPath; // forward-only / idempotent

  const acs =
    Array.isArray(unit.acceptance_criteria) && unit.acceptance_criteria.length
      ? unit.acceptance_criteria.map((c) =>
          typeof c === "string" ? { criterion: c, verification: "see unit brief / PRD" } : c
        )
      : [{ criterion: unit.title || unit.unit_id, verification: `unit ${unit.unit_id} report.json status === "done"` }];

  const brief = {
    id: `BRF-wave-${runId}-${unit.unit_id}`,
    version: "1.0",
    created_at: new Date().toISOString(),
    created_by: `wave:${runId}`,
    source: { repo: ".", session: runId, trigger: "wave-fanout" },
    target: { repo: ".", capability: "fullstack" },
    intent: unit.title || unit.unit_id,
    type: unit.type,
    priority: "normal",
    acceptance_criteria: acs,
    context: {
      linear_id: unit.linear_id || null,
      feature_ref: unit.feature_ref || null,
      related_commits: [],
      related_briefs: [],
      notes: `Wave unit ${unit.unit_id} (run ${runId}). Claimed paths: ${(unit.claimed_paths || []).join(", ") || "none"}.`,
    },
    governance: {
      max_scope: unit.type === "bugfix" ? "bugfix" : "feature",
      requires_approval: [],
      charter_constraints: [],
    },
    status: "pending",
    claimed_by: null,
    claimed_at: null,
    completed_at: null,
    completion_ref: null,
    wave: { run_id: runId, unit_id: unit.unit_id, prd_ref: prdRef || null, claimed_paths: unit.claimed_paths || [] },
  };
  fs.writeFileSync(briefPath, JSON.stringify(brief, null, 2) + "\n");
  return briefPath;
}

function readyUnits(dag, { doneSet, spawnedSet } = {}) {
  const done = doneSet || new Set();
  const spawned = spawnedSet || new Set();
  return (dag.units || []).filter(
    (u) =>
      !spawned.has(u.unit_id) &&
      !done.has(u.unit_id) &&
      (u.depends_on || []).every((d) => done.has(d))
  );
}

function unitReport(runId, unitId, baseDir) {
  const p = path.join(unitDirFor(runId, unitId, baseDir), "report.json");
  if (!fs.existsSync(p)) return null;
  try {
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    return null;
  }
}

function unitTerminal(runId, unitId, baseDir) {
  const r = unitReport(runId, unitId, baseDir);
  return r && typeof r.status === "string" ? r.status : null;
}

function appendSpawn(runId, baseDir, record) {
  const p = spawnsPathFor(runId, baseDir);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.appendFileSync(p, JSON.stringify(record) + "\n");
}

/**
 * Spawn one unit as a background process. stdout/stderr → unit stdout.log (the
 * parent never reads it). REQUIRES `opts.spawnOverride(unit, ctx)` — the
 * deterministic mock the smoke + wave-control loop inject. The production
 * `claude -p` spawn is retired (F-058 → Workflow substrate); with no override
 * this throws rather than silently falling back to a denied bypass-spawn.
 */
function spawnUnit(unit, opts = {}) {
  const { runId, baseDir, spawnOverride } = opts;
  if (!runId) throw new Error("runId is required");
  if (typeof spawnOverride !== "function") {
    throw new Error(
      "spawnUnit: the `claude -p` production spawn is retired (F-058 → Workflow substrate). " +
        "spawnUnit is a test/smoke harness only and requires opts.spawnOverride."
    );
  }
  const unitDir = unitDirFor(runId, unit.unit_id, baseDir);
  fs.mkdirSync(path.join(unitDir, "evidence"), { recursive: true });
  const stdoutPath = path.join(unitDir, "stdout.log");
  const briefPath = materializeBrief(unit, { runId, baseDir, prdRef: opts.prdRef });

  const { cmd, args } = spawnOverride(unit, { runId, baseDir, unitDir, stdoutPath, briefPath });

  const out = fs.openSync(stdoutPath, "a");
  const child = cp.spawn(cmd, args, {
    cwd: unit.worktree || process.cwd(),
    stdio: ["ignore", out, out],
    env: { ...process.env, WAVE_RUN_ID: runId, WAVE_UNIT_ID: unit.unit_id, WAVE_UNIT_TYPE: unit.type },
  });
  try {
    fs.closeSync(out);
  } catch {
    /* fd handed to child */
  }

  appendSpawn(runId, baseDir, {
    ts: new Date().toISOString(),
    unit_id: unit.unit_id,
    pid: child.pid,
    brief_ref: briefPath,
    cmd: [cmd, ...args].join(" "),
    worktree: unit.worktree || null,
  });

  return { child, unitId: unit.unit_id, stdoutPath, briefPath };
}

module.exports = {
  materializeBrief,
  readyUnits,
  unitReport,
  unitTerminal,
  spawnUnit,
  spawnsPathFor,
  unitDirFor,
  runDirFor,
};
