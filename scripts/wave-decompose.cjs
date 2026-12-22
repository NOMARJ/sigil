#!/usr/bin/env node
/**
 * Wave DAG decomposer (F-058 / US-004).
 *
 * Given a goal's units (each with dependencies + the file paths it claims),
 * computes execution waves via topological levelling and enforces the safety
 * invariant: units in the SAME wave must claim DISJOINT file paths, so parallel
 * children can never produce a merge conflict. Dependent units land in later
 * waves and serialise. Writes a deterministic .nomark/orchestrate/{run_id}/dag.json.
 *
 * The intelligent goal→units split is the orchestrator's (LLM) job; this module
 * validates, levels, and guards the result.
 *
 * Library:  buildDag({ runId, units }, opts) → { path, waves, dag }
 *           computeWaves(units) → { waves, error? }
 *           checkDisjoint(units, waves) → conflicts[]
 *           readDag(runId, opts) → dag
 * CLI:      node wave-decompose.cjs --run <id> --units <units.json>
 */
"use strict";

const fs = require("fs");
const path = require("path");

const UNIT_TYPES = ["feature", "bugfix"];

function dagPathFor(runId, baseDir) {
  const root = baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
  return path.join(root, runId, "dag.json");
}

function normalizeUnit(u) {
  return {
    unit_id: u.unit_id,
    title: u.title || u.unit_id,
    type: u.type,
    depends_on: Array.isArray(u.depends_on) ? [...u.depends_on] : [],
    claimed_paths: Array.isArray(u.claimed_paths) ? [...u.claimed_paths] : [],
    brief_ref: u.brief_ref || null,
  };
}

function validateUnits(units) {
  const errors = [];
  const ids = new Set();
  for (const u of units) {
    if (!u.unit_id) errors.push("a unit is missing unit_id");
    else if (ids.has(u.unit_id)) errors.push(`duplicate unit_id: ${u.unit_id}`);
    else ids.add(u.unit_id);
    if (!UNIT_TYPES.includes(u.type)) errors.push(`unit ${u.unit_id}: type must be one of ${UNIT_TYPES.join("|")}`);
  }
  for (const u of units) {
    for (const d of u.depends_on || []) {
      if (d === u.unit_id) errors.push(`unit ${u.unit_id} depends on itself`);
      else if (!ids.has(d)) errors.push(`unit ${u.unit_id} depends on unknown unit ${d}`);
    }
  }
  return errors;
}

/** Topological levelling: each wave's units have all deps satisfied by earlier waves. */
function computeWaves(units) {
  const byId = new Map(units.map((u) => [u.unit_id, u]));
  const resolved = new Set();
  const waves = [];
  let remaining = units.map((u) => u.unit_id);
  while (remaining.length) {
    const ready = remaining.filter((id) => byId.get(id).depends_on.every((d) => resolved.has(d)));
    if (ready.length === 0) {
      return { waves, error: `dependency cycle among: ${remaining.join(", ")}` };
    }
    ready.sort(); // deterministic ordering within a wave
    waves.push(ready);
    for (const id of ready) resolved.add(id);
    remaining = remaining.filter((id) => !resolved.has(id));
  }
  return { waves };
}

/** Within each wave, claimed_paths must not intersect. Returns conflicts. */
function checkDisjoint(units, waves) {
  const byId = new Map(units.map((u) => [u.unit_id, u]));
  const conflicts = [];
  for (let w = 0; w < waves.length; w++) {
    const seen = new Map(); // path → unit_id
    for (const id of waves[w]) {
      for (const p of byId.get(id).claimed_paths) {
        if (seen.has(p)) {
          conflicts.push({ wave: w, path: p, units: [seen.get(p), id] });
        } else {
          seen.set(p, id);
        }
      }
    }
  }
  return conflicts;
}

function buildDag(input, opts = {}) {
  const runId = input.run_id ?? input.runId;
  if (!runId) throw new Error("runId is required");
  if (!Array.isArray(input.units) || input.units.length === 0) throw new Error("units must be a non-empty array");

  const units = input.units.map(normalizeUnit).sort((a, b) => a.unit_id.localeCompare(b.unit_id));

  const validationErrors = validateUnits(units);
  if (validationErrors.length) throw new Error(`invalid units: ${validationErrors.join("; ")}`);

  const { waves, error } = computeWaves(units);
  if (error) throw new Error(error);

  const conflicts = checkDisjoint(units, waves);
  if (conflicts.length) {
    const desc = conflicts.map((c) => `wave ${c.wave}: ${c.units.join(" & ")} both claim ${c.path}`).join("; ");
    throw new Error(`file-set conflict in a parallel wave (sequence them or re-split): ${desc}`);
  }

  const dag = { run_id: runId, created_at: input.createdAt || new Date().toISOString(), units, waves };
  const outPath = dagPathFor(runId, opts.baseDir);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(dag, null, 2) + "\n");
  return { path: outPath, waves, dag };
}

function readDag(runId, opts = {}) {
  return JSON.parse(fs.readFileSync(dagPathFor(runId, opts.baseDir), "utf8"));
}

module.exports = { buildDag, computeWaves, checkDisjoint, validateUnits, readDag, dagPathFor, UNIT_TYPES };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => {
    const i = argv.indexOf(`--${n}`);
    return i !== -1 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : undefined;
  };
  try {
    const runId = flag("run") || process.env.WAVE_RUN_ID;
    const units = JSON.parse(fs.readFileSync(flag("units"), "utf8"));
    const { path: p, waves } = buildDag({ run_id: runId, units });
    console.log(JSON.stringify({ ok: true, path: p, wave_count: waves.length, waves }));
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
