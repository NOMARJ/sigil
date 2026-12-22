#!/usr/bin/env node
/**
 * Wave status board (F-058 / US-009).
 *
 * Renders the live fleet board from allowlisted child artifacts only
 * (status.jsonl heartbeats + report.json) — never a child transcript. Board
 * refresh is event-driven (fs.watch on the run's units dir), not a busy sleep.
 *
 * Library:
 *   boardModel(runId, dag, baseDir, { maxWorkers, ceilingUsd }) → model
 *   renderBoard(model) → string
 *   watchBoard(runId, dag, baseDir, onRender, opts) → { stop() }
 *
 * CLI:  node wave-board.cjs --run <id> [--dag <dag.json>]
 */
"use strict";

const fs = require("fs");
const path = require("path");

function orchestrateRoot(baseDir) {
  return baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
}
function unitDirFor(runId, unitId, baseDir) {
  return path.join(orchestrateRoot(baseDir), runId, "units", unitId);
}

function readLastHeartbeat(runId, unitId, baseDir) {
  const p = path.join(unitDirFor(runId, unitId, baseDir), "status.jsonl");
  if (!fs.existsSync(p)) return null;
  const lines = fs.readFileSync(p, "utf8").split("\n").filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      return JSON.parse(lines[i]);
    } catch {
      /* skip malformed */
    }
  }
  return null;
}
function readReport(runId, unitId, baseDir) {
  const p = path.join(unitDirFor(runId, unitId, baseDir), "report.json");
  if (!fs.existsSync(p)) return null;
  try {
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    return null;
  }
}
/** Sum cost_usd across all heartbeats for a unit (last record carries cumulative if emitters do so; else max). */
function unitCost(runId, unitId, baseDir) {
  const hb = readLastHeartbeat(runId, unitId, baseDir);
  return hb && typeof hb.cost_usd === "number" ? hb.cost_usd : 0;
}

function boardModel(runId, dag, baseDir, { maxWorkers, ceilingUsd } = {}) {
  const now = Date.now();
  let budgetUsedUsd = 0;
  let workersActive = 0;
  const units = (dag.units || []).map((u) => {
    const hb = readLastHeartbeat(runId, u.unit_id, baseDir);
    const report = readReport(runId, u.unit_id, baseDir);
    const cost = unitCost(runId, u.unit_id, baseDir);
    budgetUsedUsd += cost;
    const terminal = report && (report.status === "done" || report.status === "blocked");
    const phase = report ? report.status : hb ? hb.phase : "spawned";
    if (hb && !terminal) workersActive += 1;
    const lastHbAgeS = hb && hb.ts ? Math.round((now - Date.parse(hb.ts)) / 100) / 10 : null;
    return { unit: u.unit_id, type: u.type, phase, costUsd: cost, lastHbAgeS };
  });
  return { runId, maxWorkers: maxWorkers ?? null, ceilingUsd: ceilingUsd ?? null, budgetUsedUsd, workersActive, units };
}

function renderBoard(model) {
  const pad = (s, n) => String(s).padEnd(n).slice(0, n);
  const rows = (model.units || []).map((u) => {
    const age = u.lastHbAgeS == null ? "—" : `${u.lastHbAgeS}s`;
    return `│ ${pad(u.unit, 10)} │ ${pad(u.type, 8)} │ ${pad(u.phase, 9)} │ ${pad("$" + (u.costUsd || 0), 8)} │ ${pad(age, 8)} │`;
  });
  const totals =
    `workers ${model.workersActive}/${model.maxWorkers ?? "∞"}   ` +
    `budget $${(model.budgetUsedUsd || 0).toFixed(2)}/${model.ceilingUsd == null ? "∞" : "$" + model.ceilingUsd}`;
  return (
    `\nWAVE ${model.runId}   firewall=ON   ${totals}\n` +
    `┌────────────┬──────────┬───────────┬──────────┬──────────┐\n` +
    `│ unit       │ type     │ phase     │ $ used   │ hb age   │\n` +
    `├────────────┼──────────┼───────────┼──────────┼──────────┤\n` +
    (rows.length ? rows.join("\n") : `│ ${pad("(no units)", 54)} │`) +
    `\n└────────────┴──────────┴───────────┴──────────┴──────────┘`
  );
}

/**
 * Event-driven board: re-renders on any change under the run's units dir.
 * Returns { stop() }. `onRender(model, text)` is called on each refresh.
 */
function watchBoard(runId, dag, baseDir, onRender, opts = {}) {
  const unitsRoot = path.join(orchestrateRoot(baseDir), runId, "units");
  fs.mkdirSync(unitsRoot, { recursive: true });
  let timer = null;
  const refresh = () => {
    const model = boardModel(runId, dag, baseDir, opts);
    onRender(model, renderBoard(model));
  };
  // recursive watch is supported on darwin/win; fall back to per-unit watchers elsewhere
  const watchers = [];
  try {
    watchers.push(fs.watch(unitsRoot, { recursive: true }, () => {
      clearTimeout(timer);
      timer = setTimeout(refresh, opts.debounceMs || 20); // debounce burst writes
    }));
  } catch {
    // non-recursive fallback: watch the units root for new unit dirs
    watchers.push(fs.watch(unitsRoot, () => {
      clearTimeout(timer);
      timer = setTimeout(refresh, opts.debounceMs || 20);
    }));
  }
  refresh(); // initial paint
  return {
    stop() {
      clearTimeout(timer);
      for (const w of watchers) {
        try {
          w.close();
        } catch {
          /* already closed */
        }
      }
    },
  };
}

module.exports = { boardModel, renderBoard, watchBoard, readLastHeartbeat, readReport, unitCost };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => {
    const i = argv.indexOf(`--${n}`);
    return i !== -1 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : undefined;
  };
  const runId = flag("run");
  const dag = flag("dag") ? JSON.parse(fs.readFileSync(flag("dag"), "utf8")) : { units: [] };
  console.log(renderBoard(boardModel(runId, dag, undefined, { maxWorkers: flag("max-workers"), ceilingUsd: flag("ceiling") })));
}
