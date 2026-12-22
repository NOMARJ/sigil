#!/usr/bin/env node
/**
 * Wave owner decomposition gate (F-058 / US-005).
 *
 * Before any child spawns, the owner must approve the goal-acceptance spec + the
 * DAG. The autonomy grant authorises EXECUTION, not the plan — so this gate
 * fires even under --high-agency. Approval is bound to a hash of the DAG's
 * structure; if the DAG changes after approval, the hash mismatches and fan-out
 * must refuse until re-approval.
 *
 * Library:  computeDagHash(dag) → sha256 hex
 *           renderDag(dag) → string (owner-facing summary)
 *           recordApproval({ runId, dag, approver }, opts) → { dagHash, path }
 *           isApproved(runId, dag, opts) → boolean
 *           requireApproval(runId, dag, opts) → void (throws if not approved)
 * CLI:      node wave-gate.cjs render <dag.json>
 *           node wave-gate.cjs approve --run <id> --dag <dag.json> --approver <name>
 */
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

function approvalsPathFor(runId, baseDir) {
  const root = baseDir || path.join(process.cwd(), ".nomark", "orchestrate");
  return path.join(root, runId, "approvals.jsonl");
}

/** Canonical, order-insensitive structure hash. Excludes created_at/title. */
function computeDagHash(dag) {
  const canonical = {
    units: (dag.units || [])
      .map((u) => ({
        unit_id: u.unit_id,
        type: u.type,
        depends_on: [...(u.depends_on || [])].sort(),
        claimed_paths: [...(u.claimed_paths || [])].sort(),
      }))
      .sort((a, b) => a.unit_id.localeCompare(b.unit_id)),
    waves: (dag.waves || []).map((w) => [...w].sort()),
  };
  return crypto.createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

function renderDag(dag) {
  const lines = [`DAG for run ${dag.run_id || "?"} — ${(dag.units || []).length} units, ${(dag.waves || []).length} waves`];
  const byId = new Map((dag.units || []).map((u) => [u.unit_id, u]));
  (dag.waves || []).forEach((wave, i) => {
    lines.push(`  wave ${i} (parallel):`);
    for (const id of wave) {
      const u = byId.get(id) || {};
      const deps = (u.depends_on || []).length ? ` after [${u.depends_on.join(", ")}]` : "";
      const paths = (u.claimed_paths || []).join(", ");
      lines.push(`    - ${id} [${u.type || "?"}]${deps} → ${paths}`);
    }
  });
  lines.push(`  dag_hash: ${computeDagHash(dag)}`);
  return lines.join("\n");
}

function recordApproval({ runId, dag, approver }, opts = {}) {
  if (!runId) throw new Error("runId is required");
  if (!approver) throw new Error("approver is required");
  const dagHash = computeDagHash(dag);
  const outPath = approvalsPathFor(runId, opts.baseDir);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const record = { ts: new Date().toISOString(), kind: "decomposition", dag_hash: dagHash, approver };
  fs.appendFileSync(outPath, JSON.stringify(record) + "\n");
  return { dagHash, path: outPath };
}

function isApproved(runId, dag, opts = {}) {
  const p = approvalsPathFor(runId, opts.baseDir);
  if (!fs.existsSync(p)) return false;
  const wanted = computeDagHash(dag);
  for (const line of fs.readFileSync(p, "utf8").split("\n").filter(Boolean)) {
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      continue; // forward-compat: skip unrecognised
    }
    if (rec.kind === "decomposition" && rec.dag_hash === wanted) return true;
  }
  return false;
}

function requireApproval(runId, dag, opts = {}) {
  if (!isApproved(runId, dag, opts)) {
    throw new Error(
      `decomposition not approved for run ${runId} (DAG hash ${computeDagHash(dag).slice(0, 12)}…). ` +
        `Owner must approve the current DAG before fan-out — even under --high-agency.`
    );
  }
}

module.exports = { computeDagHash, renderDag, recordApproval, isApproved, requireApproval, approvalsPathFor };

if (require.main === module) {
  const [cmd, ...rest] = process.argv.slice(2);
  const flag = (n) => {
    const i = rest.indexOf(`--${n}`);
    return i !== -1 && rest[i + 1] && !rest[i + 1].startsWith("--") ? rest[i + 1] : undefined;
  };
  try {
    if (cmd === "render" && rest[0]) {
      console.log(renderDag(JSON.parse(fs.readFileSync(rest[0], "utf8"))));
    } else if (cmd === "approve") {
      const dag = JSON.parse(fs.readFileSync(flag("dag"), "utf8"));
      const res = recordApproval({ runId: flag("run") || dag.run_id, dag, approver: flag("approver") || "owner" });
      console.log(JSON.stringify({ ok: true, ...res }));
    } else {
      console.error("usage: wave-gate.cjs <render <dag.json> | approve --run <id> --dag <dag.json> --approver <name>>");
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
