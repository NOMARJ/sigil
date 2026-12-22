#!/usr/bin/env node
/**
 * Wave autonomy precondition (F-058 / US-006).
 *
 * Resolves how a /wave run is authorised to fan out:
 *   - attended : owner present, approves the spawn batch live at the US-005 gate.
 *                No manifest required; children still spawn bypassPermissions but
 *                the run is owner-supervised.
 *   - granted  : unattended. Requires a valid, owner-signed, unexpired
 *                authorize.cjs manifest (CHARTER Article XII). Per-unit budget is
 *                derived from cost_ceiling_usd / max_workers.
 *
 * Thin wrapper over scripts/authorize.cjs — does not fork its verification.
 *
 * Library:  resolveAuthorization({ mode, manifestPath, maxBudgetUsd }, opts) → result
 * CLI:      node wave-authorize.cjs --mode granted --authorize <manifest.json>
 *           node wave-authorize.cjs --mode attended [--max-budget-usd N]
 */
"use strict";

const authorize = require("./authorize.cjs");

const DEFAULT_PER_UNIT_BUDGET_USD = 10; // mirrors .nomark/config.json spawn --max-budget-usd

function perUnitBudget(ceiling, workers, fallback) {
  if (typeof ceiling === "number" && typeof workers === "number" && workers > 0) {
    return ceiling / workers;
  }
  return typeof fallback === "number" ? fallback : DEFAULT_PER_UNIT_BUDGET_USD;
}

function resolveAuthorization(input = {}, opts = {}) {
  const mode = input.mode || "attended";

  if (mode === "attended") {
    return {
      ok: true,
      mode: "attended",
      perUnitBudgetUsd: typeof input.maxBudgetUsd === "number" ? input.maxBudgetUsd : DEFAULT_PER_UNIT_BUDGET_USD,
      maxWorkers: null,
      costCeilingUsd: null,
    };
  }

  if (mode === "granted") {
    if (!input.manifestPath) {
      return { ok: false, mode: "granted", errors: ["granted mode requires an authorize.cjs manifest (--authorize <path>)"] };
    }
    const v = authorize.verify(input.manifestPath, opts);
    if (!v.ok) return { ok: false, mode: "granted", errors: v.errors, manifest: v.manifest };

    const ceiling = v.manifest.scope ? v.manifest.scope.cost_ceiling_usd : undefined;
    const workers = v.manifest.scope ? v.manifest.scope.max_workers : undefined;
    return {
      ok: true,
      mode: "granted",
      manifest: v.manifest,
      manifestPath: input.manifestPath,
      costCeilingUsd: typeof ceiling === "number" ? ceiling : null,
      maxWorkers: typeof workers === "number" ? workers : null,
      perUnitBudgetUsd: perUnitBudget(ceiling, workers, input.maxBudgetUsd),
    };
  }

  return { ok: false, mode, errors: [`unknown authorization mode: ${mode}`] };
}

module.exports = { resolveAuthorization, perUnitBudget, DEFAULT_PER_UNIT_BUDGET_USD };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const flag = (n) => {
    const i = argv.indexOf(`--${n}`);
    return i !== -1 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : undefined;
  };
  const res = resolveAuthorization({
    mode: flag("mode") || "attended",
    manifestPath: flag("authorize"),
    maxBudgetUsd: flag("max-budget-usd") !== undefined ? Number(flag("max-budget-usd")) : undefined,
  });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
}
