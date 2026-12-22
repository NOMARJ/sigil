"use strict";

/**
 * allocate-config.cjs — the config-validation surface of allocate.cjs: the model
 * catalog, rubric, category-override and routing-limitation checks behind
 * `config-check`. Lifted out verbatim when allocate.cjs crossed the file-size
 * ratchet's ceiling; the ratchet's remedy is "split the file — never bump the
 * limit". Re-exported from allocate.cjs unchanged.
 */

const KNOWN_STATUS = new Set(["active", "candidate", "stale"]);
const KNOWN_OVERRIDE_K = new Set(["elevated", "routine"]);
const REQUIRED_MODEL_ALIASES = ["haiku", "sonnet", "opus", "fable"];
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function finding(severity, code, ref, message) {
  return { severity, code, ref, message };
}

function validateModels(models) {
  const out = [];
  if (!models || typeof models !== "object") {
    out.push(finding("CRITICAL", "MODELS_INVALID", "models", "models is not an object."));
    return out;
  }

  for (const alias of REQUIRED_MODEL_ALIASES) {
    if (!models[alias]) {
      out.push(finding("CRITICAL", "MISSING_MODEL", alias, `Model alias "${alias}" is missing from catalog.`));
    }
  }

  const tierOwners = new Map();
  for (const [alias, m] of Object.entries(models)) {
    if (!m || typeof m !== "object") {
      out.push(finding("CRITICAL", "MODEL_INVALID", alias, "Model entry is not an object."));
      continue;
    }
    if (typeof m.tier !== "number") {
      out.push(finding("CRITICAL", "TIER_INVALID", alias, "tier must be numeric."));
    } else {
      const owners = tierOwners.get(m.tier) || [];
      owners.push(alias);
      tierOwners.set(m.tier, owners);
    }
    if (typeof m.input_per_mtok !== "number" || typeof m.output_per_mtok !== "number") {
      out.push(finding("CRITICAL", "PRICING_INVALID", alias, "input_per_mtok/output_per_mtok must be numeric."));
    }
    if (typeof m.verified_at !== "string" || !ISO_DATE_RE.test(m.verified_at)) {
      out.push(finding("CRITICAL", "VERIFIED_AT_INVALID", alias, "verified_at must be an ISO date string (YYYY-MM-DD)."));
    }
    if (!KNOWN_STATUS.has(m.status)) {
      out.push(finding("CRITICAL", "STATUS_INVALID", alias, `status "${m.status}" is not one of active|candidate|stale.`));
    }
    if (m.limitations != null && (!Array.isArray(m.limitations) || m.limitations.some((x) => typeof x !== "string" || x.trim() === ""))) {
      out.push(finding("CRITICAL", "LIMITATIONS_INVALID", alias, "limitations, when present, must be an array of non-empty strings."));
    }
  }

  for (const [tier, aliases] of tierOwners) {
    if (aliases.length > 1) {
      out.push(finding("CRITICAL", "DUP_TIER", String(tier), `Tier ${tier} is used by multiple models: ${aliases.join(", ")}.`));
    }
  }

  return out;
}

function validateRubric(rubric, knownAliases) {
  const out = [];
  if (!rubric || typeof rubric !== "object") {
    out.push(finding("CRITICAL", "RUBRIC_INVALID", "rubric", "rubric is not an object."));
    return out;
  }

  if (!rubric.axes || typeof rubric.axes !== "object") {
    out.push(finding("CRITICAL", "AXES_MISSING", "rubric.axes", "rubric.axes is missing."));
  }

  if (!Array.isArray(rubric.routing)) {
    out.push(finding("CRITICAL", "ROUTING_MISSING", "rubric.routing", "rubric.routing must be an array."));
  } else {
    rubric.routing.forEach((rule, i) => {
      const ref = `rubric.routing[${i}]`;
      if (!rule || typeof rule !== "object" || !rule.when || typeof rule.when !== "object") {
        out.push(finding("CRITICAL", "RULE_INVALID", ref, "routing rule missing `when`."));
        return;
      }
      if (!rule.model || !knownAliases.has(rule.model)) {
        out.push(finding("CRITICAL", "UNKNOWN_ALIAS", ref, `routing rule references unknown model alias "${rule.model}".`));
      }
    });
  }

  const thresholds = rubric.thresholds;
  if (!thresholds || typeof thresholds !== "object") {
    out.push(finding("CRITICAL", "THRESHOLDS_MISSING", "rubric.thresholds", "rubric.thresholds is missing."));
  } else {
    for (const key of ["promotion_min_successes", "staleness_days", "max_same_tier_attempts"]) {
      if (typeof thresholds[key] !== "number") {
        out.push(finding("CRITICAL", "THRESHOLD_INVALID", key, `rubric.thresholds.${key} must be numeric.`));
      }
    }
  }

  if (!rubric.default || typeof rubric.default !== "object") {
    out.push(finding("CRITICAL", "DEFAULT_MISSING", "rubric.default", "rubric.default is missing."));
  } else if (!knownAliases.has(rubric.default.model)) {
    out.push(finding("CRITICAL", "UNKNOWN_ALIAS", "rubric.default", `rubric.default references unknown model alias "${rubric.default.model}".`));
  }

  return out;
}

function validateCategoryOverrides(overrides) {
  const out = [];
  if (!overrides || typeof overrides !== "object") {
    out.push(finding("CRITICAL", "OVERRIDES_INVALID", "category_overrides", "category_overrides is not an object."));
    return out;
  }

  for (const [name, cat] of Object.entries(overrides)) {
    if (!cat || typeof cat !== "object") {
      out.push(finding("CRITICAL", "CATEGORY_INVALID", name, "category entry is not an object."));
      continue;
    }
    if (!Array.isArray(cat.match) || cat.match.length === 0) {
      out.push(finding("CRITICAL", "EMPTY_MATCH", name, "category_overrides.match must be a non-empty array."));
    }
    if (!KNOWN_OVERRIDE_K.has(cat.k)) {
      out.push(finding("CRITICAL", "BAD_K", name, `k value "${cat.k}" is not one of elevated|routine.`));
    }
  }

  return out;
}

const EFFORT_LIMITATION_RE = /\beffort\b/i;

/**
 * Content check: every effort tier the routing table can emit must be one the
 * target model's catalog entry declares it accepts (`effort_tiers`, the
 * machine-readable form of its `limitations` prose). A model whose prose
 * constrains effort but declares no `effort_tiers` array fails loudly rather
 * than being skipped, so a future prose-only limitation cannot pass silently.
 */
function checkRoutingLimitations(config) {
  const out = [];
  const models = config && typeof config.models === "object" && config.models ? config.models : {};
  const declaredTiers = new Map();

  for (const [alias, m] of Object.entries(models)) {
    if (!m || typeof m !== "object") continue;
    const tiers = m.effort_tiers;
    const parseable = Array.isArray(tiers) && tiers.every((t) => typeof t === "string" && t.trim() !== "");
    if (parseable) declaredTiers.set(alias, tiers);
    else if (tiers !== undefined) {
      out.push(finding("CRITICAL", "EFFORT_TIERS_INVALID", alias, "effort_tiers, when present, must be an array of non-empty strings."));
    }
    if (parseable) continue;
    const prose = (Array.isArray(m.limitations) ? m.limitations : []).find(
      (l) => typeof l === "string" && EFFORT_LIMITATION_RE.test(l),
    );
    if (prose) {
      out.push(
        finding(
          "CRITICAL",
          "LIMITATION_UNPARSEABLE",
          alias,
          `limitation "${prose}" constrains effort, but "${alias}" declares no machine-readable effort_tiers array — the gate cannot compare it against the routing table.`,
        ),
      );
    }
  }

  const rubric = config && typeof config.rubric === "object" && config.rubric ? config.rubric : {};
  const emitters = [];
  if (Array.isArray(rubric.routing)) rubric.routing.forEach((rule, i) => emitters.push([`rubric.routing[${i}]`, rule]));
  if (rubric.default && typeof rubric.default === "object") emitters.push(["rubric.default", rubric.default]);

  for (const [ref, rule] of emitters) {
    if (!rule || typeof rule !== "object" || rule.effort == null) continue;
    const tiers = declaredTiers.get(rule.model);
    if (!tiers) continue;
    if (!tiers.includes(rule.effort)) {
      out.push(
        finding(
          "CRITICAL",
          "ROUTING_LIMITATION_CONFLICT",
          ref,
          `routing emits ${rule.model}/${rule.effort}, but the "${rule.model}" catalog entry accepts effort tiers [${tiers.join(", ") || "none"}].`,
        ),
      );
    }
  }

  return out;
}

/** Validate a parsed model-allocation.json object. Returns a findings array. */
function validateConfig(config) {
  if (!config || typeof config !== "object") {
    return [finding("CRITICAL", "CONFIG_INVALID", "config", "config is not a JSON object.")];
  }

  const modelFindings = validateModels(config.models);
  const knownAliases = new Set(
    config.models && typeof config.models === "object" ? Object.keys(config.models) : [],
  );
  const rubricFindings = validateRubric(config.rubric, knownAliases);
  const overrideFindings = validateCategoryOverrides(config.category_overrides);

  const limitationFindings = checkRoutingLimitations(config);

  return [...modelFindings, ...rubricFindings, ...overrideFindings, ...limitationFindings];
}

module.exports = {
  finding,
  validateModels,
  validateRubric,
  validateCategoryOverrides,
  checkRoutingLimitations,
  validateConfig,
};
