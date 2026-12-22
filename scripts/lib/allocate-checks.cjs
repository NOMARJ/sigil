"use strict";

/**
 * allocate-checks.cjs — the catalog-verification checks behind `allocate.cjs
 * verify`: staleness, source/pricing confirmation, recorded provenance, models
 * in current use, and agent frontmatter pins. Lifted out verbatim when
 * allocate.cjs crossed the file-size ratchet's ceiling; the ratchet's remedy is
 * "split the file — never bump the limit". Re-exported from allocate.cjs
 * unchanged.
 */

const fs = require("node:fs");
const path = require("node:path");
const { finding } = require("./allocate-config.cjs");

const MS_PER_DAY = 24 * 60 * 60 * 1000;

function daysBetween(earlier, later) {
  return Math.floor((later.getTime() - earlier.getTime()) / MS_PER_DAY);
}

/** WARN for any catalog model whose verified_at is older than staleness_days relative to now. */
function checkStaleness(models, nowISO, stalenessDays) {
  const out = [];
  const now = new Date(nowISO);
  for (const [alias, m] of Object.entries(models || {})) {
    if (!m || typeof m.verified_at !== "string") continue;
    const verifiedAt = new Date(m.verified_at);
    if (Number.isNaN(verifiedAt.getTime())) continue;
    const age = daysBetween(verifiedAt, now);
    if (age > stalenessDays) {
      out.push(
        finding("WARN", "STALE_ENTRY", alias, `Model "${alias}" verified_at (${m.verified_at}) is ${age} days old (> ${stalenessDays}).`),
      );
    }
  }
  return out;
}

/** Accepts an array of {model_id, ...pricing} or an object keyed by model_id. Returns Map<model_id, pricing>. */
function normalizeSource(sourceRaw) {
  const map = new Map();
  if (Array.isArray(sourceRaw)) {
    for (const item of sourceRaw) {
      if (item && typeof item === "object" && item.model_id) map.set(item.model_id, item);
    }
  } else if (sourceRaw && typeof sourceRaw === "object") {
    for (const [key, val] of Object.entries(sourceRaw)) {
      if (val && typeof val === "object") map.set(val.model_id || key, val);
    }
  }
  return map;
}

/**
 * CRITICAL when a catalog model_id is absent from the source; WARN when the source
 * carries pricing that disagrees with the catalog. Returns { findings, confirmed } where
 * `confirmed` is the set of aliases the source verifies (id present, no price drift).
 */
function checkSourceVerification(models, sourceMap) {
  const out = [];
  const confirmed = new Set();
  for (const [alias, m] of Object.entries(models || {})) {
    if (!m || !m.model_id) continue;
    const src = sourceMap.get(m.model_id);
    if (!src) {
      out.push(finding("CRITICAL", "UNKNOWN_MODEL_ID", alias, `Model "${alias}" model_id "${m.model_id}" was not found in the verification source.`));
      continue;
    }
    const inputDrift = typeof src.input_per_mtok === "number" && src.input_per_mtok !== m.input_per_mtok;
    const outputDrift = typeof src.output_per_mtok === "number" && src.output_per_mtok !== m.output_per_mtok;
    if (inputDrift || outputDrift) {
      out.push(
        finding(
          "WARN",
          "PRICE_DRIFT",
          alias,
          `Model "${alias}" pricing drift: catalog ${m.input_per_mtok}/${m.output_per_mtok}, source ${src.input_per_mtok}/${src.output_per_mtok} ($ per MTok in/out).`,
        ),
      );
      continue;
    }
    confirmed.add(alias);
  }
  return { findings: out, confirmed };
}

/** Read the `model:` value out of a file's YAML frontmatter (first ~20 lines). Null if absent. */
function extractFrontmatterModel(fileText) {
  const lines = String(fileText || "").split(/\r?\n/).slice(0, 20);
  if (lines[0] !== "---") return null;
  for (let i = 1; i < lines.length; i += 1) {
    if (lines[i] === "---") break;
    const m = lines[i].match(/^model:\s*(.+?)\s*$/);
    if (m) return m[1].trim();
  }
  return null;
}

/** CRITICAL for any agent .md frontmatter `model:` pin that is not a catalog alias, "inherit", or an active model_id. */
function checkAgentPins(agentsDir, models) {
  const out = [];
  let files;
  try {
    files = fs.readdirSync(agentsDir).filter((f) => f.endsWith(".md"));
  } catch {
    return out;
  }

  const aliases = new Set(Object.keys(models || {}));
  const activeModelIds = new Set(
    Object.values(models || {})
      .filter((m) => m && m.status === "active")
      .map((m) => m.model_id),
  );

  for (const file of files) {
    const filePath = path.join(agentsDir, file);
    const text = fs.readFileSync(filePath, "utf8");
    const pin = extractFrontmatterModel(text);
    if (!pin || pin === "inherit" || aliases.has(pin) || activeModelIds.has(pin)) continue;
    out.push(finding("CRITICAL", "UNKNOWN_PIN", filePath, `Agent pin "${pin}" is not a catalog alias, "inherit", or an active catalog model_id.`));
  }
  return out;
}

/**
 * INFO per model that records no `source.ref` provenance. Replaces the single
 * global NO_SOURCE: "the catalog was not verified this run" is a per-entry fact,
 * so a sourced entry and an unsourced one must not be reported identically.
 */
function checkRecordedSources(models) {
  const out = [];
  for (const [alias, m] of Object.entries(models || {})) {
    if (!m || typeof m !== "object") continue;
    const ref = m.source && typeof m.source.ref === "string" ? m.source.ref.trim() : "";
    if (ref) continue;
    out.push(
      finding(
        "INFO",
        "NO_SOURCE",
        alias,
        `Model "${alias}" (${m.model_id || "no model_id"}) records no source.ref; its model_id/pricing are unverified. Never marking a model verified without a source.`,
      ),
    );
  }
  return out;
}

/**
 * Read the declared in-use model ids. Accepts bare strings or `{model_id}` objects
 * so a declaration can carry its own provenance alongside the id.
 */
function normalizeCurrentModels(raw) {
  const out = [];
  for (const item of Array.isArray(raw) ? raw : []) {
    if (typeof item === "string" && item.trim()) out.push({ model_id: item.trim(), declared: null });
    else if (item && typeof item === "object" && typeof item.model_id === "string" && item.model_id.trim()) {
      out.push({ model_id: item.model_id.trim(), declared: item });
    }
  }
  return out;
}

/**
 * CRITICAL for any model in current use that no *active* catalog entry covers.
 * The inverse of checkSourceVerification: that walks catalog → source and cannot
 * see a model the catalog omits entirely, which is how a model in active use
 * stayed invisible to `verify` (G-02 / PRF-1).
 */
function checkCurrentModels(models, currentModels) {
  const out = [];
  const activeIds = new Set(
    Object.values(models || {})
      .filter((m) => m && m.status === "active" && m.model_id)
      .map((m) => m.model_id),
  );
  const knownIds = new Set(Object.values(models || {}).filter((m) => m && m.model_id).map((m) => m.model_id));

  for (const { model_id: id } of currentModels || []) {
    if (activeIds.has(id)) continue;
    const reason = knownIds.has(id)
      ? `is in the catalog but not "active"`
      : `has no catalog entry`;
    out.push(
      finding(
        "CRITICAL",
        "MISSING_CURRENT_MODEL",
        id,
        `Model "${id}" is declared in current use but ${reason}. A model executing governed work must be an active catalog entry.`,
      ),
    );
  }
  return out;
}

module.exports = {
  daysBetween,
  checkStaleness,
  normalizeSource,
  checkSourceVerification,
  extractFrontmatterModel,
  checkAgentPins,
  checkRecordedSources,
  normalizeCurrentModels,
  checkCurrentModels,
};
