#!/usr/bin/env node
/**
 * Authorization Manifest Manager.
 *
 * Creates, validates, and queries scoped delegation manifests at
 * .nomark/authorizations/. Workers cite a manifest in evidence + commit
 * metadata to provide auditable provenance for "owner authorized X" claims.
 *
 * Reuses the freeform owner-signature primitive from
 * .nomark/config/owner-signature.json (introduced by CHARTER Article XII.3). The
 * `approval` field on each manifest matches that file's `freeform.pattern`.
 *
 * Public API:
 *   create(input, opts) -> { ok: bool, manifest?, path?, errors? }
 *   validate(manifest, opts) -> { ok: bool, errors? }
 *   verify(manifestPath, opts) -> { ok: bool, manifest?, errors? }
 *   list(opts) -> { active: manifest[], expired: manifest[], revoked: manifest[] }
 *   cite(manifestId, citation, opts) -> { ok: bool, errors? }
 *   revoke(manifestId, reason, opts) -> { ok: bool, errors? }
 *
 * Audit trail: .nomark/audit/authorizations.jsonl (append-only).
 */
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { fail } = require("./lib/cli-error.cjs");
const { appendOrUnknown, writeOrUnknown, resultOf, exitOnUnknown } = require("./lib/durable-write.cjs");

const DEFAULTS = {
  manifestDir: ".nomark/authorizations",
  auditLog: ".nomark/audit/authorizations.jsonl",
  signatureConfig: ".nomark/config/owner-signature.json",
  schemaPath: ".nomark/authorizations/schema.json",
};

// ---- approval-pattern validation (mirrors high-agency-grant.cjs) ----

function loadApprovalPattern(opts) {
  const cfgPath = (opts && opts.signatureConfig) || DEFAULTS.signatureConfig;
  if (!fs.existsSync(cfgPath)) {
    return /^approved: .+ — owner @ \d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?(\.[0-9]+)?Z?$/;
  }
  const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
  if (cfg.format !== "freeform" || !cfg.freeform || !cfg.freeform.pattern) {
    throw new Error(`unsupported signature config format: ${cfg.format}`);
  }
  return new RegExp(cfg.freeform.pattern);
}

// ---- core validation ----

function validate(manifest, opts) {
  const errors = [];
  if (!manifest || typeof manifest !== "object") {
    return { ok: false, errors: ["manifest must be an object"] };
  }
  const required = ["id", "created_at", "expires_at", "owner", "scope", "source", "approval"];
  for (const k of required) {
    if (!(k in manifest)) errors.push(`missing required field: ${k}`);
  }
  if (errors.length) return { ok: false, errors };

  if (!/^auth-\d{4}-\d{2}-\d{2}-[a-z0-9-]+$/.test(manifest.id)) {
    errors.push(`id must match auth-YYYY-MM-DD-{slug}: ${manifest.id}`);
  }
  if ("parent_id" in manifest) {
    if (typeof manifest.parent_id !== "string" || !/^auth-\d{4}-\d{2}-\d{2}-[a-z0-9-]+$/.test(manifest.parent_id)) {
      errors.push(`parent_id must match auth-YYYY-MM-DD-{slug}: ${manifest.parent_id}`);
    } else if (manifest.parent_id === manifest.id) {
      errors.push("parent_id must not reference the manifest itself");
    }
  }
  if (isNaN(Date.parse(manifest.created_at))) errors.push("created_at not a valid date-time");
  if (isNaN(Date.parse(manifest.expires_at))) errors.push("expires_at not a valid date-time");
  if (Date.parse(manifest.expires_at) <= Date.parse(manifest.created_at)) {
    errors.push("expires_at must be after created_at");
  }
  if (!manifest.owner || typeof manifest.owner !== "string") errors.push("owner must be a non-empty string");

  const s = manifest.scope;
  if (!s || typeof s !== "object") errors.push("scope must be an object");
  else {
    if (!s.description) errors.push("scope.description required");
    if (!Array.isArray(s.operations) || s.operations.length < 1) errors.push("scope.operations must be non-empty array");
    if (s.features && !Array.isArray(s.features)) errors.push("scope.features must be array");
    if ("cost_ceiling_usd" in s && (typeof s.cost_ceiling_usd !== "number" || s.cost_ceiling_usd < 0)) {
      errors.push("scope.cost_ceiling_usd must be non-negative number");
    }
  }

  const src = manifest.source;
  if (!src || typeof src !== "object") errors.push("source must be an object");
  else if (!src.owner_quote || typeof src.owner_quote !== "string") {
    errors.push("source.owner_quote required (verbatim authorizing text)");
  }

  const approvalPattern = loadApprovalPattern(opts);
  if (manifest.approval === undefined) errors.push("approval required (owner-signature string)");
  else if (!approvalPattern.test(manifest.approval)) {
    errors.push(`approval does not match owner-signature pattern: ${manifest.approval}`);
  }

  if (manifest.revoked) {
    if (!manifest.revoked.at || !manifest.revoked.reason) {
      errors.push("revoked entries require both `at` and `reason`");
    }
  }

  return errors.length ? { ok: false, errors } : { ok: true };
}

// ---- delegation chains (scope-narrowing invariant) ----
// Authority narrows or stays equal at every hop — it can never escalate.
// A child's operations/features must be subsets of its parent's, its ceilings
// must not exceed the parent's, and it must not outlive the parent.

function narrowingErrors(child, parent) {
  const errors = [];
  const pOps = new Set(parent.scope.operations);
  for (const op of child.scope.operations) {
    if (!pOps.has(op)) errors.push(`scope escalation: operation "${op}" not granted by parent ${parent.id}`);
  }
  if (Array.isArray(parent.scope.features)) {
    if (!Array.isArray(child.scope.features)) {
      errors.push(`scope escalation: parent ${parent.id} restricts features but child declares none`);
    } else {
      const pFeats = new Set(parent.scope.features);
      for (const f of child.scope.features) {
        if (!pFeats.has(f)) errors.push(`scope escalation: feature "${f}" not granted by parent ${parent.id}`);
      }
    }
  }
  if (typeof parent.scope.cost_ceiling_usd === "number") {
    if (typeof child.scope.cost_ceiling_usd !== "number" || child.scope.cost_ceiling_usd > parent.scope.cost_ceiling_usd) {
      errors.push(`scope escalation: cost_ceiling_usd exceeds parent ${parent.id} ceiling (${parent.scope.cost_ceiling_usd})`);
    }
  }
  if (typeof parent.scope.max_workers === "number") {
    if (typeof child.scope.max_workers !== "number" || child.scope.max_workers > parent.scope.max_workers) {
      errors.push(`scope escalation: max_workers exceeds parent ${parent.id} limit (${parent.scope.max_workers})`);
    }
  }
  if (Date.parse(child.expires_at) > Date.parse(parent.expires_at)) {
    errors.push(`scope escalation: expires_at outlives parent ${parent.id} (${parent.expires_at})`);
  }
  return errors;
}

function verifyChain(manifest, opts) {
  opts = opts || {};
  const dir = opts.manifestDir || DEFAULTS.manifestDir;
  const now = opts.now || new Date().toISOString();
  const seen = new Set([manifest.id]);
  let child = manifest;
  while (child.parent_id) {
    if (seen.has(child.parent_id)) {
      return { ok: false, errors: [`delegation cycle detected at ${child.parent_id}`] };
    }
    const parentPath = path.join(dir, `${child.parent_id}.json`);
    if (!fs.existsSync(parentPath)) {
      return { ok: false, errors: [`parent manifest not found: ${child.parent_id}`] };
    }
    let parent;
    try {
      parent = JSON.parse(fs.readFileSync(parentPath, "utf8"));
    } catch (e) {
      return { ok: false, errors: [`parent ${child.parent_id} invalid JSON: ${e.message}`] };
    }
    const v = validate(parent, opts);
    if (!v.ok) {
      return { ok: false, errors: v.errors.map((e) => `parent ${child.parent_id}: ${e}`) };
    }
    if (parent.revoked) {
      return { ok: false, errors: [`parent ${parent.id} revoked: ${parent.revoked.reason}`] };
    }
    if (Date.parse(now) >= Date.parse(parent.expires_at)) {
      return { ok: false, errors: [`parent ${parent.id} expired at ${parent.expires_at}`] };
    }
    const narrowing = narrowingErrors(child, parent);
    if (narrowing.length) return { ok: false, errors: narrowing };
    seen.add(parent.id);
    child = parent;
  }
  return { ok: true };
}

// ---- lifecycle ----

function create(input, opts) {
  opts = opts || {};
  const now = new Date();
  const dateSlug = now.toISOString().slice(0, 10);
  const slug = (input.slug || "wave").toLowerCase().replace(/[^a-z0-9-]/g, "-");
  const id = input.id || `auth-${dateSlug}-${slug}`;
  const expiresAt = input.expires_at || new Date(now.getTime() + 24 * 3600 * 1000).toISOString();

  const manifest = {
    id,
    ...(input.parent_id ? { parent_id: input.parent_id } : {}),
    created_at: input.created_at || now.toISOString(),
    expires_at: expiresAt,
    owner: input.owner,
    scope: {
      description: input.scope.description,
      ...(input.scope.features ? { features: input.scope.features } : {}),
      operations: input.scope.operations,
      ...(typeof input.scope.cost_ceiling_usd === "number" ? { cost_ceiling_usd: input.scope.cost_ceiling_usd } : {}),
      ...(typeof input.scope.max_workers === "number" ? { max_workers: input.scope.max_workers } : {}),
    },
    source: {
      owner_quote: input.source.owner_quote,
      ...(input.source.session_id ? { session_id: input.source.session_id } : {}),
      ...(input.source.parent_message_hash ? { parent_message_hash: input.source.parent_message_hash } : {}),
    },
    approval: input.approval,
  };

  const v = validate(manifest, opts);
  if (!v.ok) return { ok: false, errors: v.errors };
  if (manifest.parent_id) {
    const chain = verifyChain(manifest, opts);
    if (!chain.ok) return { ok: false, errors: chain.errors };
  }

  const dir = opts.manifestDir || DEFAULTS.manifestDir;
  const filePath = path.join(dir, `${id}.json`);
  if (fs.existsSync(filePath) && !opts.overwrite) {
    return { ok: false, errors: [`manifest already exists: ${filePath}`] };
  }
  fs.mkdirSync(dir, { recursive: true });
  const wrote = resultOf(() => writeOrUnknown(filePath, JSON.stringify(manifest, null, 2) + "\n"));
  if (!wrote.ok) return wrote;
  const audited = resultOf(() =>
    appendAudit({ ts: now.toISOString(), manifest_id: id, action: "created", owner: manifest.owner }, opts)
  );
  if (!audited.ok) {
    return {
      ok: false,
      deliveryUnknown: true,
      errors: [
        `${audited.errors[0]} — manifest ${filePath} WAS written, so its "created" audit record may be ` +
        `missing; reconcile the audit log against that file rather than re-running create`,
      ],
    };
  }
  return { ok: true, manifest, path: filePath };
}

function verify(manifestPath, opts) {
  if (!fs.existsSync(manifestPath)) return { ok: false, errors: [`not found: ${manifestPath}`] };
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  } catch (e) {
    return { ok: false, errors: [`invalid JSON: ${e.message}`] };
  }
  const v = validate(manifest, opts);
  if (!v.ok) return { ok: false, errors: v.errors };
  if (manifest.revoked) return { ok: false, errors: [`manifest revoked: ${manifest.revoked.reason}`], manifest };
  const now = (opts && opts.now) || new Date().toISOString();
  if (Date.parse(now) >= Date.parse(manifest.expires_at)) {
    return { ok: false, errors: [`manifest expired at ${manifest.expires_at}`], manifest };
  }
  if (manifest.parent_id) {
    const chain = verifyChain(manifest, opts);
    if (!chain.ok) return { ok: false, errors: chain.errors, manifest };
  }
  return { ok: true, manifest };
}

function list(opts) {
  opts = opts || {};
  const dir = opts.manifestDir || DEFAULTS.manifestDir;
  const now = opts.now || new Date().toISOString();
  const active = [], expired = [], revoked = [];
  if (!fs.existsSync(dir)) return { active, expired, revoked };
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith(".json") || f === "schema.json") continue;
    try {
      const m = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
      if (m.revoked) revoked.push(m);
      else if (Date.parse(now) >= Date.parse(m.expires_at)) expired.push(m);
      else active.push(m);
    } catch {
      // skip malformed
    }
  }
  return { active, expired, revoked };
}

function cite(manifestId, citation, opts) {
  opts = opts || {};
  if (!citation || !citation.worker_id || !citation.action) {
    return { ok: false, errors: ["citation requires {worker_id, action}"] };
  }
  const audited = resultOf(() => appendAudit({
    ts: new Date().toISOString(),
    manifest_id: manifestId,
    action: "cited",
    worker_id: citation.worker_id,
    worker_action: citation.action,
    ...(citation.cost_usd ? { cost_usd: citation.cost_usd } : {}),
  }, opts));
  if (!audited.ok) return audited;
  return { ok: true };
}

function revoke(manifestId, reason, opts) {
  opts = opts || {};
  const dir = opts.manifestDir || DEFAULTS.manifestDir;
  const filePath = path.join(dir, `${manifestId}.json`);
  if (!fs.existsSync(filePath)) return { ok: false, errors: [`manifest not found: ${manifestId}`] };
  const m = JSON.parse(fs.readFileSync(filePath, "utf8"));
  if (m.revoked) return { ok: false, errors: [`already revoked at ${m.revoked.at}`] };
  m.revoked = { at: new Date().toISOString(), reason };
  const wrote = resultOf(() => writeOrUnknown(filePath, JSON.stringify(m, null, 2) + "\n"));
  if (!wrote.ok) return wrote;
  const audited = resultOf(() =>
    appendAudit({ ts: m.revoked.at, manifest_id: manifestId, action: "revoked", reason }, opts)
  );
  if (!audited.ok) {
    return {
      ok: false,
      deliveryUnknown: true,
      errors: [
        `${audited.errors[0]} — manifest ${filePath} WAS marked revoked, so its "revoked" audit record ` +
        `may be missing; reconcile the audit log against that file rather than re-running revoke`,
      ],
    };
  }
  return { ok: true };
}

// ---- audit log ----

function appendAudit(entry, opts) {
  const logPath = (opts && opts.auditLog) || DEFAULTS.auditLog;
  fs.mkdirSync(path.dirname(logPath), { recursive: true });
  appendOrUnknown(logPath, JSON.stringify(entry) + "\n");
}

/**
 * Archive the live audit log and start a clean one.
 *
 * Archive, never delete: the current log is MOVED (rename, so the bytes are
 * never rewritten) to a dated sibling, and the fresh log opens with a record
 * naming that archive and its record count. The append-only property survives
 * because no history is destroyed — a clean ledger that pointed at nothing
 * would read as "no authorization ever happened", which is the failure this
 * record prevents. Refuses to clobber an existing archive.
 */
function rotate(opts) {
  const logPath = (opts && opts.auditLog) || DEFAULTS.auditLog;
  if (!fs.existsSync(logPath)) return { ok: false, errors: [`no audit log at ${logPath}`] };

  const stamp = (opts && opts.date) || new Date().toISOString().slice(0, 10);
  const archivePath = path.join(
    path.dirname(logPath),
    `${path.basename(logPath, ".jsonl")}-${stamp}.jsonl`
  );
  if (fs.existsSync(archivePath)) {
    return { ok: false, errors: [`archive already exists, refusing to overwrite: ${archivePath}`] };
  }

  const records = fs
    .readFileSync(logPath, "utf8")
    .split("\n")
    .filter((l) => l.trim()).length;

  // Three steps, and the gap between them is the whole hazard: once the rename
  // lands, the archive holds the ONLY copy of the history. A failure after that
  // point must name the archive, because the operator's recovery is to restore
  // from it — not to retry rotate, which would find no live log at all.
  fs.renameSync(logPath, archivePath);
  const stranded = (message) => ({
    ok: false,
    deliveryUnknown: true,
    errors: [
      `${message} — the live audit log was already archived to ${archivePath}, which now holds the ` +
      `only copy of all ${records} record(s); restore ${logPath} from that archive, do not re-run rotate`,
    ],
  });
  const reopened = resultOf(() => writeOrUnknown(logPath, ""));
  if (!reopened.ok) return stranded(reopened.errors[0]);
  const audited = resultOf(() =>
    appendAudit(
      {
        ts: new Date().toISOString(),
        action: "rotated",
        archived_to: path.basename(archivePath),
        records,
        reason: (opts && opts.reason) || null,
      },
      opts
    )
  );
  if (!audited.ok) return stranded(audited.errors[0]);
  return { ok: true, archivePath, records };
}

// ---- CLI ----

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      const k = argv[i].slice(2);
      out[k] = argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[++i] : true;
    }
  }
  return out;
}

// An authorization CLI fails two ways: the manifest is malformed (input), or it
// is well-formed and does not authorise (auth) — a rejected approval signature,
// a revocation, an expiry, a scope escalation. A mixed result is `input`: a
// manifest that is also malformed has not reached the authority question yet.
// Anchored to the validator's own message prefixes, so a path or argv value
// echoed later in the message cannot steer the category.
const AUTH_FAILURE = /^(?:approval does not match|scope escalation:|parent \S+ (?:revoked|expired)|manifest (?:revoked|expired))/;

function failureCategory(result) {
  const errors = Array.isArray(result.errors) ? result.errors : [];
  if (result.deliveryUnknown) return "delivery_unknown";
  return errors.length > 0 && errors.every((e) => AUTH_FAILURE.test(String(e))) ? "auth" : "input";
}

function failWith(verb, result) {
  const errors = Array.isArray(result.errors) && result.errors.length > 0 ? result.errors : ["unspecified failure"];
  if (result.deliveryUnknown) fail("delivery_unknown", `${verb} failed: ${errors.join("; ")}`);
  fail(failureCategory(result), `${verb} failed: ${errors.join("; ")}`);
}

function cli(argv) {
  const [cmd, ...rest] = argv;
  const args = parseArgs(rest);
  if (cmd === "create") {
    const ops = (args.operations || "").split(",").map(s => s.trim()).filter(Boolean);
    const feats = (args.features || "").split(",").map(s => s.trim()).filter(Boolean);
    const result = create({
      slug: args.slug,
      owner: args.owner,
      parent_id: args.parent,
      expires_at: args["expires-at"],
      scope: {
        description: args.description,
        features: feats.length ? feats : undefined,
        operations: ops,
        cost_ceiling_usd: args["cost-ceiling-usd"] ? Number(args["cost-ceiling-usd"]) : undefined,
        max_workers: args["max-workers"] ? Number(args["max-workers"]) : undefined,
      },
      source: {
        owner_quote: args["owner-quote"],
        session_id: args["session-id"],
      },
      approval: args.approval,
    });
    if (!result.ok) failWith("create", result);
    console.log("created:", result.path);
    return;
  }
  if (cmd === "verify") {
    const result = verify(args.path || args._ || rest[0]);
    if (!result.ok) failWith("verify", result);
    console.log("ok:", result.manifest.id);
    return;
  }
  if (cmd === "list") {
    const out = list();
    console.log(JSON.stringify({
      active: out.active.map(m => ({ id: m.id, expires_at: m.expires_at, description: m.scope.description })),
      expired: out.expired.map(m => m.id),
      revoked: out.revoked.map(m => m.id),
    }, null, 2));
    return;
  }
  if (cmd === "cite") {
    const result = cite(args.id, { worker_id: args.worker, action: args.action, cost_usd: args["cost-usd"] ? Number(args["cost-usd"]) : undefined });
    if (!result.ok) failWith("cite", result);
    console.log("cited");
    return;
  }
  if (cmd === "revoke") {
    const result = revoke(args.id, args.reason);
    if (!result.ok) failWith("revoke", result);
    console.log("revoked:", args.id);
    return;
  }
  if (cmd === "rotate") {
    const result = rotate({ auditLog: args.log, reason: args.reason === true ? null : args.reason });
    if (!result.ok) failWith("rotate", result);
    console.log(`rotated: ${result.records} record(s) archived to ${result.archivePath}`);
    return;
  }
  fail("input", "usage: authorize.cjs <create|verify|list|cite|revoke|rotate> [args]");
}

if (require.main === module) exitOnUnknown(() => cli(process.argv.slice(2)));

module.exports = { create, validate, verify, verifyChain, narrowingErrors, list, cite, revoke, rotate, loadApprovalPattern, failureCategory };
