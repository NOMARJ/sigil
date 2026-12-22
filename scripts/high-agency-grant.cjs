#!/usr/bin/env node
/**
 * High-Agency Grant Manager (CHARTER Article XII.3).
 *
 * Validates, writes, and queries CHARTER Article XII.3 grants — the
 * audit-logged opt-in pathway for legitimate high-agency operation.
 *
 * Public API:
 *   validate(argv, opts) -> { ok: bool, grant?, errors? }
 *   write(grant, opts)   -> { ok: bool, errors? }
 *   active(toolName, ts, opts) -> grant | null
 *
 * Audit trail: .nomark/audit/high-agency-grants.jsonl (append-only).
 * Signing uses Ed25519. A managed launcher supplies NOMARK_OWNER_PUBLIC_KEY_PEM
 * for protected actions. See docs/reference/protected-action-approval.md.
 *
 * Routing limits (STORY-R22): a grant whose every scope entry is a route:
 * pattern may carry limits {providers, surfaces, orgs, daily_usd} (`--limits
 * '<json>'`). They are part of the signed clause (`&limits=<canonical JSON>`),
 * so validate(), write() and every revalidate() refuse a grant whose limits
 * differ from what the owner signed, including limits added or removed after
 * signing. Malformed limits are an input error, never dropped silently.
 */
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const { levelForScore, rankOf: levelRank } = require("./lib/authority.cjs");
const { fail } = require("./lib/cli-error.cjs");
const { unknownDelivery, appendOrUnknown, writeOrUnknown, resultOf, exitOnUnknown } = require("./lib/durable-write.cjs");

const MAX_EXPIRY_HOURS = 24;

const ED25519_PREFIX = "ed25519:v1:";
const ED25519_DOMAIN = "nomark:grant-auth:v1\0";
const ED25519_SIG_B64 = /^[A-Za-z0-9+/]{86}==$/;
const DEFAULT_KEY_PATH = ".nomark/private/owner-grant-key.pem";
const CONDITION_KEYS = ["command", "scope", "expiry"];
// STORY-R22: a routing grant may carry §7 limits. They ride in the signed clause as an optional
// fourth key, `&limits=<canonical JSON>`, so a limits field changed after signing fails the
// conditions check exactly like a changed scope. A grant with no limits signs the same three-key
// clause as before.
const LIMITS_KEY = "limits";
const LIMIT_LISTS = ["providers", "surfaces", "orgs"];
const LIMIT_KEYS = [...LIMIT_LISTS, "daily_usd"];
const LIMIT_VALUE = /^[a-z0-9][a-z0-9.-]{0,63}$/;

function projectDirFromOpts(opts) {
  return (opts && opts.projectDir) || process.env.CLAUDE_PROJECT_DIR || process.cwd();
}

function loadSignatureConfig(projectDir, opts) {
  const env = opts?.env || process.env;
  if (env.NOMARK_OWNER_PUBLIC_KEY_PEM || opts?.requirePinnedKey) {
    return { format: "ed25519", ed25519: { public_key: env.NOMARK_OWNER_PUBLIC_KEY_PEM } };
  }
  const p = path.resolve(projectDir, ".nomark/config/owner-signature.json");
  try {
    return JSON.parse(fs.readFileSync(p, "utf8")) || {};
  } catch {
    return {};
  }
}

// Strict canonical clause grammar: exactly `command=<c>&scope=<csv>&expiry=<iso>`
// in that key order. Any deviation — reordering, unknown or duplicate keys,
// whitespace, an embedded '=' — is ambiguous and rejects (NIP-OA §Conditions).
function parseConditions(conditions) {
  if (typeof conditions !== "string" || conditions === "") return null;
  if (/\s/.test(conditions)) return null;
  const parts = conditions.split("&");
  const keys = parts.length === CONDITION_KEYS.length + 1 ? [...CONDITION_KEYS, LIMITS_KEY] : CONDITION_KEYS;
  if (parts.length !== keys.length) return null;
  const out = {};
  for (let i = 0; i < parts.length; i++) {
    const eq = parts[i].indexOf("=");
    if (eq <= 0) return null;
    const key = parts[i].slice(0, eq);
    const value = parts[i].slice(eq + 1);
    if (key !== keys[i]) return null;
    if (value === "" || value.includes("=")) return null;
    out[key] = value;
  }
  return out;
}

// Limits arrive as an object or, from the CLI, a JSON string. Normalised form: only the keys
// given, each list sorted and de-duplicated. Malformed limits are an error, never ignored.
function normalizeLimits(raw) {
  let value = raw;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      return { ok: false, error: "limits is not JSON" };
    }
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return { ok: false, error: "limits must be an object" };
  const keys = Object.keys(value);
  if (keys.length === 0) return { ok: false, error: `limits must name at least one of ${LIMIT_KEYS.join(", ")}` };
  const unknown = keys.filter((k) => !LIMIT_KEYS.includes(k));
  if (unknown.length > 0) return { ok: false, error: `limits has unknown key(s) ${unknown.join(", ")}` };
  const out = {};
  for (const k of LIMIT_LISTS) {
    if (!Object.prototype.hasOwnProperty.call(value, k)) continue;
    const list = value[k];
    if (!Array.isArray(list) || list.length === 0 || !list.every((v) => typeof v === "string" && LIMIT_VALUE.test(v))) {
      return { ok: false, error: `limits.${k} must be a non-empty list of lower-case labels` };
    }
    out[k] = [...new Set(list)].sort();
  }
  if (Object.prototype.hasOwnProperty.call(value, "daily_usd")) {
    const usd = value.daily_usd;
    if (typeof usd !== "number" || !Number.isFinite(usd) || usd < 0) return { ok: false, error: "limits.daily_usd must be a non-negative number" };
    out.daily_usd = usd;
  }
  return { ok: true, limits: out };
}

const isRoutingScope = (list) => Array.isArray(list) && list.length > 0 && list.every((p) => typeof p === "string" && p.startsWith("route:"));

// Every error a limits field can carry on a grant or argv: malformed, or on a grant that is not
// routing-scoped (no other consumer reads limits, so on any other grant they would bind nothing).
function limitsError(limits, scope) {
  if (limits === undefined) return null;
  const norm = normalizeLimits(limits);
  if (!norm.ok) return norm.error;
  if (!isRoutingScope(parseScope(scope))) return "limits apply only to routing grants: every scope entry must be a route: pattern";
  return null;
}

function canonicalConditions(command, scope, expiry, limits) {
  const list = parseScope(scope);
  if (!command || !list || list.length === 0 || !expiry) return null;
  const wanted = { command: String(command), scope: list.join(","), expiry: String(expiry) };
  if (limits !== undefined) {
    const norm = normalizeLimits(limits);
    if (!norm.ok) return null;
    wanted[LIMITS_KEY] = canonicalJson(norm.limits);
  }
  const conditions = Object.entries(wanted).map(([k, v]) => `${k}=${v}`).join("&");
  // A value holding '&', '=' or whitespace would re-split into other fields (an expiry could
  // smuggle in a limits clause), so the clause must parse back to exactly the values given.
  const parsed = parseConditions(conditions);
  return parsed && canonicalJson(parsed) === canonicalJson(wanted) ? conditions : null;
}

// The signed limits clause must equal the canonical form of the limits on the grant or argv;
// limits on one side only is a mismatch. hasLimits is whether the grant/argv carries the field.
function limitsMismatch(fields, hasLimits, limits) {
  if (!hasLimits) {
    return fields.limits === undefined ? null : `signed limits "${fields.limits}" but the grant carries no limits`;
  }
  const norm = normalizeLimits(limits);
  const clause = norm.ok ? canonicalJson(norm.limits) : null;
  if (clause === null || fields.limits !== clause) {
    return `signed limits "${fields.limits === undefined ? "(none)" : fields.limits}" != grant limits ${clause === null ? "(malformed)" : `"${clause}"`}`;
  }
  return null;
}

function signedMessage(conditions) {
  return Buffer.from(ED25519_DOMAIN + conditions, "utf8");
}

function parseEd25519Approval(approval) {
  if (typeof approval !== "string" || !approval.startsWith(ED25519_PREFIX)) return null;
  const rest = approval.slice(ED25519_PREFIX.length);
  const cut = rest.lastIndexOf(":");
  if (cut <= 0) return null;
  return { conditions: rest.slice(0, cut), sig: rest.slice(cut + 1) };
}

function ownerPublicKey(cfg) {
  const pem = cfg && cfg.ed25519 && cfg.ed25519.public_key;
  if (typeof pem !== "string" || !pem.trim()) return null;
  let key;
  try {
    key = crypto.createPublicKey(pem);
  } catch {
    return null;
  }
  return key.asymmetricKeyType === "ed25519" ? key : null;
}

function verifyEd25519Approval(approval, cfg) {
  const key = ownerPublicKey(cfg);
  if (!key) return { ok: false, error: "no usable ed25519 owner public key in owner-signature.json" };
  const parts = parseEd25519Approval(approval);
  if (!parts) return { ok: false, error: `approval is not of the form "${ED25519_PREFIX}<conditions>:<sig_b64>"` };
  if (!ED25519_SIG_B64.test(parts.sig) || Buffer.from(parts.sig, "base64").toString("base64") !== parts.sig) return { ok: false, error: "signature is not base64-encoded 64 bytes" };
  const fields = parseConditions(parts.conditions);
  if (!fields) return { ok: false, error: `conditions clause is not canonical: "${parts.conditions}"` };
  const verified = crypto.verify(
    null,
    signedMessage(parts.conditions),
    key,
    Buffer.from(parts.sig, "base64")
  );
  if (!verified) return { ok: false, error: "owner signature does not verify over the conditions clause" };
  return { ok: true, conditions: parts.conditions, fields };
}

function conditionsMismatch(fields, argv) {
  const list = parseScope(argv.scope);
  const scopeCsv = list ? list.join(",") : "";
  if (fields.command !== String(argv.command)) {
    return `signed command "${fields.command}" != grant command "${argv.command}"`;
  }
  if (fields.scope !== scopeCsv) {
    return `signed scope "${fields.scope}" != grant scope "${scopeCsv}"`;
  }
  if (fields.expiry !== String(argv.expiry)) {
    return `signed expiry "${fields.expiry}" != grant expiry "${argv.expiry}"`;
  }
  return limitsMismatch(fields, argv.limits !== undefined, argv.limits);
}

// Same binding as conditionsMismatch, but against a built grant rather than
// raw argv. validate() re-serialises expiry through toISOString(), so a signed
// "…T16:00:00Z" legitimately becomes "…T16:00:00.000Z" on the grant: compare
// the instant, never the bytes, or every valid grant would fail to write.
function grantConditionsMismatch(fields, grant) {
  const list = parseScope(grant.scope);
  const scopeCsv = list ? list.join(",") : "";
  if (fields.command !== String(grant.command)) {
    return `signed command "${fields.command}" != grant command "${grant.command}"`;
  }
  if (fields.scope !== scopeCsv) {
    return `signed scope "${fields.scope}" != grant scope "${scopeCsv}"`;
  }
  const signedAt = new Date(fields.expiry).getTime();
  const grantAt = new Date(grant.expiry).getTime();
  if (Number.isNaN(signedAt) || Number.isNaN(grantAt) || signedAt !== grantAt) {
    return `signed expiry "${fields.expiry}" != grant expiry "${grant.expiry}"`;
  }
  return limitsMismatch(fields, Object.prototype.hasOwnProperty.call(grant, LIMITS_KEY), grant.limits);
}

function checkSignature(approval, cfg) {
  return cfg?.format === "ed25519" && verifyEd25519Approval(approval, cfg).ok;
}

function parseScope(scope) {
  if (Array.isArray(scope)) return scope.map(String);
  if (typeof scope === "string") {
    return scope.split(",").map(s => s.trim()).filter(Boolean);
  }
  return null;
}

function validate(argv, opts) {
  const errors = [];
  if (!argv || typeof argv !== "object") {
    return { ok: false, errors: ["argv must be an object"] };
  }
  const projectDir = projectDirFromOpts(opts);
  const sigCfg = loadSignatureConfig(projectDir, opts);

  const required = ["command", "reason", "approval", "scope", "expiry"];
  for (const k of required) {
    if (argv[k] === undefined || argv[k] === null || argv[k] === "") {
      errors.push(`missing required field: ${k}`);
    }
  }

  if (argv.command && !String(argv.command).startsWith("/")) {
    errors.push(`command must start with '/' — got "${argv.command}"`);
  }

  if (argv.approval && sigCfg.format === "ed25519") {
    const verified = verifyEd25519Approval(argv.approval, sigCfg);
    if (!verified.ok) {
      errors.push(
        `approval string does not match the configured signature format ` +
        `(format=ed25519): ${verified.error}`
      );
    } else {
      const mismatch = conditionsMismatch(verified.fields, argv);
      if (mismatch) {
        errors.push(`signed conditions mismatch: ${mismatch}`);
      }
    }
  } else if (argv.approval) {
    errors.push("approval string requires an Ed25519 owner public key and signature");
  }

  const scope = parseScope(argv.scope);
  if (!scope || scope.length === 0) {
    if (!errors.some(e => e.includes("scope"))) {
      errors.push("scope must be a non-empty list");
    }
  }

  const limitsProblem = limitsError(argv.limits, argv.scope);
  if (limitsProblem) errors.push(limitsProblem);

  let expiryDate;
  if (argv.expiry) {
    expiryDate = new Date(argv.expiry);
    if (Number.isNaN(expiryDate.getTime())) {
      errors.push(`expiry is not a valid ISO-8601 timestamp: "${argv.expiry}"`);
    } else {
      const now = Date.now();
      if (expiryDate.getTime() <= now) {
        errors.push(`expiry is in the past: ${expiryDate.toISOString()}`);
      } else if (expiryDate.getTime() - now > MAX_EXPIRY_HOURS * 60 * 60 * 1000) {
        errors.push(
          `expiry must be within ${MAX_EXPIRY_HOURS}h of now — got ` +
          `${expiryDate.toISOString()} (offset ${Math.round((expiryDate.getTime() - now) / 3600000)}h)`
        );
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const ts = new Date().toISOString();
  const grant = {
    ts,
    command: argv.command,
    feature: argv.feature || null,
    reason: argv.reason,
    approval: argv.approval,
    scope,
    ...(argv.limits === undefined ? {} : { limits: normalizeLimits(argv.limits).limits }),
    expiry: expiryDate.toISOString(),
    session_id: argv.session_id || process.env.CLAUDE_SESSION_ID || null,
    git_sha: argv.git_sha || null,
    id: approvalId(argv.approval),
  };
  return { ok: true, grant };
}

function write(grant, opts) {
  const errors = [];
  if (!grant || typeof grant !== "object") {
    return { ok: false, errors: ["grant must be an object"] };
  }
  const projectDir = projectDirFromOpts(opts);
  const sigCfg = loadSignatureConfig(projectDir, opts);

  // Re-verify on write — this is an independent defense against self-granted
  // entries smuggled past validate(), so it must re-establish everything
  // validate() establishes, not just that the signature is authentic. An
  // authentic signature over a narrow clause must not be able to carry a wider
  // grant into the ledger.
  if (sigCfg.format === "ed25519") {
    const verified = verifyEd25519Approval(grant.approval, sigCfg);
    if (!verified.ok) {
      errors.push(`approval string fails signature check on write: ${verified.error}`);
    } else {
      const mismatch = grantConditionsMismatch(verified.fields, grant);
      if (mismatch) {
        errors.push(`signed conditions mismatch on write: ${mismatch}`);
      }
    }
  } else {
    errors.push("approval string fails signature check on write");
  }
  if (!grant.command || !grant.reason || !grant.scope || !grant.expiry) {
    errors.push("grant is missing required fields");
  }
  if (Object.prototype.hasOwnProperty.call(grant, LIMITS_KEY)) {
    const limitsProblem = grant.limits === undefined ? "limits must be an object" : limitsError(grant.limits, grant.scope);
    if (limitsProblem) errors.push(limitsProblem);
  }
  // The expiry ceiling is a property of the grant, not of the call path that
  // produced it: enforcing it only in validate() lets a direct write() persist
  // an unbounded grant.
  if (grant.expiry) {
    const expiryDate = new Date(grant.expiry);
    if (Number.isNaN(expiryDate.getTime())) {
      errors.push(`expiry is not a valid ISO-8601 timestamp: "${grant.expiry}"`);
    } else if (expiryDate.getTime() <= Date.now()) {
      errors.push("expiry is in the past on write");
    } else if (expiryDate.getTime() - Date.now() > MAX_EXPIRY_HOURS * 60 * 60 * 1000) {
      errors.push(
        `expiry must be within ${MAX_EXPIRY_HOURS}h of now on write — got ${expiryDate.toISOString()}`
      );
    }
  }
  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const auditDir = path.resolve(projectDir, ".nomark/audit");
  fs.mkdirSync(auditDir, { recursive: true });
  const ledger = path.join(auditDir, "high-agency-grants.jsonl");
  const entry = {
    ...grant,
    id: approvalId(grant.approval),
    ts: grant.ts || new Date().toISOString(),
    // The autonomy level in force when the grant was issued. revalidate()
    // compares against it at the point of use, so a trust drop between
    // issuance and the side effect withdraws the grant. null records "no score
    // existed" — a missing baseline, which is not the same as an absent stamp.
    trust_at_issue: readTrustScoreFor(projectDir),
  };
  const appended = resultOf(() => appendOrUnknown(ledger, JSON.stringify(entry) + "\n"));
  if (!appended.ok) return appended;
  return { ok: true, id: entry.id };
}

function readLedger(projectDir) {
  const ledger = path.resolve(projectDir, ".nomark/audit/high-agency-grants.jsonl");
  let raw;
  try {
    raw = fs.readFileSync(ledger, "utf8");
  } catch {
    return [];
  }
  const out = [];
  for (const line of raw.split("\n")) {
    if (!line.trim()) continue;
    try {
      const record = JSON.parse(line);
      if (!record || typeof record !== "object" || Array.isArray(record)) throw new Error();
      out.push(record);
    } catch {
      throw new Error("unreadable grant ledger record");
    }
  }
  return out;
}

function globMatch(pattern, value) {
  if (pattern === "*") return true;
  if (pattern === value) return true;
  if (!pattern.includes("*")) return false;
  // very small glob: escape regex chars except '*', then '*' -> '.*'
  const re = new RegExp(
    "^" +
    pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") +
    "$"
  );
  return re.test(value);
}

function scopeCovers(scope, toolName) {
  if (!Array.isArray(scope)) return false;
  for (const p of scope) {
    if (globMatch(String(p), toolName)) return true;
  }
  return false;
}

function approvalId(approval) {
  return "grant-" + crypto.createHash("sha256").update(approval).digest("hex");
}

// Serialize JSON values with sorted object keys and preserve array order. Input
// comes from parsed hook JSON. Do not rebuild an object with user-supplied keys.
function canonicalJson(value) {
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (value !== null && typeof value === "object") {
    return "{" + Object.keys(value).sort()
      .map(key => JSON.stringify(key) + ":" + canonicalJson(value[key])).join(",") + "}";
  }
  return JSON.stringify(value);
}

function actionScope(ctx, projectDir, boundary) {
  if (!ctx || typeof ctx.session_id !== "string" || !ctx.session_id.trim() ||
      typeof ctx.tool_name !== "string" || !ctx.tool_name.trim() ||
      !ctx.tool_input || typeof ctx.tool_input !== "object" || Array.isArray(ctx.tool_input)) return null;
  const score = readTrustScoreFor(projectDir);
  if (!Number.isFinite(score) || score < 0 || score > 1) return null;
  const action = [fs.realpathSync(projectDir), ctx.session_id, ctx.tool_name, ctx.tool_input, boundary, levelForScore(score)];
  return "action-v1:" + crypto.createHash("sha256").update(canonicalJson(action)).digest("hex");
}

function signedCandidate(toolName, at, opts, entries) {
  if (!toolName) return null;
  const projectDir = projectDirFromOpts(opts);
  if (!Number.isFinite(at.getTime())) return null;
  const sigCfg = loadSignatureConfig(projectDir, opts);
  if (sigCfg.format !== "ed25519") return null;
  // Iterate newest first — entries are appended in time order, so iterate
  // from the end.
  for (let i = entries.length - 1; i >= 0; i--) {
    const e = entries[i];
    if (!e || typeof e !== "object" || !e.expiry || e.type) continue;
    const exp = new Date(e.expiry);
    if (Number.isNaN(exp.getTime())) continue;
    if (exp.getTime() <= at.getTime()) continue;
    if (exp.getTime() - at.getTime() > MAX_EXPIRY_HOURS * 3600000) continue;
    if (opts?.grantId !== undefined && e.id !== opts.grantId) continue;
    if (opts?.exactScope ? !(Array.isArray(e.scope) && e.scope.length === 1 && e.scope[0] === toolName)
                         : !scopeCovers(e.scope, toolName)) continue;
    const verified = verifyEd25519Approval(e.approval, sigCfg);
    if (!verified.ok || grantConditionsMismatch(verified.fields, e)) continue;
    if (e.id !== approvalId(e.approval)) continue;
    return e;
  }
  return null;
}

// Keep the legacy lookup return type while routing every affirmative decision
// through the same signature, scope, time, revocation and trust checks.
function active(toolName, atTs, opts) {
  const result = revalidate(toolName, atTs, opts);
  return result.ok ? result.grant : null;
}

const REVOCATION_TYPE = "revocation";

function readTrustScoreFor(projectDir) {
  try {
    const data = JSON.parse(
      fs.readFileSync(path.resolve(projectDir, ".nomark/metrics/trust/score.json"), "utf8")
    );
    if (typeof data.current === "number") return data.current;
    if (typeof data.score === "number") return data.score;
    return null;
  } catch {
    return null;
  }
}

/**
 * A revocation withdraws a grant by id, or every grant when `revokes` is "*".
 * It is NOT owner-signed, on purpose: revoking is tightening, and the same
 * asymmetry that lets a lifecycle manifest raise a gate but never lower one
 * lets any party give authority back. Requiring a signature to surrender
 * authority would make surrender the harder path.
 */
function isRevoked(entries, grant, at) {
  for (const e of entries) {
    if (!e || e.type !== REVOCATION_TYPE) continue;
    if (e.revokes !== "*" && e.revokes !== grant.id) continue;
    const ts = new Date(e.ts || 0);
    if (Number.isNaN(ts.getTime())) return e; // unparseable revocation denies
    if (ts.getTime() <= at.getTime()) return e;
  }
  return null;
}

/**
 * @returns {{ok: boolean, reason: string, grant: object|null, checks: object}}
 *   Every non-permit path is a denial, including a lookup that could not be
 *   completed. Callers should treat ok:false as "no grant", never as "unknown".
 */
function revalidate(toolName, atTs, opts) {
  const projectDir = projectDirFromOpts(opts);
  const at = atTs instanceof Date ? atTs : new Date(atTs || Date.now());
  const deny = (reason, checks, grant) => ({ ok: false, reason, grant: grant || null, checks: checks || {} });

  let entries;
  let grant;
  try {
    entries = readLedger(projectDir);
    grant = signedCandidate(toolName, at, opts, entries);
  } catch (err) {
    return deny(`grant-lookup-failed: ${err.message}`);
  }
  if (!grant) return deny("no-active-grant");

  const revocation = isRevoked(entries, grant, at);
  if (revocation) {
    return deny(
      `revoked: grant ${grant.id} withdrawn at ${revocation.ts}` +
        (revocation.reason ? ` (${revocation.reason})` : ""),
      { revoked_by: revocation.revokes },
      grant
    );
  }

  // trust_at_issue is stamped by write(). A grant without the field predates
  // this check, so nothing can be compared against it — and an authority check
  // that cannot be completed denies. The blast radius is bounded by
  // MAX_EXPIRY_HOURS: no grant can be older than a day, so at worst an
  // in-flight grant is re-issued once.
  if (!Object.prototype.hasOwnProperty.call(grant, "trust_at_issue")) {
    return deny(
      `pre-revalidation-grant: ${grant.id} carries no trust_at_issue stamp, so a drop since ` +
        "issuance cannot be ruled out — re-issue the grant",
      {},
      grant
    );
  }

  const issued = grant.trust_at_issue;
  const current = readTrustScoreFor(projectDir);
  const checks = { trust_at_issue: issued, trust_now: current };

  if (opts?.requirePinnedKey && (
    !Number.isFinite(issued) || issued < 0 || issued > 1 ||
    !Number.isFinite(current) || current < 0 || current > 1
  )) return deny("protected-trust-unavailable", checks, grant);
  if (issued === null) {
    // No score existed at issuance, so there is no baseline a drop could be
    // measured from. Reported, not silently passed.
    checks.trust_comparison = "no-baseline";
    return { ok: true, reason: "revalidated", grant, checks };
  }
  if (typeof issued !== "number" || !Number.isFinite(issued)) {
    return deny(`trust_at_issue is not a score: ${JSON.stringify(issued)}`, checks, grant);
  }
  if (current === null) {
    return deny("trust-score-unreadable-at-use: cannot confirm authority still holds", checks, grant);
  }
  if (levelRank(levelForScore(current)) < levelRank(levelForScore(issued))) {
    return deny(
      `trust-dropped: autonomy was ${levelForScore(issued)} at issuance (${issued}) and is ` +
        `${levelForScore(current)} now (${current})`,
      checks,
      grant
    );
  }
  checks.trust_comparison = "held";
  return { ok: true, reason: "revalidated", grant, checks };
}

function revoke(argv, opts) {
  const projectDir = projectDirFromOpts(opts);
  const revokes = (argv && argv.id) || "";
  if (!revokes) return { ok: false, errors: ["--id <grant-id> or --id '*' is required"] };
  const auditDir = path.resolve(projectDir, ".nomark/audit");
  fs.mkdirSync(auditDir, { recursive: true });
  const entry = {
    type: REVOCATION_TYPE,
    revokes,
    reason: (argv && argv.reason) || "",
    ts: new Date().toISOString(),
  };
  const ledger = path.join(auditDir, "high-agency-grants.jsonl");
  const appended = resultOf(() => appendOrUnknown(ledger, JSON.stringify(entry) + "\n"));
  if (!appended.ok) return appended;
  return { ok: true, revokes, ts: entry.ts };
}

function resolveKeyPath(argv, projectDir) {
  return path.resolve(projectDir, (argv && argv.key) || DEFAULT_KEY_PATH);
}

function keygen(argv, opts) {
  const projectDir = projectDirFromOpts(opts);
  const keyPath = resolveKeyPath(argv, projectDir);
  if (fs.existsSync(keyPath) && !(argv && argv.force)) {
    return {
      ok: false,
      conflict: true,
      errors: [`refusing to overwrite existing owner key at ${keyPath} — pass --force to replace it`],
    };
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  fs.mkdirSync(path.dirname(keyPath), { recursive: true });
  const created = resultOf(() => {
    writeOrUnknown(keyPath, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });
    // Past this point the key file exists: a chmod failure leaves it at
    // permissions the owner never chose, which is as unconfirmed a state as a
    // truncated append and must not be papered over by re-running keygen.
    try {
      fs.chmodSync(keyPath, 0o600);
    } catch (cause) {
      throw unknownDelivery(keyPath, cause);
    }
  });
  if (!created.ok) return created;
  const publicPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  return {
    ok: true,
    key_path: keyPath,
    public_key: publicPem,
    config: { version: "1.0.0", format: "ed25519", ed25519: { public_key: publicPem } },
  };
}

function sign(argv, opts) {
  const projectDir = projectDirFromOpts(opts);
  const keyPath = resolveKeyPath(argv, projectDir);
  const limitsProblem = argv ? limitsError(argv.limits, argv.scope) : null;
  if (limitsProblem) return { ok: false, errors: [`--limits: ${limitsProblem}`] };
  const conditions = canonicalConditions(argv && argv.command, argv && argv.scope, argv && argv.expiry, argv && argv.limits);
  if (!conditions) {
    return {
      ok: false,
      errors: [
        "--command, --scope and --expiry are required and must contain no whitespace, '&' or '='",
      ],
    };
  }
  let pem;
  try {
    pem = fs.readFileSync(keyPath, "utf8");
  } catch {
    return {
      ok: false,
      errors: [`no owner grant key at ${keyPath} — run 'high-agency-grant.cjs keygen' first`],
    };
  }
  let key;
  try {
    key = crypto.createPrivateKey(pem);
  } catch (err) {
    return { ok: false, errors: [`owner grant key at ${keyPath} is not a readable PEM key: ${err.message}`] };
  }
  if (key.asymmetricKeyType !== "ed25519") {
    return { ok: false, errors: [`owner grant key at ${keyPath} is ${key.asymmetricKeyType}, not ed25519`] };
  }
  const sig = crypto.sign(null, signedMessage(conditions), key);
  return {
    ok: true,
    conditions,
    approval: `${ED25519_PREFIX}${conditions}:${sig.toString("base64")}`,
  };
}

// CLI entrypoint
function parseArgv(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        out[key] = true;
      } else {
        out[key] = next;
        i++;
      }
    }
  }
  return out;
}

// Grants are authorisation objects, so a rejected approval string is an
// authority failure (auth, exit 3), not malformed input. Everything else the
// validator rejects is bad argv (input, exit 1) — and a result that mixes the
// two is `input`, because argv that malformed has not reached the authority
// question yet. Anchored to the validator's message prefixes so echoed argv
// cannot steer the category.
const AUTH_FAILURE = /^(?:approval string|signed conditions)/;

function failureCategory(result) {
  if (result.deliveryUnknown) return "delivery_unknown";
  if (result.conflict) return "conflict";
  const errors = Array.isArray(result.errors) ? result.errors : [];
  return errors.length > 0 && errors.every((e) => AUTH_FAILURE.test(String(e))) ? "auth" : "input";
}

function failWith(result) {
  fail(failureCategory(result), (result.errors || ["unspecified failure"]).join("; "));
}

function main() {
  const [subcommand, ...rest] = process.argv.slice(2);
  if (!subcommand) {
    fail("input", "Usage: high-agency-grant.cjs [scope|validate|write|active|revalidate|revoke|keygen|sign] [args]");
  }
  const args = parseArgv(rest);
  if (subcommand === "scope") {
    let ctx;
    try {
      ctx = JSON.parse(fs.readFileSync(0, "utf8"));
    } catch {
      fail("input", "scope requires the JSON tool request on stdin");
    }
    if (typeof args.boundary !== "string" || !args.boundary) fail("input", "--boundary is required");
    let scope;
    try { scope = actionScope(ctx, projectDirFromOpts(), args.boundary); }
    catch { fail("input", "cannot resolve approval project"); }
    if (!scope) fail("input", "request must include session_id, tool_name, tool_input and the project must have a valid trust score");
    console.log(scope);
    return;
  }
  if (subcommand === "validate") {
    const r = validate(args);
    if (!r.ok) failWith(r);
    console.log(JSON.stringify(r, null, 2));
    process.exit(0);
  }
  if (subcommand === "write") {
    const v = validate(args);
    if (!v.ok) failWith(v);
    const r = write(v.grant);
    if (!r.ok) failWith(r);
    console.log(JSON.stringify(r, null, 2));
    process.exit(0);
  }
  if (subcommand === "active") {
    const tool = args.tool;
    if (!tool) fail("input", "--tool is required for 'active' subcommand");
    const found = active(tool, args.ts ? new Date(args.ts) : new Date());
    // "no grant covers this tool" is an ANSWER, not an error: it prints null on
    // stdout and exits 1, and receipt-emit.cjs / peer-governance-proxy.cjs read
    // any nonzero status as "no grant". Routing it through fail() would emit an
    // error report for a successful lookup, so this branch stays outside the
    // contract. Its exit code coinciding with input=1 is harmless — both mean
    // "no usable grant came back".
    if (!found) {
      console.log("null");
      process.exit(1);
    }
    console.log(JSON.stringify(found, null, 2));
    process.exit(0);
  }
  if (subcommand === "revalidate") {
    const tool = args.tool;
    if (!tool) fail("input", "--tool is required for 'revalidate' subcommand");
    const r = revalidate(tool, args.ts ? new Date(args.ts) : new Date());
    // Like `active`, a deny is a verdict the caller reads off stdout, not a
    // CLI error — exit 1 with the reasoned JSON verdict intact.
    console.log(JSON.stringify(r, null, 2));
    process.exit(r.ok ? 0 : 1);
  }
  if (subcommand === "revoke") {
    const r = revoke(args);
    if (!r.ok) failWith(r);
    console.log(JSON.stringify(r, null, 2));
    process.exit(0);
  }
  if (subcommand === "keygen") {
    const r = keygen(args);
    if (!r.ok) failWith(r);
    console.log(`private key written (mode 0600): ${r.key_path}`);
    console.log(`\npublic key:\n${r.public_key}`);
    console.log(
      `Paste this into .nomark/config/owner-signature.json to activate ed25519 grants:\n` +
      JSON.stringify(r.config, null, 2)
    );
    process.exit(0);
  }
  if (subcommand === "sign") {
    // Deliberately OUTSIDE the contract. sign() is read-only (it reads the
    // owner key and signs in memory), so it has no delivery_unknown case, and
    // its exit-2-with-plain-stderr failure is pinned by
    // __tests__/high-agency-grant-ed25519.test.cjs. Adoption must not break a
    // working caller; re-homing this code is a separate, caller-facing change.
    const r = sign(args);
    if (!r.ok) {
      console.error(JSON.stringify(r, null, 2));
      process.exit(2);
    }
    console.log(r.approval);
    process.exit(0);
  }
  fail("input", `Unknown subcommand: ${subcommand}`);
}

module.exports = {
  validate,
  write,
  active,
  checkSignature,
  scopeCovers,
  globMatch,
  keygen,
  sign,
  actionScope,
  canonicalConditions,
  parseConditions,
  normalizeLimits,
  verifyEd25519Approval,
  failureCategory,
  revalidate,
  revoke,
  isRevoked,
  readTrustScoreFor,
  REVOCATION_TYPE,
};

if (require.main === module) {
  exitOnUnknown(main);
}
