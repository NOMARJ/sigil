#!/usr/bin/env node
//
// skill-patch.cjs
//
// Bounded-edit patches for skill text — the add/delete/replace op format
// adapted from the SkillOpt optimizer (microsoft/SkillOpt), schema at
// .nomark/schemas/skill-patch.schema.json. A patch is the ONLY sanctioned
// shape for machine-proposed skill edits (dream enforce, harness-doctor):
// anchor-based ops are diffable and auditable, and the base_hash pins the
// exact bytes the author reasoned about — a stale patch refuses to apply.
//
// Promotion (writing the target in place) goes through the validation gate,
// scripts/skill-eval-gate.cjs — this script only validates and materializes.
//
// Usage:
//   node scripts/skill-patch.cjs validate --patch=<path>
//   node scripts/skill-patch.cjs apply    --patch=<path> [--output=<new-artifact-path>]
//   node scripts/skill-patch.cjs hash     --target=<path>
//
// apply without --in-place writes the candidate to
// .nomark/dream/candidates/<basename>-<patchhash8>.md and never touches the
// target. --in-place is refused: use the separate signed-authority applier.
//
// Exit codes: 0 ok · 1 invalid patch / apply failure · 2 usage error.
//
"use strict";
const Evolution = require("./lib/method-evolution-store.cjs");

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const REPO_ROOT = findRepoRoot(__dirname);
const CANDIDATES_DIR = path.join(REPO_ROOT, ".nomark", "dream", "candidates");

function findRepoRoot(start) {
  let cur = start;
  while (cur !== path.dirname(cur)) {
    if (fs.existsSync(path.join(cur, ".git"))) return cur;
    cur = path.dirname(cur);
  }
  return start;
}

function sha256(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

// Structural validation mirroring the schema — same hand-rolled style as
// harness-sim-runner.validateFixture; the schema file is the published
// contract, this is the executable one.
function validatePatch(patch, opts) {
  const root = (opts && opts.root) || REPO_ROOT;
  const errors = [];
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) return ["patch must be an object"];
  if (patch.version !== 1) errors.push("version must be 1");
  for (const key of ["source", "reason", "predicted_effect"]) {
    if (typeof patch[key] !== "string" || patch[key].trim() === "") errors.push(`missing ${key}`);
  }
  if (typeof patch.target !== "string" || !patch.target.endsWith(".md") || path.isAbsolute(patch.target)) {
    errors.push("target must be a repo-relative .md path");
  } else if (patch.target.split(/[\\/]/).includes("..")) {
    errors.push("target must not traverse outside the repo");
  } else {
    let abs;
    try { abs = Evolution.safePath(root, patch.target); }
    catch (err) { errors.push(`target not found or unsafe: ${err.message}`); return errors; }
    if (!fs.existsSync(abs)) errors.push(`target not found on disk: ${patch.target}`);
    else if (typeof patch.base_hash === "string" && /^sha256:[0-9a-f]{64}$/.test(patch.base_hash)) {
      const actual = `sha256:${sha256(fs.readFileSync(abs))}`;
      if (actual !== patch.base_hash) errors.push(`stale patch: base_hash ${patch.base_hash} != target ${actual}`);
    }
  }
  if (typeof patch.base_hash !== "string" || !/^sha256:[0-9a-f]{64}$/.test(patch.base_hash)) {
    errors.push("base_hash must be sha256:<64 hex>");
  }
  if (!Array.isArray(patch.ops) || patch.ops.length === 0) errors.push("ops must be a non-empty array");
  else if (patch.ops.length > 50) errors.push("ops exceeds the 50-op bound");
  else {
    patch.ops.forEach((op, i) => {
      for (const e of validateOp(op)) errors.push(`ops[${i}]: ${e}`);
    });
  }
  return errors;
}

function validateOp(op) {
  if (!op || typeof op !== "object") return ["op must be an object"];
  const errors = [];
  if (op.op === "replace") {
    if (typeof op.anchor !== "string" || op.anchor === "") errors.push("replace needs a non-empty anchor");
    if (typeof op.text !== "string") errors.push("replace needs text");
    else if (op.text === op.anchor) errors.push("replace text must differ from anchor");
  } else if (op.op === "delete") {
    if (typeof op.anchor !== "string" || op.anchor === "") errors.push("delete needs a non-empty anchor");
  } else if (op.op === "add") {
    if (typeof op.text !== "string" || op.text === "") errors.push("add needs non-empty text");
    const positions = ["after", "before", "at"].filter((k) => op[k] !== undefined);
    if (positions.length !== 1) errors.push("add needs exactly one of after|before|at");
    else if (op.at !== undefined && !["start", "end"].includes(op.at)) errors.push("at must be start|end");
    else if (op.at === undefined && (typeof op[positions[0]] !== "string" || op[positions[0]] === ""))
      errors.push(`${positions[0]} anchor must be a non-empty string`);
  } else {
    errors.push(`unknown op "${op.op}" (add|delete|replace)`);
  }
  return errors;
}

// Apply ops sequentially. Every anchor must occur EXACTLY ONCE in the content
// at the time its op runs (Edit-tool semantics) — ambiguity is an error, not
// a first-match guess.
function applyOps(content, ops) {
  let out = content;
  ops.forEach((op, i) => {
    const anchor = op.op === "add" ? (op.after !== undefined ? op.after : op.before) : op.anchor;
    if (anchor !== undefined) {
      const first = out.indexOf(anchor);
      if (first === -1) throw new Error(`ops[${i}] (${op.op}): anchor not found`);
      if (out.indexOf(anchor, first + 1) !== -1) throw new Error(`ops[${i}] (${op.op}): anchor is ambiguous (occurs more than once)`);
    }
    if (op.op === "replace") out = out.replace(op.anchor, () => op.text);
    else if (op.op === "delete") out = out.replace(op.anchor, "");
    else if (op.after !== undefined) out = out.replace(op.after, () => op.after + op.text);
    else if (op.before !== undefined) out = out.replace(op.before, () => op.text + op.before);
    else out = op.at === "start" ? op.text + out : out + op.text;
  });
  if (out === content) throw new Error("no-op patch: ops produced identical content");
  return out;
}

function loadPatch(patchPath) {
  let raw;
  try {
    raw = fs.readFileSync(patchPath, "utf8");
  } catch (err) {
    throw new Error(`cannot read patch: ${err.message}`);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new Error(`unparseable patch JSON: ${err.message}`);
  }
}

function parseArgs(argv) {
  const o = { cmd: argv[2], patch: null, target: null, output: null, inPlace: false, root: REPO_ROOT };
  for (const a of argv.slice(3)) {
    if (a.startsWith("--patch=")) o.patch = a.slice(8);
    else if (a.startsWith("--target=")) o.target = a.slice(9);
    else if (a.startsWith("--output=")) o.output = a.slice(9);
    else if (a === "--in-place") o.inPlace = true;
    else if (a.startsWith("--root=")) o.root = path.resolve(a.slice(7));
    else { console.error(`unknown arg: ${a}`); process.exit(2); }
  }
  return o;
}

function main() {
  const opts = parseArgs(process.argv);
  if (!["validate", "apply", "hash"].includes(opts.cmd)) {
    console.error("usage: skill-patch.cjs validate|apply|hash (see header)");
    process.exit(2);
  }

  if (opts.cmd === "hash") {
    if (!opts.target) { console.error("hash needs --target=<path>"); process.exit(2); }
    const abs = path.isAbsolute(opts.target) ? opts.target : path.join(opts.root, opts.target);
    console.log(`sha256:${sha256(fs.readFileSync(abs))}`);
    process.exit(0);
  }

  if (!opts.patch) { console.error(`${opts.cmd} needs --patch=<path>`); process.exit(2); }
  let patch;
  try {
    patch = loadPatch(opts.patch);
  } catch (err) {
    console.error(`INVALID  ${err.message}`);
    process.exit(1);
  }
  const errors = validatePatch(patch, { root: opts.root });
  if (errors.length) {
    for (const e of errors) console.error(`INVALID  ${e}`);
    process.exit(1);
  }
  const targetAbs = path.join(opts.root, patch.target);
  const original = fs.readFileSync(targetAbs, "utf8");

  let candidate;
  try {
    candidate = applyOps(original, patch.ops);
  } catch (err) {
    console.error(`APPLY-FAIL  ${err.message}`);
    process.exit(1);
  }

  if (opts.cmd === "validate") {
    console.log(`valid: ${patch.ops.length} ops apply cleanly to ${patch.target}`);
    process.exit(0);
  }

  if (opts.inPlace) {
    console.error("--in-place is not authority. Use method-evolution apply-shadow with independent signed evidence, or an owner amendment.");
    process.exit(2);
  } else {
    const patchHash = sha256(JSON.stringify(patch)).slice(0, 8);
    const outPath = opts.output
      ? path.resolve(opts.output)
      : path.join(opts.root, ".nomark", "dream", "candidates", `${path.basename(patch.target, ".md")}-${patchHash}.md`);
    const rel = path.relative(opts.root, outPath).split(path.sep).join("/");
    try {
      Evolution.safePath(opts.root, rel, true);
      if (Evolution.isProtected(rel) || outPath === targetAbs) throw new Error("output must be a new proposal artifact, not executable policy");
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, candidate, { flag: "wx" });
    } catch (err) { console.error(`REFUSED ${err.message}`); process.exit(2); }
    console.log(`candidate written: ${outPath}`);
  }
  process.exit(0);
}

module.exports = { validatePatch, validateOp, applyOps, loadPatch, sha256, CANDIDATES_DIR };

if (require.main === module) main();
