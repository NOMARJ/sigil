// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: bind mutation evidence to Git objects and separate operator-owned trust.
 * Failure mode: refuse escapes, symlinks, dirty/stale bases, overwritten records and missing grants.
 * Trust boundary: local hooks are defence in depth, not OS isolation or an external witness.
 * Validation: node --test scripts/__tests__/method-evolution-store.test.cjs
 */
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { TextDecoder } = require("node:util");
function readText(file) { return new TextDecoder("utf-8",{fatal:true}).decode(fs.readFileSync(file)); }
const C = require("./method-evolution-contract.cjs");
// Literal dependency keeps the disarmed anchor in both generated distributions.
const ANCHOR_SCHEMA = require("./method-evolution-authority.json").schema;
const STATE = ".nomark/method-evolution";
function git(root, args) {
  const r = spawnSync("git", args, { cwd: root, encoding: "buffer", maxBuffer: 2 * 1024 * 1024,
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0" } });
  if (r.status !== 0) C.fail(`git ${args[0]} failed`);
  return new TextDecoder("utf-8",{fatal:true}).decode(r.stdout);
}
function rootAt(start = process.cwd()) { return fs.realpathSync(git(start, ["rev-parse", "--show-toplevel"]).trim()); }
function inside(root, file) {
  const r = path.relative(root, file);
  return r === "" || (!r.startsWith(`..${path.sep}`) && r !== ".." && !path.isAbsolute(r));
}
function safePath(root, relative, allowMissing = false) {
  C.relative(relative);
  root = fs.realpathSync(root);
  const file = path.resolve(root, relative);
  try {
    if (fs.lstatSync(file).isSymbolicLink()) C.fail("file symlink is not a mutation target");
  } catch (e) { if (e.code !== "ENOENT") throw e; }
  let existing = file;
  while (!fs.existsSync(existing)) {
    if (!allowMissing || existing === root) C.fail("path does not exist");
    existing = path.dirname(existing);
  }
  if (!inside(root, fs.realpathSync(existing))) C.fail("symlink escapes repository");
  // Directory aliases inside a monorepo are admitted; a target file link is not.
  if (fs.existsSync(file) && fs.lstatSync(file).isSymbolicLink()) C.fail("file symlink is not a mutation target");
  return file;
}
function canonicalTarget(root, target, allowMissing = false) {
  const absolute = safePath(root, target, allowMissing);
  if (!fs.existsSync(absolute) && allowMissing) {
    let parent = path.dirname(absolute); const tail = [path.basename(absolute)];
    while (!fs.existsSync(parent)) { tail.unshift(path.basename(parent)); parent = path.dirname(parent); }
    return path.relative(fs.realpathSync(root), path.join(fs.realpathSync(parent), ...tail)).split(path.sep).join("/");
  }
  if (!fs.statSync(absolute).isFile()) C.fail("target must be a regular file");
  return path.relative(fs.realpathSync(root), fs.realpathSync(absolute)).split(path.sep).join("/");
}
function isProtected(target) {
  const p = String(target).replaceAll("\\", "/");
  return /^(skills|agents|commands)\//.test(p) || /(^|\/)(CHARTER\.md|NOMARK\.md|CLAUDE\.md|AGENTS\.md)$/.test(p) ||
    /(^|\/)(\.claude|claude-harness)\//.test(p) ||
    /(^|\/)docs\/reference\//.test(p) || /(^|\/)scripts\//.test(p) ||
    /(^|\/)\.nomark\/(config|schemas|authority|principles|evolution|method-evolution)\//.test(p) ||
    /(^|\/)tasks\/evals\//.test(p) || p.startsWith(".github/") ||
    p.startsWith("standards/intelligence-platform/");
}
function isKernel(target) {
  return isProtected(target) && !/(^|\/)(\.claude|claude-harness)\/skills\/[^/]+\/SKILL\.md$/.test(target);
}
function kernelHash() {
  return C.digest(["lib/method-evolution-contract.cjs", "lib/method-evolution-store.cjs",
    "lib/method-evolution-write.cjs", "lib/method-evolution-oracle.cjs",
    "method-evolution.cjs", "method-evolution-oracle.cjs", "method-evolution-check.cjs"]
    .map(name => ({ name, hash: C.hash(fs.readFileSync(path.join(__dirname, "..", name))) })));
}
function readRecord(file, limit = 262144) {
  const st = fs.lstatSync(file);
  if (!st.isFile() || st.size > limit) C.fail("record must be a bounded regular file");
  return C.parse(readText(file), limit);
}
function loadTrust(root, filename) {
  if (!filename || !path.isAbsolute(filename)) C.fail("operator trust root must be an absolute external path");
  const actual = fs.realpathSync(filename);
  if (actual !== path.resolve(filename) || inside(fs.realpathSync(root), actual)) C.fail("trust root must be outside the candidate repository, without symlinks");
  const t = C.validateTrust(readRecord(actual));
  return anchoredTrust(t);
}
function anchoredTrust(t) {
  C.validateTrust(t);
  const anchor = readRecord(path.join(__dirname,"method-evolution-authority.json"));
  C.keys(anchor,["schema","trust_root_hash"],"authority anchor");
  if (anchor.schema !== ANCHOR_SCHEMA || anchor.schema !== "nomark.method-authority-anchor.v1") C.fail("authority anchor schema");
  if (anchor.trust_root_hash === null) C.fail("installation is unprovisioned; owner trust-anchor ceremony required");
  C.address(anchor.trust_root_hash);
  if (C.digest(t) !== anchor.trust_root_hash) C.fail("trust root is not anchored by this installation");
  if (t.contract_hash !== kernelHash()) C.fail("trusted verifier hash mismatch; owner re-freeze required");
  return t;
}
function parentBytes(root, parent, target) { C.commit(parent); C.relative(target); return git(root, ["show", `${parent}:${target}`]); }
function checkCandidate(root, c, proposalCommit) {
  C.validateCandidate(c);
  if (canonicalTarget(root, c.target) !== c.target) C.fail("candidate target must name its canonical repository path");
  if (!isProtected(c.target) || isKernel(c.target)) C.fail("candidate surface is one skill text edit; kernel changes require an amendment");
  const bytes = parentBytes(root, c.parent_commit, c.target);
  C.materialize(c, bytes);
  for (const e of c.development_evidence) {
    if (!e.path.startsWith(`${STATE}/development/`)) C.fail("only development evidence is admitted to the proposer");
    if (C.hash(parentBytes(root, c.parent_commit, e.path)) !== e.hash) C.fail("development evidence mismatch");
  }
  if (proposalCommit) {
    C.commit(proposalCommit);
    git(root, ["merge-base", "--is-ancestor", c.parent_commit, proposalCommit]);
    const saved = C.parse(parentBytes(root, proposalCommit, `${STATE}/candidates/${c.id}.json`));
    if (C.canonical(saved) !== C.canonical(c)) C.fail("proposal commit does not contain candidate");
    const changed = git(root, ["diff", "--name-only", c.parent_commit, proposalCommit]).trim().split("\n").filter(Boolean);
    if (changed.length !== 1 || changed[0] !== `${STATE}/candidates/${c.id}.json`) C.fail("proposal must be committed alone before scoring");
  }
  return bytes;
}
function retain(root, section, record) {
  if (!["candidates", "selections", "rejections", "amendments", "events"].includes(section)) C.fail("unknown evidence section");
  const id = C.digest(record);
  const name = section === "candidates" ? record.id : id;
  C.address(name);
  const target = safePath(root, `${STATE}/${section}/${name}.json`, true);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const bytes = C.canonical(record) + "\n";
  try { fs.writeFileSync(target, bytes, { flag: "wx", mode: 0o600 }); }
  catch (e) {
    if (e.code !== "EEXIST" || fs.readFileSync(target, "utf8") !== bytes) throw e;
  }
  return name;
}
function appendEvent(root, body) {
  const dir = safePath(root, STATE, true); fs.mkdirSync(dir, { recursive: true });
  const lock = path.join(dir, "lineage.lock");
  const fd = fs.openSync(lock, "wx", 0o600);
  try {
    const file = safePath(root, `${STATE}/lineage.jsonl`, true);
    const raw = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "";
    if (raw && !raw.endsWith("\n")) C.fail("truncated lineage");
    let previous = null, seq = 0;
    for (const line of raw.split("\n").filter(Boolean)) {
      const item = C.parse(line); C.checkId(item);
      if (item.previous !== previous || item.sequence !== seq++) C.fail("broken lineage");
      previous = item.id;
    }
    const event = C.seal({ sequence: seq, previous, body });
    const out = fs.openSync(file, "a", 0o600);
    try { fs.writeSync(out, C.canonical(event) + "\n"); fs.fsyncSync(out); } finally { fs.closeSync(out); }
    return event;
  } finally { fs.closeSync(fd); fs.unlinkSync(lock); }
}
function requireAmendment(root, target, before, after, env = process.env) {
  target = canonicalTarget(root, target, true);
  if (before === after) return;
  const t = loadTrust(root, env.NOMARK_METHOD_TRUST_ROOT);
  if (!env.NOMARK_METHOD_AMENDMENT || !env.NOMARK_METHOD_GRANT) C.fail("signed owner grant AND content-addressed amendment record required");
  const amendment = readRecord(env.NOMARK_METHOD_AMENDMENT);
  C.keys(amendment, ["schema", "parent_commit", "target", "before_hash", "after_hash", "reason", "created_at", "id"], "amendment");
  if (amendment.schema !== "nomark.method-amendment.v1") C.fail("amendment schema");
  C.checkId(amendment); C.text(amendment.reason, "amendment reason"); C.timestamp(amendment.created_at);
  const binding = { parent_commit: git(root, ["rev-parse", "HEAD"]).trim(), target,
    before_hash: C.hash(before), after_hash: C.hash(after), candidate_id: null, scope: "kernel-amendment" };
  for (const k of ["parent_commit", "target", "before_hash", "after_hash"])
    if (amendment[k] !== binding[k]) C.fail(`amendment ${k} mismatch`);
  const grant = C.verifyGrant(readRecord(env.NOMARK_METHOD_GRANT), t, binding);
  if (grant.amendment_id !== amendment.id) C.fail("grant does not bind amendment record");
  retain(root, "amendments", amendment);
  appendEvent(root, { event: "authorised_amendment", amendment_id: amendment.id, target });
}
function applyShadow(root, candidate, oracle, grant, trust) {
  anchoredTrust(trust);
  const original = checkCandidate(root, candidate, oracle.payload?.proposal_commit);
  const selection = C.verifyOracle(candidate, oracle, trust);
  retain(root, "selections", selection);
  if (selection.status !== "shadow_eligible") {
    appendEvent(root, { event: "rejected", selection }); C.fail("oracle retained champion");
  }
  C.verifyGrant(grant, trust, { parent_commit: candidate.parent_commit, target: candidate.target,
    before_hash: candidate.base_hash, after_hash: candidate.candidate_hash,
    candidate_id: candidate.id, scope: "apply-shadow" });
  if (!fs.lstatSync(path.join(root, ".git")).isFile()) C.fail("apply requires a separate Git worktree");
  if (git(root, ["rev-parse", "HEAD"]).trim() !== candidate.parent_commit ||
      git(root, ["status", "--porcelain", "--untracked-files=no"]).trim()) C.fail("apply requires the clean frozen parent");
  const target = safePath(root, candidate.target);
  if (readText(target) !== original) C.fail("target changed before application");
  // Admission is durable before the sole write. Failure after admission is not a success claim.
  appendEvent(root, { event: "shadow_apply_admitted", candidate_id: candidate.id, selection_id: selection.id });
  fs.writeFileSync(target, C.materialize(candidate, original));
  appendEvent(root, { event: "shadow_applied", candidate_id: candidate.id, rollback_commit: candidate.parent_commit,
    production_authorised: false });
  return selection;
}
module.exports = { STATE, git, rootAt, safePath, canonicalTarget, isProtected, isKernel, kernelHash,
  readText, readRecord, loadTrust, anchoredTrust, checkCandidate, retain, appendEvent, requireAmendment, applyShadow, parentBytes };
