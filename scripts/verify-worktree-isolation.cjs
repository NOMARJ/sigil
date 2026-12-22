#!/usr/bin/env node
/**
 * Worktree-isolation self-verification.
 *
 * Workers spawned with `isolation: worktree` MUST run this before their
 * first commit. The script reads the current git working tree, asserts
 * the worktree is NOT the primary repo, and asserts the current branch
 * uses a worktree-style naming convention.
 *
 * Rationale: a worker spawned with `isolation: worktree` can still end up
 * operating in the primary repo if its worktree never engaged, committing
 * directly to the real default branch and bypassing the isolation contract.
 * Manifest/authorization checks alone do not prove isolation — this check
 * does, and is a hard precondition before a delegated worker's first commit.
 *
 * Exit codes:
 *   0  isolated (or --allow-primary set)
 *   1  not isolated — refuses to proceed
 *   2  git invocation failed (corrupt / missing git dir)
 *
 * Outputs a single-line JSON object on stdout in all cases.
 *
 * Public API (also callable as a library):
 *   verifyIsolation(opts) -> { isolated, toplevel, gitDir, branch, primary_repo, reason }
 *
 * Usage:
 *   node scripts/verify-worktree-isolation.cjs
 *   node scripts/verify-worktree-isolation.cjs --allow-primary
 *   node scripts/verify-worktree-isolation.cjs --primary /path/to/primary --prefixes worktree-agent-,worker/,wave-
 */
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

function canonical(p) {
  if (!p) return p;
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

const DEFAULTS = {
  primary: process.env.CLAUDE_PROJECT_DIR || process.cwd(),
  // "worktree-" covers the Workflow tool's `isolation: 'worktree'` branches
  // (named `worktree-<runId>-<n>`), the in-harness substrate used by /wave
  // fan-out (wave-workflow.cjs). It subsumes the legacy "worktree-agent-".
  branchPrefixes: ["worktree-", "worker/", "wave-"],
};

function runGit(args, cwd) {
  try {
    return execFileSync("git", args, {
      cwd: cwd || process.cwd(),
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
    }).trim();
  } catch (e) {
    const stderr = e.stderr ? String(e.stderr).trim() : String(e.message || e);
    const err = new Error(`git ${args.join(" ")} failed: ${stderr}`);
    err.code = "GIT_FAILED";
    throw err;
  }
}

function verifyIsolation(opts) {
  const o = opts || {};
  // Explicit primary wins (flag or CLAUDE_PROJECT_DIR); do NOT fall back to cwd —
  // a worktree's own cwd would falsely satisfy the primary check.
  const explicitPrimary = o.primary || process.env.CLAUDE_PROJECT_DIR || null;
  const branchPrefixes = Array.isArray(o.branchPrefixes) && o.branchPrefixes.length
    ? o.branchPrefixes
    : DEFAULTS.branchPrefixes;
  const allowPrimary = Boolean(o.allowPrimary);
  const cwd = o.cwd || process.cwd();

  const result = {
    isolated: false,
    toplevel: null,
    gitDir: null,
    branch: null,
    primary_repo: explicitPrimary,
    reason: null,
  };

  let toplevel, absGitDir, commonDir, branch;
  try {
    toplevel = runGit(["rev-parse", "--show-toplevel"], cwd);
    absGitDir = runGit(["rev-parse", "--absolute-git-dir"], cwd);
    commonDir = runGit(["rev-parse", "--git-common-dir"], cwd);
    branch = runGit(["rev-parse", "--abbrev-ref", "HEAD"], cwd);
  } catch (e) {
    result.reason = e.message;
    return { ...result, _gitFailed: true };
  }

  result.toplevel = toplevel;
  result.gitDir = absGitDir;
  result.branch = branch;

  // Env-independent linked-worktree signal: a linked worktree's git-dir differs
  // from the common git-dir; the primary checkout's git-dir equals it. This is
  // what lets isolation verification work for Workflow-tool agents, which do not
  // inherit CLAUDE_PROJECT_DIR. Use realpath so macOS /var → /private/var
  // symlinks don't produce false negatives.
  const absCommon = canonical(path.resolve(cwd, commonDir));
  const isLinkedWorktree = canonical(absGitDir) !== absCommon;

  // Primary detection: an explicit primary wins; otherwise use the git signal
  // (never cwd, which a worktree would falsely satisfy).
  let inPrimary;
  if (explicitPrimary) {
    inPrimary = canonical(toplevel) === canonical(explicitPrimary);
  } else {
    inPrimary = !isLinkedWorktree;
    result.primary_repo = isLinkedWorktree ? "(git-common-dir)" : toplevel;
  }

  if (inPrimary) {
    if (allowPrimary) {
      result.isolated = true;
      result.reason = "primary-allowed-by-flag";
      return result;
    }
    result.isolated = false;
    result.reason = `toplevel is primary repo (${canonical(toplevel)}) — refuse to act without --allow-primary`;
    return result;
  }

  // Branch-naming check.
  const prefixOk = branchPrefixes.some((p) => branch.startsWith(p));
  if (!prefixOk) {
    result.isolated = false;
    result.reason = `branch "${branch}" does not start with any of [${branchPrefixes.join(", ")}]`;
    return result;
  }

  result.isolated = true;
  result.reason = "ok";
  return result;
}

// ---- CLI ----

function parseArgs(argv) {
  const out = { allowPrimary: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--allow-primary") out.allowPrimary = true;
    else if (a === "--primary") out.primary = argv[++i];
    else if (a === "--prefixes") {
      const v = argv[++i] || "";
      out.branchPrefixes = v.split(",").map((s) => s.trim()).filter(Boolean);
    } else if (a === "--help" || a === "-h") out.help = true;
    else if (a.startsWith("--primary=")) out.primary = a.slice("--primary=".length);
    else if (a.startsWith("--prefixes=")) {
      out.branchPrefixes = a.slice("--prefixes=".length)
        .split(",").map((s) => s.trim()).filter(Boolean);
    }
  }
  return out;
}

function printHelp() {
  const help = [
    "verify-worktree-isolation.cjs — worker-side self-verification.",
    "",
    "Usage: node scripts/verify-worktree-isolation.cjs [--allow-primary]",
    "                                                  [--primary <path>]",
    "                                                  [--prefixes <a,b,c>]",
    "",
    "Exits 0 when the current cwd is an isolated worktree (toplevel != primary",
    "AND branch starts with one of the known prefixes). Exits 1 otherwise.",
    "Exits 2 when git invocation fails (missing/corrupt git dir).",
    "",
    "Defaults:",
    `  --primary  ${DEFAULTS.primary}`,
    `  --prefixes ${DEFAULTS.branchPrefixes.join(",")}`,
    "",
    "Always emits a single-line JSON object on stdout.",
  ].join("\n");
  process.stdout.write(help + "\n");
}

function main(argv) {
  const args = parseArgs(argv);
  if (args.help) {
    printHelp();
    return 0;
  }
  const res = verifyIsolation(args);
  // Emit JSON regardless of outcome.
  const { _gitFailed, ...payload } = res;
  process.stdout.write(JSON.stringify(payload) + "\n");
  if (_gitFailed) {
    process.stderr.write(`verify-worktree-isolation: ${res.reason}\n`);
    return 2;
  }
  if (!res.isolated) {
    process.stderr.write(`BLOCKED: ${res.reason}\n`);
    return 1;
  }
  return 0;
}

if (require.main === module) {
  process.exit(main(process.argv.slice(2)));
}

module.exports = { verifyIsolation, DEFAULTS };
