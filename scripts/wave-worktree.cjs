#!/usr/bin/env node
/**
 * Wave worktree provisioning + isolation (F-058 / US-007).
 *
 * Each unit gets its own git worktree on a `wave-{runId}-{unitId}` branch, so
 * children cannot collide and cannot accidentally commit to primary. The branch
 * prefix `wave-` is already recognised by verify-worktree-isolation.cjs.
 *
 * Library:  provisionWorktree({ runId, unitId }, opts) → { branch, worktree, created }
 *           assertIsolated(worktree, opts) → isolation JSON envelope
 *           listRunWorktrees(runId, opts) → [{ branch, worktree }]
 *           cleanupRun(runId, opts) → { removed: [...], preserved: [{ branch, worktree, reason }] }
 * CLI:      node wave-worktree.cjs provision --run <id> --unit <id>
 *           node wave-worktree.cjs cleanup --run <id>
 */
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

const ISO_SCRIPT = path.join(__dirname, "verify-worktree-isolation.cjs");

function git(args, cwd) {
  return execFileSync("git", args, { cwd: cwd || process.cwd(), encoding: "utf8" }).trim();
}

function primaryRepo(opts = {}) {
  return opts.primary || git(["rev-parse", "--show-toplevel"]);
}

function wtRootFor(runId, opts = {}) {
  return opts.wtRoot || path.join(os.tmpdir(), `wave-${runId}`);
}

function branchExists(branch, repo) {
  try {
    git(["show-ref", "--verify", "--quiet", `refs/heads/${branch}`], repo);
    return true;
  } catch {
    return false;
  }
}

function provisionWorktree({ runId, unitId }, opts = {}) {
  if (!runId || !unitId) throw new Error("runId and unitId are required");
  const repo = primaryRepo(opts);
  const branch = `wave-${runId}-${unitId}`;
  const worktree = path.join(wtRootFor(runId, opts), unitId);

  // Idempotent: an existing worktree dir for this unit is reused.
  if (fs.existsSync(path.join(worktree, ".git"))) {
    return { branch, worktree, created: false };
  }
  fs.mkdirSync(path.dirname(worktree), { recursive: true });

  if (branchExists(branch, repo)) {
    git(["worktree", "add", worktree, branch], repo);
  } else {
    git(["worktree", "add", "-b", branch, worktree, "HEAD"], repo);
  }
  return { branch, worktree, created: true };
}

function assertIsolated(worktree, opts = {}) {
  const repo = primaryRepo(opts);
  const out = execFileSync("node", [ISO_SCRIPT, "--primary", repo], { cwd: worktree, encoding: "utf8" });
  return JSON.parse(out);
}

function listRunWorktrees(runId, opts = {}) {
  const repo = primaryRepo(opts);
  const prefix = `wave-${runId}-`;
  const porcelain = git(["worktree", "list", "--porcelain"], repo);
  const result = [];
  let cur = {};
  for (const line of porcelain.split("\n")) {
    if (line.startsWith("worktree ")) cur = { worktree: line.slice("worktree ".length) };
    else if (line.startsWith("branch ")) {
      const branch = line.slice("branch ".length).replace("refs/heads/", "");
      if (branch.startsWith(prefix)) result.push({ branch, worktree: cur.worktree });
    } else if (line === "") cur = {};
  }
  return result;
}

function isAncestor(branch, into, repo) {
  try {
    git(["merge-base", "--is-ancestor", branch, into], repo);
    return true;
  } catch {
    return false;
  }
}

/**
 * Keeps work by default (CHARTER II.6). A unit's worktree + branch go only when
 * the worktree is clean and its tip is already on the integration branch (or on
 * HEAD when no integration branch exists). The `-integration` branch holds the
 * deliverable and is never removed here. Everything kept is returned in
 * `preserved` with a reason, so it is surfaced, not leaked.
 */
function cleanupRun(runId, opts = {}) {
  const repo = primaryRepo(opts);
  const integration = `wave-${runId}-integration`;
  const into = branchExists(integration, repo) ? integration : "HEAD";
  const removed = [];
  const preserved = [];
  for (const { branch, worktree } of listRunWorktrees(runId, opts)) {
    const keep = (reason) => preserved.push({ branch, worktree, reason });
    if (branch === integration) {
      keep("integration-branch");
      continue;
    }
    if (fs.existsSync(worktree) && git(["status", "--porcelain"], worktree) !== "") {
      keep("dirty-worktree");
      continue;
    }
    if (!isAncestor(branch, into, repo)) {
      keep("unmerged-commits");
      continue;
    }
    try {
      if (fs.existsSync(worktree)) git(["worktree", "remove", worktree], repo);
      else git(["worktree", "prune"], repo);
      git(["branch", "-D", branch], repo);
      removed.push(branch);
    } catch (e) {
      keep(`remove-failed: ${String(e.message).split("\n")[0]}`);
    }
  }
  // best-effort: drop the run's worktree root if now empty
  try {
    fs.rmdirSync(wtRootFor(runId, opts));
  } catch {
    /* not empty or absent */
  }
  return { removed, preserved };
}

module.exports = { provisionWorktree, assertIsolated, listRunWorktrees, cleanupRun, wtRootFor, primaryRepo };

if (require.main === module) {
  const [cmd, ...rest] = process.argv.slice(2);
  const flag = (n) => {
    const i = rest.indexOf(`--${n}`);
    return i !== -1 && rest[i + 1] && !rest[i + 1].startsWith("--") ? rest[i + 1] : undefined;
  };
  try {
    if (cmd === "provision") {
      console.log(JSON.stringify(provisionWorktree({ runId: flag("run"), unitId: flag("unit") })));
    } else if (cmd === "cleanup") {
      console.log(JSON.stringify(cleanupRun(flag("run"))));
    } else {
      console.error("usage: wave-worktree.cjs <provision --run <id> --unit <id> | cleanup --run <id>>");
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
