#!/usr/bin/env node
/**
 * Shared git-awareness policy for auto-committing hooks.
 *
 * Single policy: never auto-commit hook-generated writes onto the default
 * branch (main/master, or whatever origin/HEAD points at). On a feature branch
 * the commit rides with the branch and gets pushed via its PR; on the default
 * branch the write is left uncommitted so local main never drifts ahead of —
 * or forks from — origin.
 *
 * Consumed by:
 *   - observe-session-end.cjs  (require)
 *   - memory-session-end.sh    (CLI: `should-skip`)
 *
 * CLI (token on stdout, so a missing/broken helper fails SAFE — callers treat
 * anything other than the literal "commit" as "skip", never drifting main):
 *   node scripts/hook-git.cjs should-skip   prints "skip" or "commit" (exit 0)
 *   node scripts/hook-git.cjs branch-info    prints {repo,branch,default,skip} JSON
 */
const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");

function git(args, cwd) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  }).trim();
}

function isGitRepo(cwd) {
  try {
    git(["rev-parse", "--git-dir"], cwd);
    return true;
  } catch {
    return false;
  }
}

function currentBranch(cwd) {
  try {
    return git(["rev-parse", "--abbrev-ref", "HEAD"], cwd);
  } catch {
    return "";
  }
}

function defaultBranch(cwd) {
  // origin/HEAD is the source of truth when a remote exists.
  try {
    const ref = git(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"], cwd);
    if (ref) return ref.replace(/^origin\//, "");
  } catch {}
  // Fall back to a local main/master that actually exists.
  for (const b of ["main", "master"]) {
    try {
      git(["rev-parse", "--verify", "--quiet", `refs/heads/${b}`], cwd);
      return b;
    } catch {}
  }
  return "main";
}

/**
 * True when an auto-commit should be SKIPPED for the current checkout:
 *   - not a git repo
 *   - detached HEAD (no branch to carry the commit)
 *   - on the default branch (committing here drifts local main from origin)
 */
function shouldSkipAutoCommit(cwd = process.cwd()) {
  if (!isGitRepo(cwd)) return true;
  const branch = currentBranch(cwd);
  if (!branch || branch === "HEAD") return true;
  return branch === defaultBranch(cwd);
}

/**
 * Stage `paths` and create a --no-verify commit, honoring the
 * skip-on-default-branch policy. Best-effort: never throws.
 * Returns { committed, reason, branch }.
 */
function safeAutoCommit({ cwd = process.cwd(), paths, message }) {
  const branch = currentBranch(cwd);
  if (shouldSkipAutoCommit(cwd)) {
    return { committed: false, reason: isGitRepo(cwd) ? "default-branch" : "not-a-repo", branch };
  }
  const present = (paths || []).filter((p) => {
    try {
      return fs.existsSync(path.resolve(cwd, p));
    } catch {
      return false;
    }
  });
  if (present.length === 0) return { committed: false, reason: "no-paths", branch };

  let dirty;
  try {
    dirty = git(["status", "--porcelain", "--", ...present], cwd);
  } catch {
    return { committed: false, reason: "status-failed", branch };
  }
  if (!dirty) return { committed: false, reason: "clean", branch };

  try {
    execFileSync("git", ["add", "--", ...present], { cwd, stdio: "ignore" });
    execFileSync("git", ["commit", "--no-verify", "--quiet", "-m", message], { cwd, stdio: "ignore" });
    return { committed: true, reason: "committed", branch };
  } catch {
    // Concurrent session, hook failure, etc. — leave the tree as-is.
    return { committed: false, reason: "commit-failed", branch };
  }
}

module.exports = {
  isGitRepo,
  currentBranch,
  defaultBranch,
  shouldSkipAutoCommit,
  safeAutoCommit,
};

if (require.main === module) {
  const cmd = process.argv[2];
  const cwd = process.cwd();
  if (cmd === "should-skip") {
    process.stdout.write(shouldSkipAutoCommit(cwd) ? "skip\n" : "commit\n");
    process.exit(0);
  }
  if (cmd === "branch-info") {
    const repo = isGitRepo(cwd);
    process.stdout.write(
      JSON.stringify({
        repo,
        branch: currentBranch(cwd),
        default: repo ? defaultBranch(cwd) : null,
        skip: shouldSkipAutoCommit(cwd),
      }) + "\n",
    );
    process.exit(0);
  }
  process.stderr.write("usage: hook-git.cjs <should-skip|branch-info>\n");
  process.exit(2);
}
