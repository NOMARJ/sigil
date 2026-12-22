#!/usr/bin/env node
/**
 * Canonical-install transclusion checker (STORY-KA1-004, D-08).
 *
 * The install command exists in exactly one file — docs/install/install.snippet.sh.
 * Documents cite it by transclusion, never by retyping, so divergence between what
 * a reader is told to run and what the E2E actually runs becomes a failing check
 * rather than a reader's discovery.
 *
 * Rules:
 *   R0  the snippet file is executable — the E2E executes it, so the bit is load-bearing
 *   R1  every REGISTERED document that exists carries exactly one transclusion block
 *   R2  that block is byte-identical to the snippet file
 *   R3  no document OUTSIDE the registered list carries a canonical-install block
 *       (adding a seventh citation without registering it fails)
 *   R4  no .ts/.tsx source retypes the install command (STORY-ES-014, P-3)
 *       Markdown cites by transclusion block; route source cites by importing the
 *       snippet bytes from the estate-facts seam. A retyped `npx … init` in a
 *       component is the same divergence R3 catches in prose, so it fails the same
 *       way. src/facts/generated/ is exempt: the generated module legitimately
 *       carries the snippet bytes because it IS the transclusion source for routes.
 *
 * The registered list is a const, not a glob: two of the six documents are written
 * by later stories, so a registered document that does not exist yet is skipped —
 * registered without being required.
 *
 * R3's scan is `git grep --untracked` over markdown, which covers the working tree
 * (tracked + new, gitignored excluded) without walking node_modules or build caches.
 *
 * Exit codes:
 *   0  clean
 *   1  one or more violations
 *   2  the snippet file or the scan is unavailable (IO / structure error)
 *
 * Usage:
 *   node scripts/check-install-snippet.cjs            # repo root (or CLAUDE_PROJECT_DIR)
 *   node scripts/check-install-snippet.cjs <root>     # an alternate root
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const SNIPPET_PATH = "docs/install/install.snippet.sh";

/**
 * Every document permitted to show the install command. Registered ≠ required:
 * docs/design-partner-kit/install.md (KA3-013) and tasks/prd-nomark-ai-estate-surface.md
 * (KA4-014) are registered ahead of being written.
 */
const REGISTERED_DOCS = [
  "INSTALL.md",
  "README.md",
  "packages/method/INSTALL.md",
  "packages/method/packages/method-init/README.md",
  "docs/design-partner-kit/install.md",
  "tasks/prd-nomark-ai-estate-surface.md",
];

const BEGIN = `<!-- BEGIN canonical-install: ${SNIPPET_PATH} -->`;
const END = "<!-- END canonical-install -->";
const MARKER = "BEGIN canonical-install";
const SCANNED_EXTENSIONS = new Set([".md", ".mdx"]);

/** R4 scan surface: route and component source, where the marker convention does not apply. */
const COMMAND_SCANNED_EXTENSIONS = new Set([".ts", ".tsx"]);

/** Cheap literal seed for `git grep -F`; the regex below decides. */
const COMMAND_SEED = "@nomark-ai/method";

/**
 * The narrowest matcher that catches a retyped install command on one line:
 * the runner, the package, and the subcommand together. A file merely naming the
 * package (an import, a facts key, prose) does not match.
 *
 * No `\b` anchor on `npx`: in TS source the command routinely sits inside a string
 * literal behind an escaped newline (`"…\nnpx \"…\" init"` — the shape the generated
 * facts module actually has, verified), and `\bnpx` does not match there because the
 * escape's `n` is a word character. Anchoring would leave a string-literal retyping
 * unmatched, which is the exact case this rule exists for. Widened on that evidence,
 * with `git grep -E 'npx[^\n]*@nomark-ai/method[^\n]*init' -- '*.ts' '*.tsx'`
 * returning 0 hits across tracked and untracked source before the widening.
 */
const RETYPED_COMMAND = /npx[^\n]*@nomark-ai\/method[^\n]*init/;

/**
 * Paths whose .ts/.tsx content is permitted to hold the command bytes. The
 * generated estate-facts module is the transclusion source itself (ES-008);
 * forbidding the bytes there would forbid the only honest way to render them.
 */
const COMMAND_SCAN_EXEMPT_PREFIXES = ["packages/cloud/apps/panel/src/facts/generated/"];

/** The exact bytes a citing document must contain, snippet included verbatim. */
function expectedBlock(snippet) {
  const body = snippet.endsWith("\n") ? snippet : `${snippet}\n`;
  return `${BEGIN}\n\`\`\`bash\n${body}\`\`\`\n${END}`;
}

function countOccurrences(haystack, needle) {
  let n = 0;
  let at = haystack.indexOf(needle);
  while (at !== -1) {
    n += 1;
    at = haystack.indexOf(needle, at + needle.length);
  }
  return n;
}

/** Markdown documents carrying the marker, repo-relative. null = scan unavailable. */
function scanForCitations(root) {
  const res = spawnSync("git", ["grep", "-l", "--untracked", "-F", MARKER], {
    cwd: root,
    encoding: "utf8",
  });
  if (res.error || res.status === null || res.status > 1) return null;
  if (res.status === 1) return [];
  return res.stdout
    .split("\n")
    .filter((f) => f && SCANNED_EXTENSIONS.has(path.extname(f)));
}

/** True when a source file is permitted to carry the command bytes. */
function isCommandScanExempt(file) {
  if (REGISTERED_DOCS.includes(file)) return true;
  return COMMAND_SCAN_EXEMPT_PREFIXES.some((prefix) => file.startsWith(prefix));
}

/** .ts/.tsx files naming the package, repo-relative. null = scan unavailable. */
function scanCommandCandidates(root) {
  const res = spawnSync(
    "git",
    ["grep", "-l", "--untracked", "-F", COMMAND_SEED, "--", "*.ts", "*.tsx"],
    { cwd: root, encoding: "utf8" },
  );
  if (res.error || res.status === null || res.status > 1) return null;
  if (res.status === 1) return [];
  return res.stdout
    .split("\n")
    .filter((f) => f && COMMAND_SCANNED_EXTENSIONS.has(path.extname(f)));
}

/**
 * @returns {{ ok:boolean, violations:Array<{file:string, rule:string, detail:string}>,
 *             checked:string[], error?:string }}
 */
function auditRepo(root) {
  const snippetFile = path.join(root, SNIPPET_PATH);
  let snippet;
  try {
    snippet = fs.readFileSync(snippetFile, "utf8");
  } catch (err) {
    return { ok: false, error: `cannot read ${SNIPPET_PATH}: ${err.message}` };
  }

  const violations = [];
  const checked = [];

  const mode = fs.statSync(snippetFile).mode & 0o777;
  if (!(mode & 0o111)) {
    violations.push({
      file: SNIPPET_PATH,
      rule: "R0-not-executable",
      detail: `mode ${mode.toString(8)} — the E2E executes this file, so it must be executable`,
    });
  }

  const block = expectedBlock(snippet);
  for (const rel of REGISTERED_DOCS) {
    let text;
    try {
      text = fs.readFileSync(path.join(root, rel), "utf8");
    } catch {
      continue; // registered, not required to exist yet
    }
    checked.push(rel);
    const blocks = countOccurrences(text, MARKER);
    if (blocks !== 1) {
      violations.push({
        file: rel,
        rule: "R1-block-count",
        detail: `${blocks} canonical-install block(s) — expected exactly 1`,
      });
      continue;
    }
    if (!text.includes(block)) {
      violations.push({
        file: rel,
        rule: "R2-block-drift",
        detail: `transclusion block is not byte-identical to ${SNIPPET_PATH}`,
      });
    }
  }

  const hits = scanForCitations(root);
  if (hits === null) {
    violations.push({
      file: SNIPPET_PATH,
      rule: "R3-scan-unavailable",
      detail: "git grep is unavailable — the unregistered-citation scan could not run",
    });
  } else {
    for (const file of hits) {
      if (!REGISTERED_DOCS.includes(file)) {
        violations.push({
          file,
          rule: "R3-unregistered-citation",
          detail: "carries a canonical-install block but is not a registered citing document",
        });
      }
    }
  }

  const sources = scanCommandCandidates(root);
  if (sources === null) {
    violations.push({
      file: SNIPPET_PATH,
      rule: "R4-scan-unavailable",
      detail: "git grep is unavailable — the retyped-command scan could not run",
    });
  } else {
    for (const file of sources) {
      if (isCommandScanExempt(file)) continue;
      let text;
      try {
        text = fs.readFileSync(path.join(root, file), "utf8");
      } catch {
        continue;
      }
      if (RETYPED_COMMAND.test(text)) {
        violations.push({
          file,
          rule: "R4-retyped-install-command",
          detail: `retypes the install command — render it from the estate-facts seam so ${SNIPPET_PATH} stays the one source`,
        });
      }
    }
  }

  return { ok: violations.length === 0, violations, checked };
}

function main(argv) {
  const root = path.resolve(argv[2] || process.env.CLAUDE_PROJECT_DIR || process.cwd());
  const result = auditRepo(root);

  if (result.error) {
    console.error(`check-install-snippet: ${root}: ${result.error}`);
    return 2;
  }
  if (!result.ok) {
    const structural = result.violations.some(
      (v) => v.rule === "R3-scan-unavailable" || v.rule === "R4-scan-unavailable",
    );
    for (const v of result.violations) {
      console.error(`${v.file}: ${v.rule}: ${v.detail}`);
    }
    console.error(`check-install-snippet: FAIL — ${result.violations.length} violation(s)`);
    return structural ? 2 : 1;
  }

  console.log(
    `check-install-snippet: OK — ${result.checked.length}/${REGISTERED_DOCS.length} registered ` +
      `document(s) present, each transcluding ${SNIPPET_PATH} byte-identically; ` +
      "0 unregistered citations; 0 retyped commands in .ts/.tsx",
  );
  return 0;
}

if (require.main === module) {
  process.exit(main(process.argv));
}

module.exports = {
  SNIPPET_PATH,
  REGISTERED_DOCS,
  BEGIN,
  END,
  MARKER,
  COMMAND_SEED,
  RETYPED_COMMAND,
  COMMAND_SCAN_EXEMPT_PREFIXES,
  expectedBlock,
  scanForCitations,
  scanCommandCandidates,
  isCommandScanExempt,
  auditRepo,
  main,
};
