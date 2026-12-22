#!/usr/bin/env node
/**
 * Install-document criteria checker (STORY-KA1-004, D-09, OBJ-6).
 *
 * No install document may instruct a reader to touch a founder path or run a
 * workspace-relative command, and each may show the install command exactly once —
 * by transclusion of docs/install/install.snippet.sh.
 *
 *   C1  NO-FOUNDER-PATHS      whole file: no /Users/, /home/, NOMARK_PORTFOLIO_PATH,
 *                             CascadeProjects
 *   C2  NO-WORKSPACE-RELATIVE instruction regions only: no packages/, pnpm -w,
 *                             --workspace, rsync, ../
 *   C3  ONE-COMMAND-PATH      exactly one canonical-install transclusion block, and
 *                             no other install command in copyable text
 *
 * C2's scoping is the OBJ-6 mitigation. The blanket "no packages/ anywhere" rule is
 * unsatisfiable — pnpm-workspace.yaml lists packages/* members and the root README
 * must describe its own layout — so C2 polices only *instruction regions*: fenced
 * code blocks and the sections containing them. Prose is free.
 *
 * C3 counts install commands in copyable text (fenced blocks and inline code spans)
 * because that is what a reader copies; a description in prose is not a second
 * command path.
 *
 * The document list is the registered citing-document list owned by
 * check-install-snippet.cjs — one registry, not two. Registered documents that do
 * not exist yet are skipped.
 *
 * Exit codes:
 *   0  clean
 *   1  one or more violations (each printed with its line number)
 *   2  no registered document could be read (IO error)
 *
 * Usage:
 *   node scripts/check-install-docs.cjs            # repo root (or CLAUDE_PROJECT_DIR)
 *   node scripts/check-install-docs.cjs <root>     # an alternate root
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { REGISTERED_DOCS, MARKER, END } = require("./check-install-snippet.cjs");

const FOUNDER_RE = /\/Users\/|\/home\/|NOMARK_PORTFOLIO_PATH|CascadeProjects/;
const WORKSPACE_RE = /packages\/|pnpm\s+-w\b|--workspace|rsync|\.\.\//;
// The install command in any form: the registry name, a substituted source, or the
// parameterised snippet line itself.
const INSTALL_CMD_RE = /\bnpx\s+(?:--\S+\s+)*(?:"?\$\{PACKAGE_SOURCE[^}]*\}"?|\S*@nomark-ai\/method\b)/;
const FENCE_RE = /^\s*```/;
const HEADING_RE = /^#{1,6}\s/;
const INLINE_CODE_RE = /`([^`]+)`/g;

/** Per-line fence membership; fence delimiters count as inside their block. */
function fenceMap(lines) {
  const inFence = new Array(lines.length).fill(false);
  let open = false;
  lines.forEach((line, i) => {
    if (FENCE_RE.test(line)) {
      inFence[i] = true;
      open = !open;
      return;
    }
    inFence[i] = open;
  });
  return inFence;
}

/** Sections split on headings that are not inside a fence. */
function sectionRanges(lines, inFence) {
  const starts = [];
  lines.forEach((line, i) => {
    if (!inFence[i] && HEADING_RE.test(line)) starts.push(i);
  });
  if (starts.length === 0 || starts[0] !== 0) starts.unshift(0);
  return starts.map((start, i) => ({
    start,
    end: i + 1 < starts.length ? starts[i + 1] : lines.length,
  }));
}

/** Text a reader would copy: whole fenced lines, inline code spans elsewhere. */
function copyableText(line, isFenced) {
  if (isFenced) return line;
  const spans = [];
  for (const m of line.matchAll(INLINE_CODE_RE)) spans.push(m[1]);
  return spans.join("\n");
}

/**
 * @returns {{ ok:boolean, violations:Array<{line:number, rule:string, text:string}>,
 *             instructionSections:number }}
 */
function checkDocument(text) {
  const lines = text.split("\n");
  const inFence = fenceMap(lines);
  const violations = [];

  lines.forEach((line, i) => {
    if (FOUNDER_RE.test(line)) {
      violations.push({ line: i + 1, rule: "C1-founder-path", text: line.trim() });
    }
  });

  let instructionSections = 0;
  for (const { start, end } of sectionRanges(lines, inFence)) {
    let fenced = false;
    for (let i = start; i < end; i += 1) if (inFence[i]) { fenced = true; break; }
    if (!fenced) continue;
    instructionSections += 1;
    for (let i = start; i < end; i += 1) {
      if (WORKSPACE_RE.test(lines[i])) {
        violations.push({ line: i + 1, rule: "C2-workspace-relative", text: lines[i].trim() });
      }
    }
  }

  const beginAt = [];
  let endAt = -1;
  lines.forEach((line, i) => {
    if (line.includes(MARKER)) beginAt.push(i);
    if (line.includes(END)) endAt = i;
  });
  if (beginAt.length !== 1) {
    violations.push({
      line: beginAt.length ? beginAt[0] + 1 : 1,
      rule: "C3-block-count",
      text: `${beginAt.length} canonical-install block(s) — expected exactly 1`,
    });
  }
  const blockStart = beginAt.length === 1 ? beginAt[0] : -1;
  lines.forEach((line, i) => {
    if (blockStart !== -1 && i >= blockStart && i <= endAt) return;
    if (INSTALL_CMD_RE.test(copyableText(line, inFence[i]))) {
      violations.push({ line: i + 1, rule: "C3-extra-install-command", text: line.trim() });
    }
  });

  violations.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
  return { ok: violations.length === 0, violations, instructionSections };
}

/**
 * @returns {{ ok:boolean, violations:Array<{file:string, line:number, rule:string, text:string}>,
 *             checked:string[] }}
 */
function auditRepo(root) {
  const violations = [];
  const checked = [];
  for (const rel of REGISTERED_DOCS) {
    let text;
    try {
      text = fs.readFileSync(path.join(root, rel), "utf8");
    } catch {
      continue; // registered, not required to exist yet
    }
    checked.push(rel);
    for (const v of checkDocument(text).violations) violations.push({ file: rel, ...v });
  }
  return { ok: violations.length === 0, violations, checked };
}

function main(argv) {
  const root = path.resolve(argv[2] || process.env.CLAUDE_PROJECT_DIR || process.cwd());
  const result = auditRepo(root);

  if (result.checked.length === 0) {
    console.error(`check-install-docs: no registered install document found under ${root}`);
    return 2;
  }
  if (!result.ok) {
    for (const v of result.violations) {
      console.error(`${v.file}:${v.line}: ${v.rule}: ${v.text}`);
    }
    console.error(`check-install-docs: FAIL — ${result.violations.length} violation(s)`);
    return 1;
  }

  console.log(
    `check-install-docs: OK — ${result.checked.length} document(s): ` +
      "0 founder paths, 0 workspace-relative instructions, one command path each",
  );
  return 0;
}

if (require.main === module) {
  process.exit(main(process.argv));
}

module.exports = { checkDocument, fenceMap, sectionRanges, auditRepo, main };
