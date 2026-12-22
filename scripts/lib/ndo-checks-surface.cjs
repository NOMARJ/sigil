"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const installSnippet = require("../check-install-snippet.cjs");
const installDocs = require("../check-install-docs.cjs");
const { runFinding, isGitRepo } = require("./ndo-check-core.cjs");

// ─────────── HR-028: focus gate — new stories trace to an ACTIVE epic ───────────
//
// NDO Task: "a bounded unit of intended work that requires one or more Decisions".
// The governing Decision is the owner-ratified Portfolio Focus Decision in
// SOLUTION.md; a story opened outside its ACTIVE epics is work without authority.
//
// Two properties are load-bearing and deliberate:
//   1. Severity INFO, message says WARN. buildRunReport() flips the verdict to
//      FAIL on any WARN, so a WARN here would block every branch that opens a
//      story. INFO is how "warn-level" is spelled in this checker (D-23); the
//      verdict rule is NOT changed, because that would silently downgrade
//      HR-001…HR-027.
//   2. Only blocks ADDED relative to the merge-base are gated. Editing an
//      existing story cannot fire this check — that removes the false-positive
//      source at the root rather than filtering it afterwards.
// The allowlist is read from SOLUTION.md at runtime (Focus Decision ACTIVE rows
// + the Part IV Feature→Epic registry) so it cannot drift from the ratified text.

const FOCUS_OVERRIDE_ENV = "NOMARK_FOCUS_GATE_OVERRIDE";
const FOCUS_AUDIT_PATH = path.join(".nomark", "audit", "focus-gate-overrides.jsonl");
const STORY_HEADING_RE = /^###\s+((?:STORY-)?[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)\s*:/;
const EPIC_ID_RE = /\bEP-\d+\b/g;
const FEATURE_ID_RE = /\bF-\d+\b/g;

/**
 * Read the scope decision of record: ACTIVE epic ids off the Portfolio Focus
 * Decision table, and the Part IV Feature → Epic map. Returns null when
 * SOLUTION.md is absent or names no ACTIVE epic (gate nothing rather than guess).
 */
function readFocusRegistry(root) {
  let text;
  try {
    text = fs.readFileSync(path.join(root, "SOLUTION.md"), "utf8");
  } catch {
    return null;
  }
  const activeEpics = new Set();
  const featureEpic = Object.create(null);
  let inFocus = false;
  let inRegistry = false;
  let feature = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^###\s+Portfolio Focus Decision\b/.test(line)) {
      inFocus = true;
      continue;
    }
    if (/^##\s/.test(line)) {
      inFocus = false;
      inRegistry = /^##\s+Part IV\b/.test(line);
    } else if (inFocus && /^###\s/.test(line)) {
      inFocus = false;
    }
    if (inFocus && line.startsWith("|") && /\bACTIVE\b/.test(line)) {
      for (const m of line.matchAll(EPIC_ID_RE)) activeEpics.add(m[0]);
    }
    if (inRegistry) {
      const heading = line.match(/^###\s+(F-\d+)\b/);
      if (heading) {
        feature = heading[1];
        continue;
      }
      const epic = feature && line.match(/^\*\*Epic:\*\*\s*(EP-\d+)\b/);
      if (epic) {
        featureEpic[feature] = epic[1];
        feature = null;
      }
    }
  }
  return activeEpics.size > 0 ? { activeEpics, featureEpic } : null;
}

/** Story blocks whose heading line is an ADDED line in the diff. */
function addedStoryBlocks(diffText) {
  const blocks = [];
  let current = null;
  for (const raw of String(diffText || "").split(/\r?\n/)) {
    if (raw.startsWith("+++")) continue;
    if (!raw.startsWith("+")) {
      current = null;
      continue;
    }
    const line = raw.slice(1);
    const heading = line.match(STORY_HEADING_RE);
    if (heading) {
      current = { id: heading[1], lines: [line] };
      blocks.push(current);
      continue;
    }
    if (current) current.lines.push(line);
  }
  return blocks.map((b) => ({ id: b.id, text: b.lines.join("\n") }));
}

function tracesToActiveEpic(text, registry) {
  for (const m of text.matchAll(EPIC_ID_RE)) {
    if (registry.activeEpics.has(m[0])) return true;
  }
  for (const m of text.matchAll(FEATURE_ID_RE)) {
    if (registry.activeEpics.has(registry.featureEpic[m[0]])) return true;
  }
  return false;
}

function overrideActor(root) {
  const res = spawnSync("git", ["config", "user.email"], { cwd: root, encoding: "utf8" });
  const email = res.status === 0 ? String(res.stdout).trim() : "";
  return email || process.env.NOMARK_SESSION_ID || process.env.USER || process.env.LOGNAME || "unknown";
}

/** A gate that can be turned off invisibly will be. Overrides are recorded, not obeyed silently. */
function recordFocusOverride(root, req, reason, stories) {
  const why = String(reason).trim();
  const record = { ts: new Date().toISOString(), reason: why, actor: overrideActor(root), stories };
  const out = [
    runFinding("INFO", "FOCUS_GATE_OVERRIDDEN", req, FOCUS_AUDIT_PATH, `WARN: focus gate overridden via ${FOCUS_OVERRIDE_ENV} by ${record.actor} — reason "${why}"; suppressed stories: ${stories.join(", ") || "none"}. Recorded in ${FOCUS_AUDIT_PATH}.`),
  ];
  if (why === "") {
    out.push(runFinding("INFO", "FOCUS_GATE_OVERRIDE_UNREASONED", req, FOCUS_AUDIT_PATH, `WARN: ${FOCUS_OVERRIDE_ENV} was set with an empty reason — an unexplained override is itself a finding.`));
  }
  try {
    fs.mkdirSync(path.join(root, path.dirname(FOCUS_AUDIT_PATH)), { recursive: true });
    fs.appendFileSync(path.join(root, FOCUS_AUDIT_PATH), `${JSON.stringify(record)}\n`);
  } catch (err) {
    out.push(runFinding("INFO", "FOCUS_OVERRIDE_UNRECORDED", req, FOCUS_AUDIT_PATH, `WARN: the override could not be recorded (${err.message}) — an unrecorded override is worse than no gate.`));
  }
  return out;
}

/** HR-028 (Task↔Decision): stories added since the merge-base cite an ACTIVE epic. */
function checkStoryEpicTrace(root, req) {
  if (!fs.existsSync(path.join(root, "progress.md"))) return [];
  if (!isGitRepo(root)) return [runFinding("INFO", "NO_GIT", req, ".", "not a git repository; no merge-base to gate added stories against.")];
  const registry = readFocusRegistry(root);
  if (!registry) return [runFinding("INFO", "NO_FOCUS_DECISION", req, "SOLUTION.md", "SOLUTION.md absent or names no ACTIVE epic; the allowlist cannot be derived, so nothing is gated.")];
  if (spawnSync("git", ["rev-parse", "--verify", "--quiet", "origin/main"], { cwd: root }).status !== 0) {
    return [runFinding("INFO", "NO_BASELINE", req, "origin/main", "origin/main is not present; cannot tell added stories from existing ones, so nothing is gated.")];
  }
  const diff = spawnSync("git", ["diff", "origin/main...HEAD", "--", "progress.md"], { cwd: root, encoding: "utf8" });
  if (diff.status !== 0) return [runFinding("INFO", "DIFF_FAILED", req, "progress.md", `git diff against origin/main failed: ${String(diff.stderr).trim()}`)];

  const untraced = addedStoryBlocks(diff.stdout).filter((b) => !tracesToActiveEpic(b.text, registry));
  const override = process.env[FOCUS_OVERRIDE_ENV];
  if (override !== undefined) return recordFocusOverride(root, req, override, untraced.map((b) => b.id));

  const active = [...registry.activeEpics].sort().join(" / ");
  return untraced.map((b) => runFinding(req.severity_if_violated, "STORY_OFF_FOCUS", req, `progress.md#${b.id}`, `WARN (registered at INFO so the gate records without blocking the verdict): story "${b.id}" is new relative to origin/main and traces to no ACTIVE epic (${active}) — cite the epic, or a Feature id that resolves to one, or set ${FOCUS_OVERRIDE_ENV}="<reason>".`));
}

// ───── HR-029: one canonical install command — transcluded, and executed ─────
//
// Evidence: a claim about what a reader runs is only evidence if the artefact that
// runs is the same artefact. docs/install/install.snippet.sh is that artefact; the
// citing documents transclude its bytes and the clean-machine E2E executes it.
//
// Conformance, not existence: a harness with no snippet file (a scaffolded project,
// the packaged harness) has nothing to conform to and stays silently clean. The two
// checkers own the rules; this requirement surfaces their violations in the
// conformance run rather than restating them in a third place.

const INSTALL_SNIPPET_REL = path.join("docs", "install", "install.snippet.sh");

/** HR-029 (Evidence): documented install command == executed install command. */
function checkCanonicalInstall(root, req) {
  if (!fs.existsSync(path.join(root, INSTALL_SNIPPET_REL))) return [];
  const out = [];
  const snippet = installSnippet.auditRepo(root);
  if (snippet.error) {
    out.push(runFinding(req.severity_if_violated, "INSTALL_SNIPPET_UNREADABLE", req, INSTALL_SNIPPET_REL, snippet.error));
  } else {
    for (const v of snippet.violations) {
      out.push(runFinding(req.severity_if_violated, "INSTALL_SNIPPET_DRIFT", req, v.file, `${v.rule}: ${v.detail}`));
    }
  }
  for (const v of installDocs.auditRepo(root).violations) {
    out.push(runFinding(req.severity_if_violated, "INSTALL_DOC_CRITERIA", req, `${v.file}:${v.line}`, `${v.rule}: ${v.text}`));
  }
  return out;
}

// ───── HR-030: the industry-token gate, proved in both directions ─────
//
// Verification anti-pattern (verification.md): "treating absence of failure as
// proof of success". A green scan line is evidence only if the same scan goes
// red on a known leak, so this check runs the tool twice and asserts both
// verdicts. Asserting only the clean run would restate the tool's own output
// while staying green if the matcher were narrowed or deleted — which is the
// exact vacuity the fixture exists to rule out.
//
// Conformance, not existence: a harness with no policy-packs tree (a scaffolded
// project, the packaged harness) has nothing to conform to and stays silently
// clean — the HR-029 precedent. Where the tree IS present, a stale scan root is
// the tool's own finding and is surfaced, not excused.

const PACK_NEGATIVE_SCAN_REL = path.join("standards", "policy-packs", "tools", "pack-negative-scan.cjs");
const PACK_LEAK_FIXTURE_REL = path.join("standards", "policy-packs", "__fixtures__", "industry-token-leak.ts");

function runPackScan(root, args) {
  const res = spawnSync(process.execPath, [path.join(root, PACK_NEGATIVE_SCAN_REL), ...args], { cwd: root, encoding: "utf8" });
  return { status: res.status, output: `${String(res.stdout || "")}${String(res.stderr || "")}` };
}

/** The scan's own blocked lines, capped — enough to act on without pasting the whole run. */
function packScanDetail(output) {
  const lines = output.split("\n").filter((l) => l.trim().startsWith("BLOCKED") || /:\d+: /.test(l));
  return lines.slice(0, 5).map((l) => l.trim()).join(" | ") || "(no detail printed)";
}

/** HR-030 (Verification): the industry-token scan is clean AND still fires on the seeded fixture. */
function checkPackNegativeScan(root, req) {
  if (!fs.existsSync(path.join(root, PACK_NEGATIVE_SCAN_REL))) return [];
  const out = [];

  const clean = runPackScan(root, []);
  if (clean.status !== 0) {
    out.push(runFinding(req.severity_if_violated, "INDUSTRY_TOKEN_IN_PROTOCOL", req, PACK_NEGATIVE_SCAN_REL, `pack-negative-scan exited ${clean.status} on the default scope (expected 0): ${packScanDetail(clean.output)}`));
  }

  const seeded = runPackScan(root, ["--include-fixtures"]);
  const namesFixture = seeded.output.includes(path.basename(PACK_LEAK_FIXTURE_REL));
  if (seeded.status !== 1 || !namesFixture) {
    out.push(runFinding(req.severity_if_violated, "NEGATIVE_SCAN_VACUOUS", req, PACK_LEAK_FIXTURE_REL, `pack-negative-scan --include-fixtures exited ${seeded.status} and ${namesFixture ? "named" : "did not name"} the seeded leak (expected exit 1 naming ${PACK_LEAK_FIXTURE_REL}) — the matcher no longer fires on a known leak, so the clean default run proves nothing.`));
  }

  return out;
}

// ───── HR-031: every command the governance surface names is claimed ─────
//
// The kernel orders the agent to run slash-commands. Until this check existed
// nothing verified that any of them resolved, and three (/tc, /contract,
// /refine) named nothing for months while sitting in an always-loaded file.
// This is the reader for that declaration.
//
// Scope is the INSTRUCTING surface only. Records — ADRs, evidence JSONL, dated
// plans — are history: a command name inside a 2026-04 decision record is what
// was true then, and rewriting it to match today falsifies the record. They are
// out of scope by construction, not by exception list.
const COMMAND_SURFACE_KERNEL = ["CLAUDE.md", "CHARTER.md"];
const COMMAND_SURFACE_DOCS = path.join("docs", "reference");

// Claude Code's own commands. Not skills, never resolvable in .claude/skills,
// and not this repo's to define. Sourced from docs/reference/session-protocols.md.
const CLI_BUILTIN_COMMANDS = new Set(["clear", "compact", "config", "effort", "goal", "help", "model", "resume"]);

/**
 * Command tokens named in a markdown file. Parses code spans rather than
 * regexing the raw text: prose like `.skip`/`.only`/`xit`/pytest-skip alternates
 * backticks, and a naive /`\/(\w+)/ match reads across a CLOSING backtick and
 * invents a command. Fenced blocks are stripped first — they are transcripts and
 * examples, not instructions.
 */
function extractCommandTokens(text) {
  const prose = text.replace(/```[\s\S]*?```/g, "");
  const parts = prose.split("`");
  const out = [];
  for (let i = 1; i < parts.length; i += 2) {
    const m = /^\/([a-z][a-z0-9-]*)\b/.exec(parts[i]);
    if (m) out.push(m[1]);
  }
  return out;
}

/** Every name each skill answers to: its directory, plus any declared aliases. */
function readSkillNameRegistry(root) {
  const skillsDir = path.join(root, ".claude", "skills");
  const direct = new Map(); // name → owning skill dir
  const aliased = new Map();
  let entries;
  try {
    entries = fs.readdirSync(skillsDir, { withFileTypes: true });
  } catch {
    return { direct, aliased };
  }
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const skillFile = path.join(skillsDir, e.name, "SKILL.md");
    if (!fs.existsSync(skillFile)) continue;
    direct.set(e.name, e.name);
    let head;
    try {
      head = fs.readFileSync(skillFile, "utf8").slice(0, 2000);
    } catch {
      continue;
    }
    const m = /^aliases:\s*\[([^\]]*)\]/m.exec(head);
    if (!m) continue;
    for (const raw of m[1].split(",")) {
      const alias = raw.trim().replace(/^["']|["']$/g, "");
      if (alias && !aliased.has(alias)) aliased.set(alias, e.name);
    }
  }
  return { direct, aliased };
}

/**
 * The reference docs sit beside the kernel, and the repo-root CLAUDE.md is a
 * symlink into packages/method/. Resolving the directory literally against the
 * repo root finds nothing and the docs half of this gate scans zero files while
 * still reporting clean — the vacuous-gate failure HR-030 exists to prevent.
 * So follow the kernel to its real home, and fall back to the literal path.
 */
function resolveReferenceDocsDir(root) {
  const candidates = [];
  const kernel = path.join(root, "CLAUDE.md");
  try {
    candidates.push(path.join(path.dirname(fs.realpathSync(kernel)), COMMAND_SURFACE_DOCS));
  } catch {
    /* no kernel here */
  }
  candidates.push(path.join(root, COMMAND_SURFACE_DOCS));
  for (const dir of candidates) {
    try {
      if (fs.statSync(dir).isDirectory()) return dir;
    } catch {
      /* try next */
    }
  }
  return null;
}

function commandSurfaceFiles(root) {
  const files = [];
  for (const rel of COMMAND_SURFACE_KERNEL) {
    if (fs.existsSync(path.join(root, rel))) files.push({ rel, kernel: true });
  }
  const docsDir = resolveReferenceDocsDir(root);
  if (docsDir) {
    for (const f of fs.readdirSync(docsDir).filter((x) => x.endsWith(".md")).sort()) {
      files.push({ rel: path.relative(root, path.join(docsDir, f)), abs: path.join(docsDir, f), kernel: false });
    }
  }
  return files;
}

/**
 * HR-031 (Explainability): every slash-command named in the instructing surface
 * resolves to a skill that claims it.
 *
 * Three outcomes, because "resolves" and "the model can invoke it" are different
 * properties and collapsing them would hide the more interesting failure:
 *   - directory or CLI builtin → clean.
 *   - claimed only by an `aliases:` entry → INFO. Documented and attributable,
 *     but the harness lists skills by directory, so the model cannot invoke the
 *     name as written. Honest status, not a pass.
 *   - claimed by nothing → the requirement's severity in the kernel (an order the
 *     agent cannot obey), WARN in reference docs (load-on-demand, not an order).
 */
function checkCommandsResolve(root, req) {
  const { direct, aliased } = readSkillNameRegistry(root);
  if (direct.size === 0) {
    return [runFinding("INFO", "NO_SKILLS_TREE", req, ".claude/skills", "no .claude/skills tree on disk; nothing to resolve against.")];
  }
  const out = [];
  const seenAlias = new Set();
  const surface = commandSurfaceFiles(root);
  // A gate that scans nothing reports clean. Say so instead.
  if (!surface.some((f) => f.kernel)) {
    out.push(runFinding("INFO", "NO_KERNEL_SURFACE", req, COMMAND_SURFACE_KERNEL.join(", "), "no kernel file on disk; the instructing surface is empty and this gate proves nothing here."));
  }
  if (!surface.some((f) => !f.kernel)) {
    out.push(runFinding("INFO", "NO_DOCS_SURFACE", req, COMMAND_SURFACE_DOCS, `no reference-docs directory resolved from the kernel or ${COMMAND_SURFACE_DOCS}; the load-on-demand surface went unscanned.`));
  }
  for (const { rel, abs, kernel } of surface) {
    let text;
    try {
      text = fs.readFileSync(abs || path.join(root, rel), "utf8");
    } catch {
      continue;
    }
    for (const name of new Set(extractCommandTokens(text))) {
      if (direct.has(name) || CLI_BUILTIN_COMMANDS.has(name)) continue;
      if (aliased.has(name)) {
        const key = `${name} ${rel}`;
        if (seenAlias.has(key)) continue;
        seenAlias.add(key);
        out.push(runFinding("INFO", "COMMAND_ALIAS_ONLY", req, rel, `"/${name}" is claimed only as an alias of "${aliased.get(name)}"; it is documented but has no skill directory, so it is not directly invocable.`));
        continue;
      }
      out.push(runFinding(kernel ? req.severity_if_violated : "WARN", "COMMAND_UNCLAIMED", req, rel, `"/${name}" is named in ${kernel ? "the always-loaded kernel" : "a reference doc"} but no skill directory or alias claims it.`));
    }
  }
  return out;
}

module.exports = {
  readFocusRegistry,
  addedStoryBlocks,
  tracesToActiveEpic,
  overrideActor,
  recordFocusOverride,
  checkStoryEpicTrace,
  checkCanonicalInstall,
  runPackScan,
  packScanDetail,
  checkPackNegativeScan,
  extractCommandTokens,
  readSkillNameRegistry,
  resolveReferenceDocsDir,
  commandSurfaceFiles,
  checkCommandsResolve,
  FOCUS_OVERRIDE_ENV,
  FOCUS_AUDIT_PATH,
  INSTALL_SNIPPET_REL,
  PACK_NEGATIVE_SCAN_REL,
  PACK_LEAK_FIXTURE_REL,
  CLI_BUILTIN_COMMANDS,
  COMMAND_SURFACE_KERNEL,
  COMMAND_SURFACE_DOCS,
};
