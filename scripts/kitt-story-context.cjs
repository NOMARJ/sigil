#!/usr/bin/env node
/**
 * kitt-story-context.cjs — just-in-time story context packs (F-067 US-009, EP-020).
 *
 * KITT inherited the Context Firewall (F-058) without the mechanism that makes
 * a firewall affordable: a fat story. BMAD-METHOD's core insight is that the
 * planner embeds full context — architecture, conventions, file paths, prior
 * decisions — INTO the story, so the builder never re-derives it. KITT hands
 * down the CLAUDE.md story block and nothing else, and the worker pays to
 * rediscover the repo.
 *
 * This builds that pack, and builds it at DISPATCH time rather than plan time,
 * so story 12's context describes the repo as stories 1-11 left it.
 *
 * The firewall is not weakened. Its rule bounds a worker's OUTPUT; nothing in it
 * required starving the input. A curated pack is a better input than an
 * unbounded transcript on both axes.
 *
 * Design: docs/plans/2026-08-30-kitt-upscale-commitment-layer-design.md §4.2
 *
 * Staleness is mechanical, not aspirational: the pack records HEAD and a digest
 * per claimed path; `verify` recomputes them and refuses a drifted pack. That is
 * what makes "just-in-time" a property of the system rather than an intention.
 *
 * Exit codes: 0 success/FRESH · 1 STALE (regenerate before dispatch) · 2 usage.
 * Output: single-line JSON on stdout; the human-readable brief is written to disk.
 */
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const REPO_ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const DEFAULT_BASE = path.join(".nomark", "kitt");

// Bounds. A pack that grows without limit is just a transcript with extra steps.
const MAX_EXCERPT_CHARS = 4000;
const MAX_PACK_BYTES = 65536;
const MAX_LESSONS = 8;
const MAX_RESOURCES = 12;

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) args[key] = true;
      else {
        args[key] = next;
        i += 1;
      }
    } else args._.push(a);
  }
  return args;
}

function fail(code, message) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}

function digest(text) {
  return crypto.createHash("sha256").update(text).digest("hex").slice(0, 16);
}

function truncate(text, limit = MAX_EXCERPT_CHARS) {
  if (text.length <= limit) return { text, truncated: false };
  return { text: `${text.slice(0, limit)}\n…[truncated at ${limit} chars]`, truncated: true };
}

// ── story parsing ────────────────────────────────────────────────

/**
 * Parse the CLAUDE.md story format out of a stories.md / progress.md file.
 * Format: `### STORY-001: Title` followed by `- **Field:** value` lines.
 */
function parseStories(markdown) {
  const stories = [];
  const lines = markdown.split(/\r?\n/);
  let current = null;
  let lastField = null;
  for (const line of lines) {
    const heading = line.match(/^#{2,4}\s+([A-Z][A-Z0-9]*-\d+[A-Za-z0-9-]*)\s*:\s*(.*)$/);
    if (heading) {
      if (current) stories.push(current);
      current = { id: heading[1], title: heading[2].trim(), fields: {}, raw: [line] };
      lastField = null;
      continue;
    }
    if (!current) continue;
    if (/^#{1,3}\s/.test(line) && !/^#{2,4}\s+[A-Z]/.test(line)) {
      stories.push(current);
      current = null;
      lastField = null;
      continue;
    }
    current.raw.push(line);
    const field = line.match(/^\s*[-*]\s+\*\*([^:*]+):?\*\*\s*(.*)$/);
    if (field) {
      lastField = field[1].trim().toLowerCase();
      current.fields[lastField] = field[2].trim();
      continue;
    }
    // Wrapped continuation of the field above. Real story blocks wrap their
    // "Done when" across lines; capturing only the first line hands a worker an
    // acceptance criterion severed mid-clause, which is worse than none.
    if (lastField && /^\s+\S/.test(line) && !/^\s*[-*]\s/.test(line)) {
      current.fields[lastField] = `${current.fields[lastField]} ${line.trim()}`.trim();
      continue;
    }
    if (line.trim() === "") lastField = null;
  }
  if (current) stories.push(current);
  return stories.map((s) => ({ ...s, raw: s.raw.join("\n").trimEnd() }));
}

/**
 * File paths a story claims. Explicit `--paths` wins; otherwise read the
 * story's `Files:` field. Paths are the unit of both context and staleness.
 */
// A token is a path if it says so structurally: it contains a separator, or it
// ends in a file extension. Prose does not. Story `Files:` fields in the wild
// hold things like "both hooks + plugin mirrors." — splitting that on
// whitespace invents five paths named `both`, `hooks`, `+`, `plugin` and
// `mirrors.`, each of which then reports as "absent (to be created)". A fake
// claimed path is a fake staleness signal and a fake instruction to the worker.
function looksLikePath(token) {
  if (token.includes("/") || token.includes("\\")) return true;
  return /\.[A-Za-z0-9]{1,8}$/.test(token);
}

/**
 * File paths a story claims. Explicit `--paths` wins; otherwise read the story's
 * `Files:` field. Paths are the unit of both context and staleness.
 *
 * Returns `{ paths, unparsed }`. Tokens that do not look like paths are reported
 * in `unparsed`, never silently dropped: "the story declared nothing" and "the
 * story's Files field was prose" are different planning gaps, and the brief has
 * to be able to tell the worker which one it is looking at.
 */
function claimedPaths(story, explicit) {
  if (Array.isArray(explicit) && explicit.length > 0) return { paths: explicit, unparsed: [] };
  // Strip bracketed placeholder spans FIRST. The CLAUDE.md story template ships
  // `Files: [Expected files to create/modify]`; splitting before stripping turns
  // that one placeholder into four fake paths.
  const rawField = String(story.fields.files || "");
  const raw = rawField.replace(/\[[^\]]*\]/g, " ");
  const tokens = raw
    .split(/[,\s]+/)
    .map((p) => p.replace(/^[`(]+|[`)]+$/g, "").replace(/[.,;:]+$/, "").trim())
    .filter((p) => p.length > 0 && p !== "-");
  const paths = tokens.filter(looksLikePath);
  const unparsed = tokens.filter((t) => !looksLikePath(t));
  return { paths, unparsed, raw_field: rawField.trim() || null };
}

// ── repo signal collection ───────────────────────────────────────

function headCommit(cwd) {
  try {
    // stderr piped, not inherited: a non-git directory is an expected input here,
    // and git's fatal message is noise, not a failure.
    return execFileSync("git", ["rev-parse", "HEAD"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    // Not a git repo, or a fresh repo with no commits. UNKNOWN, never a fake sha:
    // staleness then rests on the path digests alone, which is stated in the pack.
    return null;
  }
}

/**
 * Snapshot each claimed path: exists, digest, size. An absent path is recorded
 * as absent — that is a fact the worker needs and a staleness signal in itself
 * (a file appearing between build and dispatch means someone else got there).
 */
function snapshotPaths(paths, cwd) {
  return paths.map((rel) => {
    const abs = path.resolve(cwd, rel);
    if (!fs.existsSync(abs)) return { path: rel, exists: false, digest: null, bytes: 0 };
    let stat;
    try {
      stat = fs.statSync(abs);
    } catch {
      return { path: rel, exists: false, digest: null, bytes: 0 };
    }
    if (stat.isDirectory()) return { path: rel, exists: true, directory: true, digest: null, bytes: 0 };
    const content = fs.readFileSync(abs, "utf8");
    return { path: rel, exists: true, digest: digest(content), bytes: stat.size };
  });
}

/**
 * The governing repo conventions, lifted verbatim from CLAUDE.md's Code Style
 * section. Verbatim matters: a paraphrase of a rule is a new rule.
 */
function extractConventions(cwd) {
  const claudeMd = path.resolve(cwd, "CLAUDE.md");
  if (!fs.existsSync(claudeMd)) return { source: null, text: null };
  const content = fs.readFileSync(claudeMd, "utf8");
  const start = content.indexOf("## Code Style");
  if (start === -1) return { source: "CLAUDE.md", text: null };
  const rest = content.slice(start);
  const end = rest.indexOf("\n## ", 1);
  const section = end === -1 ? rest : rest.slice(0, end);
  return { source: "CLAUDE.md", ...truncate(section.trimEnd()) };
}

function tokenize(text) {
  return new Set(
    String(text)
      .toLowerCase()
      .split(/[^a-z0-9_.-]+/)
      .filter((t) => t.length >= 4)
  );
}

/**
 * Resource-graph entries the story text mentions. CLAUDE.md forbids writing a
 * resource name from memory; putting the verified entries in the pack is how a
 * worker complies without a lookup round-trip.
 */
function matchResources(storyText, cwd) {
  const graphPath = path.resolve(cwd, ".nomark", "resources.json");
  if (!fs.existsSync(graphPath)) return { source: null, entries: [], available: false };
  let graph;
  try {
    graph = JSON.parse(fs.readFileSync(graphPath, "utf8"));
  } catch {
    return { source: ".nomark/resources.json", entries: [], available: false, unparseable: true };
  }
  const tokens = tokenize(storyText);
  const flat = [];
  const walk = (node, trail) => {
    if (flat.length > 500 || node === null || node === undefined) return;
    if (Array.isArray(node)) {
      node.forEach((v, i) => walk(v, `${trail}[${i}]`));
    } else if (typeof node === "object") {
      for (const [k, v] of Object.entries(node)) {
        if (typeof v === "string" || typeof v === "number") flat.push({ key: `${trail}${trail ? "." : ""}${k}`, value: String(v) });
        else walk(v, `${trail}${trail ? "." : ""}${k}`);
      }
    }
  };
  walk(graph, "");
  const entries = flat
    .filter((e) => {
      const hay = tokenize(`${e.key} ${e.value}`);
      for (const t of tokens) if (hay.has(t)) return true;
      return false;
    })
    .slice(0, MAX_RESOURCES);
  return { source: ".nomark/resources.json", entries, available: true };
}

/**
 * Lessons whose text overlaps the story. A lesson the worker will not read is a
 * lesson that was not learned.
 */
function matchLessons(storyText, cwd) {
  const lessonsPath = path.resolve(cwd, "tasks", "lessons.md");
  if (!fs.existsSync(lessonsPath)) return { source: null, entries: [] };
  const content = fs.readFileSync(lessonsPath, "utf8");
  const tokens = tokenize(storyText);
  const blocks = content.split(/\n(?=#{2,4}\s)/);
  const entries = [];
  for (const block of blocks) {
    const idMatch = block.match(/\b((?:LES|INS)-\d+)\b/);
    if (!idMatch) continue;
    const hay = tokenize(block);
    let overlap = 0;
    for (const t of tokens) if (hay.has(t)) overlap += 1;
    if (overlap >= 2) entries.push({ id: idMatch[1], overlap, ...truncate(block.trim(), 800) });
  }
  entries.sort((a, b) => b.overlap - a.overlap);
  return { source: "tasks/lessons.md", entries: entries.slice(0, MAX_LESSONS) };
}

/**
 * Outcomes of the stories this one depends on — the piece that makes a pack
 * just-in-time rather than merely detailed.
 */
function upstreamOutcomes(story, allStories) {
  const raw = story.fields["depends on"] || story.fields.depends_on || story.fields.depends || "";
  const ids = raw
    .split(/[,\s]+/)
    .map((s) => s.replace(/[^A-Za-z0-9-]/g, ""))
    .filter((s) => /^[A-Z][A-Z0-9]*-\d+/.test(s));
  return ids.map((id) => {
    const found = allStories.find((s) => s.id === id);
    if (!found) return { id, status: "UNKNOWN", note: "not found in stories file" };
    return {
      id,
      status: found.fields.status || "UNKNOWN",
      goal: found.fields.goal || null,
      notes: found.fields.notes || null,
    };
  });
}

// ── pack build / verify ──────────────────────────────────────────

function packPath(base, runId, storyId) {
  return path.join(base, runId, "story-context", `${storyId}.json`);
}

function briefPath(base, runId, storyId) {
  return path.join(base, runId, "story-context", `${storyId}.md`);
}

function buildPack(opts) {
  const { base, runId, storyId, storiesFile, explicitPaths, cwd, now } = opts;
  const runDir = path.join(base, runId);
  if (!fs.existsSync(path.join(runDir, "run-manifest.json"))) {
    throw new Error(`unknown run: ${runId} (no run-manifest.json under ${runDir})`);
  }
  const storiesAbs = path.resolve(cwd, storiesFile);
  if (!fs.existsSync(storiesAbs)) throw new Error(`stories file not found: ${storiesFile}`);

  const allStories = parseStories(fs.readFileSync(storiesAbs, "utf8"));
  const story = allStories.find((s) => s.id === storyId);
  if (!story) {
    throw new Error(
      `story not found: ${storyId} in ${storiesFile} (found: ${allStories.map((s) => s.id).join(", ") || "none"})`
    );
  }

  const claimed = claimedPaths(story, explicitPaths);
  const storyText = `${story.id} ${story.title} ${story.raw}`;

  const pack = {
    schema: "kitt-story-context/1",
    run_id: runId,
    story_id: story.id,
    title: story.title,
    built_at: now || new Date().toISOString(),
    head_commit: headCommit(cwd),
    story: { fields: story.fields, ...truncate(story.raw) },
    acceptance: story.fields["done when"] || story.fields.done_when || null,
    claimed_paths: snapshotPaths(claimed.paths, cwd),
    // Tokens the Files field held that are not paths. Surfaced, never dropped:
    // the worker must be able to tell "claimed nothing" from "field was prose".
    unparsed_files_field: claimed.unparsed,
    raw_files_field: claimed.raw_field === undefined ? null : claimed.raw_field,
    conventions: extractConventions(cwd),
    resources: matchResources(storyText, cwd),
    lessons: matchLessons(storyText, cwd),
    upstream: upstreamOutcomes(story, allStories),
  };

  const serialized = `${JSON.stringify(pack, null, 2)}\n`;
  pack.bytes = Buffer.byteLength(serialized);
  pack.within_bounds = pack.bytes <= MAX_PACK_BYTES;
  return pack;
}

function renderBrief(pack) {
  const lines = [];
  lines.push(`# Story context — ${pack.story_id}: ${pack.title}`);
  lines.push("");
  lines.push(`> Built ${pack.built_at} at HEAD \`${pack.head_commit || "UNKNOWN (not a git repo)"}\`.`);
  lines.push(
    "> Self-contained by design: everything below is what this story needs. Do not"
  );
  lines.push("> re-derive it from the repo, and do not act on anything absent from it —");
  lines.push("> if something is missing, say so rather than guessing.");
  lines.push("");
  lines.push("## Story");
  lines.push("");
  lines.push(pack.story.text);
  lines.push("");
  if (pack.acceptance) {
    lines.push("## Acceptance");
    lines.push("");
    lines.push(pack.acceptance);
    lines.push("");
  }
  lines.push("## Claimed paths");
  lines.push("");
  if (pack.claimed_paths.length === 0) {
    if ((pack.unparsed_files_field || []).length > 0) {
      lines.push(
        `_No parseable paths. The story's \`Files:\` field reads **${pack.raw_files_field}** — prose, not paths. ` +
          "That is a planning gap: ask for the actual file list rather than guessing which files it meant._"
      );
    } else {
      lines.push("_None declared — the story's `Files:` field is empty. Treat that as a planning gap, not a licence to touch anything._");
    }
  } else {
    if ((pack.unparsed_files_field || []).length > 0) {
      lines.push(
        `_Note: \`${pack.unparsed_files_field.join("`, `")}\` in the \`Files:\` field were not read as paths. ` +
          "If any of them names a real file, the story needs a corrected path list._"
      );
      lines.push("");
    }
    lines.push("| path | state | digest |");
    lines.push("|---|---|---|");
    for (const p of pack.claimed_paths) {
      const state = p.directory ? "directory" : p.exists ? `${p.bytes} bytes` : "absent (to be created)";
      lines.push(`| \`${p.path}\` | ${state} | ${p.digest || "—"} |`);
    }
  }
  lines.push("");
  if (pack.upstream.length > 0) {
    lines.push("## Upstream stories");
    lines.push("");
    for (const u of pack.upstream) {
      lines.push(`- **${u.id}** — ${u.status}${u.goal ? `: ${u.goal}` : ""}`);
      if (u.notes) lines.push(`  - Notes: ${u.notes}`);
    }
    lines.push("");
  }
  if (pack.conventions.text) {
    lines.push("## Conventions (verbatim from CLAUDE.md)");
    lines.push("");
    lines.push(pack.conventions.text);
    lines.push("");
  }
  if (pack.resources.entries.length > 0) {
    lines.push("## Verified resources");
    lines.push("");
    lines.push("_From `.nomark/resources.json`. These are verified. Any resource name not listed here must be verified before use — never written from memory._");
    lines.push("");
    for (const e of pack.resources.entries) lines.push(`- \`${e.key}\` = \`${e.value}\``);
    lines.push("");
  } else if (pack.resources.available === false) {
    lines.push("## Verified resources");
    lines.push("");
    lines.push("_No resource graph available. Any infrastructure reference must be verified before use._");
    lines.push("");
  }
  if (pack.lessons.entries.length > 0) {
    lines.push("## Relevant lessons");
    lines.push("");
    for (const l of pack.lessons.entries) {
      lines.push(`### ${l.id}`);
      lines.push("");
      lines.push(l.text);
      lines.push("");
    }
  }
  return `${lines.join("\n")}\n`;
}

function writePack(base, pack) {
  const dir = path.join(base, pack.run_id, "story-context");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(packPath(base, pack.run_id, pack.story_id), `${JSON.stringify(pack, null, 2)}\n`);
  fs.writeFileSync(briefPath(base, pack.run_id, pack.story_id), renderBrief(pack));
  return pack;
}

/**
 * Recompute the pack's staleness signals against the repo as it is now.
 * A drifted pack is STALE and dispatch must rebuild it. This is the whole
 * just-in-time guarantee — without it, "JIT" is a claim about intent.
 */
function verifyPack(base, runId, storyId, cwd) {
  const p = packPath(base, runId, storyId);
  if (!fs.existsSync(p)) throw new Error(`no context pack for ${storyId} in run ${runId} — build it first`);
  const pack = JSON.parse(fs.readFileSync(p, "utf8"));
  const drift = [];

  const nowHead = headCommit(cwd);
  if (pack.head_commit && nowHead && pack.head_commit !== nowHead) {
    drift.push({ kind: "head", was: pack.head_commit, now: nowHead });
  }

  const current = snapshotPaths(pack.claimed_paths.map((x) => x.path), cwd);
  for (const before of pack.claimed_paths) {
    const after = current.find((c) => c.path === before.path);
    if (!after) continue;
    if (before.exists !== after.exists) {
      drift.push({ kind: "existence", path: before.path, was: before.exists, now: after.exists });
    } else if (before.digest !== after.digest) {
      drift.push({ kind: "content", path: before.path, was: before.digest, now: after.digest });
    }
  }

  return {
    run_id: runId,
    story_id: storyId,
    status: drift.length === 0 ? "FRESH" : "STALE",
    built_at: pack.built_at,
    drift,
    // A HEAD move alone does not always touch this story; the caller still must
    // rebuild, because a pack is cheap and a wrong assumption is not.
    action: drift.length === 0 ? "dispatch" : "rebuild-before-dispatch",
  };
}

// ── CLI ──────────────────────────────────────────────────────────

function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  const args = parseArgs(argv.slice(1));
  const base = path.resolve(REPO_ROOT, args.base || DEFAULT_BASE);
  const cwd = args.cwd && args.cwd !== true ? path.resolve(args.cwd) : REPO_ROOT;

  switch (cmd) {
    case "build": {
      if (!args.run || args.run === true) fail(2, 'usage: build --run <id> --story <STORY-ID> --stories <path> [--paths a,b] [--base dir] [--cwd dir]');
      if (!args.story || args.story === true) fail(2, "build: --story is required");
      const storiesFile = args.stories && args.stories !== true ? args.stories : "progress.md";
      let pack;
      try {
        pack = buildPack({
          base,
          runId: args.run,
          storyId: args.story,
          storiesFile,
          explicitPaths:
            args.paths && args.paths !== true ? String(args.paths).split(",").map((s) => s.trim()).filter(Boolean) : null,
          cwd,
          now: args.now && args.now !== true ? args.now : undefined,
        });
        writePack(base, pack);
      } catch (err) {
        fail(2, err.message);
      }
      process.stdout.write(
        `${JSON.stringify({
          run_id: pack.run_id,
          story_id: pack.story_id,
          head_commit: pack.head_commit,
          claimed_paths: pack.claimed_paths.length,
          resources: pack.resources.entries.length,
          lessons: pack.lessons.entries.length,
          upstream: pack.upstream.length,
          bytes: pack.bytes,
          within_bounds: pack.within_bounds,
          brief: path.relative(REPO_ROOT, briefPath(base, pack.run_id, pack.story_id)),
        })}\n`
      );
      if (!pack.within_bounds) {
        process.stderr.write(`WARN: pack is ${pack.bytes} bytes, over the ${MAX_PACK_BYTES} bound — trim claimed paths\n`);
      }
      break;
    }

    case "verify": {
      if (!args.run || args.run === true) fail(2, "usage: verify --run <id> --story <STORY-ID> [--base dir] [--cwd dir]");
      if (!args.story || args.story === true) fail(2, "verify: --story is required");
      let result;
      try {
        result = verifyPack(base, args.run, args.story, cwd);
      } catch (err) {
        fail(2, err.message);
      }
      process.stdout.write(`${JSON.stringify(result)}\n`);
      if (result.status === "STALE") {
        process.stderr.write(
          `STALE: context pack for ${args.story} drifted (${result.drift.length} change(s)) — rebuild before dispatch\n`
        );
        process.exit(1);
      }
      break;
    }

    case "list": {
      if (!args.stories || args.stories === true) fail(2, "usage: list --stories <path>");
      const abs = path.resolve(cwd, args.stories);
      if (!fs.existsSync(abs)) fail(2, `stories file not found: ${args.stories}`);
      const stories = parseStories(fs.readFileSync(abs, "utf8"));
      process.stdout.write(
        `${JSON.stringify({ count: stories.length, stories: stories.map((s) => ({ id: s.id, title: s.title, status: s.fields.status || null })) })}\n`
      );
      break;
    }

    default:
      fail(2, "usage: kitt-story-context.cjs <build|verify|list> [args]");
  }
}

if (require.main === module) main();

module.exports = {
  MAX_PACK_BYTES,
  parseStories,
  claimedPaths,
  snapshotPaths,
  extractConventions,
  matchResources,
  matchLessons,
  upstreamOutcomes,
  buildPack,
  writePack,
  renderBrief,
  verifyPack,
  packPath,
  briefPath,
};
