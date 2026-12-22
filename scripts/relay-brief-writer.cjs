#!/usr/bin/env node
/**
 * Relay Brief Writer
 * Constructs a valid continuation brief from live session state.
 * Called by autopilot at context boundaries.
 *
 * Usage:
 *   node scripts/relay-brief-writer.cjs --feature <slug> --prd <path> --depth <n> [--session <id>]
 *
 * Reads: progress.md, .nomark/metrics/trust/score.json, .nomark/config.json
 * Writes: .nomark/briefs/relay-{date}-{slug}-d{depth}.json
 * Validates against: .nomark/schemas/continuation-brief.json
 *
 * Part of F-032 — Relay Runtime
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const { decideAuthority, levelForScore } = require("./lib/authority.cjs");

const ROOT = process.cwd();

// F-073 SEC-US-003 — secrets egress redaction at the relay-brief write boundary.
// Loading is defensive and redaction is fail-open: a redaction fault must never
// block the brief write (a blocked relay is worse than a logged leak).
let _secure;
let _secureTried = false;
function loadSecure() {
  if (_secureTried) return _secure;
  _secureTried = true;
  try {
    _secure = require("../../../../secure/src/redact/index.ts");
  } catch {
    _secure = null;
  }
  return _secure;
}

// F-074 SEC-US-011 — DLP classification at the same relay-brief write
// boundary as the P1 secrets redaction above. Fail-open, loud: never blocks
// the brief write; see dlp/scan/boundary.ts for the block-verdict fallback.
let _secureDlp;
let _secureDlpTried = false;
function loadSecureDlp() {
  if (_secureDlpTried) return _secureDlp;
  _secureDlpTried = true;
  try {
    _secureDlp = require("../../../../secure/src/dlp/scan/index.ts");
  } catch {
    _secureDlp = null;
  }
  return _secureDlp;
}

function parseArgs() {
  const args = process.argv.slice(2);
  const parsed = {};
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i].replace(/^--/, "");
    parsed[key] = args[i + 1];
  }
  return parsed;
}

function readJson(filePath, fallback) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return fallback;
  }
}

// Both PRD formats name the SOLUTION.md feature. A slug or Linear issue alone
// cannot identify it, and a PRD covering several features has no single ref.
function singleFeatureRef(values) {
  const refs = new Set();
  for (const value of values) {
    if (typeof value !== "string") return null;
    const label = value.trim();
    const match = label.match(/^(F-\d{3})(?:$|[ \t]+(?:[—–·-][ \t]|\())/);
    if (!match || label.match(/\bF-\d+/g).length !== 1) return null;
    refs.add(match[1]);
  }
  return refs.size === 1 ? [...refs][0] : null;
}

function readPrd(filePath) {
  const empty = { acceptanceCriteria: [], featureRef: null };
  let content;
  try {
    content = fs.readFileSync(filePath, "utf8").trimStart();
    if (!content.startsWith("# ")) {
      const prd = JSON.parse(content);
      const declarations = [prd.feature_id, prd.solutionFeature].filter(value => value != null);
      if (typeof prd.feature === "string" && /^F-\d/.test(prd.feature.trim())) declarations.push(prd.feature);
      return { acceptanceCriteria: prd.acceptance_criteria || [], featureRef: singleFeatureRef(declarations) };
    }
  } catch {
    return empty;
  }

  const declarations = [];
  for (const line of content.split(/\r?\n/)) {
    // Some PRDs place their metadata in the Introduction. Examples and later
    // sections can mention other features and do not declare the work ref.
    if (/^#{2,6}\s/.test(line) && !/^## Introduction\s*$/i.test(line)) break;
    if (/^\s*(?:```|~~~)/.test(line)) break;
    const field = line.match(/^\*\*Feature:\*\*[ \t]*(.*)$/);
    if (field) declarations.push(field[1]);
  }
  return { acceptanceCriteria: [], featureRef: singleFeatureRef(declarations) };
}

function hashFile(filePath) {
  try {
    const content = fs.readFileSync(filePath, "utf8");
    return crypto.createHash("sha256").update(content).digest("hex");
  } catch {
    return null;
  }
}

function parseProgressMd() {
  const progressPath = path.join(ROOT, "progress.md");
  const content = fs.readFileSync(progressPath, "utf8");
  const lines = content.split("\n");

  const stories = [];
  let currentStory = null;
  let statusLatched = false;
  let inProgressStory = null;

  for (const line of lines) {
    // Story headers: legacy `### US-001: Title [scope: trivial]` /
    // `### STORY-001: Title` and feature-scoped `### US-F040-003: Title [scope:complex]`.
    // Scope spacing is optional and trailing text inside [scope:...] is tolerated.
    const scopedMatch = line.match(/^### ((?:US|STORY)-[A-Za-z0-9-]+): (.+?) \[scope:\s*(\w+)[^\]]*\]/);
    const bareMatch = scopedMatch ? null : line.match(/^### ((?:US|STORY)-[A-Za-z0-9-]+): (.+?)\s*$/);
    const storyMatch = scopedMatch || bareMatch;
    if (storyMatch) {
      if (currentStory) stories.push(currentStory);
      currentStory = {
        id: storyMatch[1],
        title: scopedMatch ? storyMatch[2] : storyMatch[2].trim(),
        scope: scopedMatch ? storyMatch[3] : null,
        status: "TODO",
        linear_id: null,
        files: [],
        dependencies: [],
      };
      statusLatched = false;
      continue;
    }

    // Section boundary: any non-story heading (`### ` / `## ` / `# `) or `---`
    // separator ends the current story context so a later `**Status:**` line
    // (e.g. an unrelated `### RPT-GEN-001:` block, or sibling `#### ` sub-story)
    // cannot bleed onto the previous tracked story. Story-ID headers are handled
    // above, so this only fires for non-story boundaries.
    if (/^#{1,3} /.test(line) || /^---\s*$/.test(line)) {
      if (currentStory) stories.push(currentStory);
      currentStory = null;
      statusLatched = false;
      continue;
    }

    if (currentStory) {
      const statusMatch = !statusLatched && line.match(/\*\*Status:\*\* (\w[\w ]*)/);
      if (statusMatch) {
        currentStory.status = statusMatch[1].trim();
        statusLatched = true;
      }

      const linearMatch = line.match(/\*\*Linear:\*\* (NOM-\d+)/);
      if (linearMatch) currentStory.linear_id = linearMatch[1];

      const filesMatch = line.match(/\*\*Files:\*\* (.+)/);
      if (filesMatch) {
        currentStory.files = filesMatch[1]
          .split(",")
          .map(f => f.trim().replace(/`/g, ""))
          .filter(Boolean);
      }

      const depsMatch = line.match(/\*\*Dependencies:\*\* (.+)/);
      if (depsMatch) {
        currentStory.dependencies = depsMatch[1]
          .split(",")
          .map(d => d.trim())
          .filter(Boolean);
      }
    }
  }
  if (currentStory) stories.push(currentStory);

  const remaining = stories.filter(s => s.status === "TODO" || s.status === "IN PROGRESS" || s.status === "BLOCKED");
  inProgressStory = stories.find(s => s.status === "IN PROGRESS") || null;

  return { remaining, inProgressStory, allStories: stories };
}

function extractCapabilities(stories, config) {
  const caps = new Set(["filesystem", "git"]);

  for (const story of stories) {
    for (const file of story.files) {
      if (file.includes("hooks/") || file.includes("scripts/")) caps.add("local-toolchain:node");
      if (file.includes("docker") || file.includes("Docker")) caps.add("docker");
      if (file.includes("terraform") || file.includes(".tf")) caps.add("cloud-cli:azure");
    }

    const title = story.title.toLowerCase();
    if (title.includes("slack") || title.includes("notification")) caps.add("mcp:slack");
    if (title.includes("linear")) caps.add("mcp:linear");
    if (title.includes("n8n")) caps.add("mcp:n8n");
    if (title.includes("vercel") || title.includes("deploy")) caps.add("mcp:vercel");
    if (title.includes("approval") || title.includes("charter gate")) caps.add("interactive-approval");
  }

  return Array.from(caps);
}

function determineSpawnMechanism(capabilities, config) {
  const needsLocal = capabilities.some(c =>
    c === "docker" || c === "browser" || c === "interactive-approval"
  );

  if (needsLocal) {
    return {
      preferred: "cli_spawn",
      reason: "stories require local-only capabilities: " + capabilities.filter(c => c === "docker" || c === "browser" || c === "interactive-approval").join(", "),
      fallback: "brief_and_notify",
    };
  }

  const isTTY = process.stdout.isTTY;
  const ownerPresence = config.owner_presence?.detection === "tty" ? isTTY : false;

  if (ownerPresence) {
    return {
      preferred: "cli_spawn",
      reason: "owner present (TTY detected), CLI spawn for live visibility",
      fallback: "brief_and_notify",
    };
  }

  return {
    preferred: "cli_spawn",
    reason: "default to CLI spawn (RemoteTrigger not yet wired)",
    fallback: "brief_and_notify",
  };
}

function main() {
  const args = parseArgs();
  const featureSlug = args.feature;
  const prdPath = args.prd;
  const depth = parseInt(args.depth || "1", 10);
  const sessionId = args.session || `session-${Date.now()}`;

  if (!featureSlug || !prdPath) {
    process.stderr.write("Usage: relay-brief-writer.cjs --feature <slug> --prd <path> --depth <n>\n");
    process.exit(1);
  }

  const config = readJson(path.join(ROOT, ".nomark", "config.json"), {});
  const trustScore = readJson(path.join(ROOT, ".nomark", "metrics", "trust", "score.json"), { current: 0, autonomy_level: "restricted" });

  const maxDepthFull = config.relay?.max_depth_full || 5;
  const maxDepthSupervised = config.relay?.max_depth_supervised || 3;
  const trust = trustScore.current || 0;

  // The two trust thresholds this file used to spell out (>= 0.8, >= 0.5) are
  // now decided by scripts/lib/authority.cjs, the one pure authority function
  // (buzz pick 4). Only the depth NUMBERS stay here — those are relay policy
  // from .nomark/config.json, not authority. The gate is which of them applies.
  const canContinue = decideAuthority({ action: "relay-self-continuation", score: trust });
  const canGoDeep = decideAuthority({ action: "relay-extended-depth", score: trust });
  let maxDepth;
  if (canGoDeep.allowed) maxDepth = maxDepthFull;
  else if (canContinue.allowed) maxDepth = maxDepthSupervised;
  else maxDepth = 0;

  if (!canContinue.allowed) {
    process.stderr.write(
      `[RELAY] Trust ${trust} → ${levelForScore(trust)}, self-continuation needs ` +
      `${canContinue.minLevel} (CHARTER ${canContinue.charter}) — blocked. ` +
      `Writing brief as pending for manual pickup.\n`
    );
  }

  if (depth > maxDepth && maxDepth > 0) {
    process.stderr.write(`[RELAY] Depth ${depth} exceeds max ${maxDepth} for trust ${trust}. Writing brief as pending.\n`);
  }

  const { remaining, inProgressStory } = parseProgressMd();

  if (remaining.length === 0) {
    process.stderr.write("[RELAY] No remaining stories. Nothing to relay.\n");
    process.exit(0);
  }

  const fileHashes = {};
  for (const story of remaining) {
    for (const file of story.files) {
      const fullPath = path.join(ROOT, file);
      const hash = hashFile(fullPath);
      if (hash) fileHashes[file] = hash;
    }
  }

  const capabilities = extractCapabilities(remaining, config);
  const spawn = determineSpawnMechanism(capabilities, config);

  // F-072 US-006 — additive canvas orientation pointer, non-evidentiary.
  // null when no canvas was ever emitted for this feature.
  const canvasRefRelpath = path.join(".nomark", "canvas", `${featureSlug}.mmd`);
  const canvasRef = fs.existsSync(path.join(ROOT, canvasRefRelpath)) ? canvasRefRelpath : null;

  const { acceptanceCriteria, featureRef } = readPrd(path.join(ROOT, prdPath));

  const date = new Date().toISOString().split("T")[0];
  const briefId = `BRF-${date}-${featureSlug}`;
  const briefFileName = `relay-${date}-${featureSlug}-d${depth}.json`;
  const briefPath = path.join(ROOT, ".nomark", "briefs", briefFileName);

  const brief = {
    id: briefId,
    version: "2.0",
    created_at: new Date().toISOString(),
    created_by: sessionId,
    source: {
      repo: "nomark",
      session: sessionId,
      trigger: "context-boundary",
    },
    target: {
      repo: "nomark",
      capability: "fullstack",
    },
    intent: `Continue ${featureSlug} from ${inProgressStory ? inProgressStory.id : "next TODO story"}. ${remaining.length} stories remaining.`,
    type: "continuation",
    priority: "normal",
    acceptance_criteria: acceptanceCriteria,
    context: {
      linear_id: null,
      feature_ref: featureRef || "F-032",
      feature_ref_source: featureRef ? "prd" : "relay_runtime_fallback",
      prd_path: prdPath,
      related_commits: [],
      related_briefs: [],
      notes: `Relay depth ${depth}. Trust at relay: ${trust}. Mechanism: ${spawn.preferred}.` +
        (featureRef ? "" : " Work feature unknown. F-032 identifies the relay runtime."),
    },
    governance: {
      max_scope: "feature",
      requires_approval: [],
      charter_constraints: ["CHARTER II.4", "CHARTER II.5"],
    },
    // Was `trust < 0.5 ? "pending" : "pending"` — a branch on trust whose two
    // arms were the same string, so it never decided anything. Collapsed rather
    // than repaired: what the second arm was meant to be is not recoverable
    // from the code, and inventing one would change relay behaviour under the
    // cover of a refactor. A brief is written as pending at every trust level;
    // the trust gate above is what decides whether it may be self-claimed.
    status: "pending",
    claimed_by: null,
    claimed_at: null,
    completed_at: null,
    completion_ref: null,
    relay: {
      depth,
      max_depth: maxDepth,
      parent_session: sessionId,
      chain: [],
      required_capabilities: capabilities,
      preferred_mechanism: spawn.preferred,
      reason: spawn.reason,
      fallback: spawn.fallback,
      trust_at_relay: trust,
      enforcer_verdict: null,
      enforcer_notes: null,
    },
    resume: {
      remaining_stories: remaining.map(s => ({
        id: s.id,
        title: s.title,
        status: s.status,
        scope: s.scope,
        linear_id: s.linear_id,
        dependencies: s.dependencies,
      })),
      in_progress_story: inProgressStory
        ? {
            id: inProgressStory.id,
            current_state: "Story was IN PROGRESS when relay triggered",
            phase: "unknown",
            files_modified: inProgressStory.files,
            last_test_output: null,
          }
        : null,
      file_hashes: fileHashes,
      progress_md_snapshot: "progress.md",
      canvas_ref: canvasRef,
    },
  };

  const briefsDir = path.join(ROOT, ".nomark", "briefs");
  if (!fs.existsSync(briefsDir)) {
    fs.mkdirSync(briefsDir, { recursive: true });
  }

  let briefJson = JSON.stringify(brief, null, 2);
  const secure = loadSecure();
  if (secure) {
    // Redact any secret material that reached the brief via progress-derived
    // state before it persists; emit a content-free audit event. Fail-open.
    briefJson = secure.redactForBoundary(briefJson, "relay", {
      projectDir: ROOT,
      meta: { file: briefFileName },
    }).text;
  }
  const secureDlp = loadSecureDlp();
  if (secureDlp) {
    // DLP classification at the same boundary; fail-open, loud (see loader above).
    briefJson = secureDlp.dlpForBoundary(briefJson, "relay", { projectDir: ROOT }).output;
  }
  fs.writeFileSync(briefPath, briefJson);

  try {
    const schema = readJson(path.join(ROOT, ".nomark", "schemas", "continuation-brief.json"), null);
    if (schema) {
      const requiredFields = schema.required || [];
      const missing = requiredFields.filter(f => !(f in brief));
      if (missing.length > 0) {
        process.stderr.write(`[RELAY] Schema validation warning: missing fields: ${missing.join(", ")}\n`);
        process.exit(1);
      }

      const relayRequired = schema.properties?.relay?.required || [];
      const missingRelay = relayRequired.filter(f => !(f in brief.relay));
      if (missingRelay.length > 0) {
        process.stderr.write(`[RELAY] Schema validation warning: missing relay fields: ${missingRelay.join(", ")}\n`);
        process.exit(1);
      }

      const resumeRequired = schema.properties?.resume?.required || [];
      const missingResume = resumeRequired.filter(f => !(f in brief.resume));
      if (missingResume.length > 0) {
        process.stderr.write(`[RELAY] Schema validation warning: missing resume fields: ${missingResume.join(", ")}\n`);
        process.exit(1);
      }
    }
  } catch (e) {
    process.stderr.write(`[RELAY] Schema validation skipped: ${e.message}\n`);
  }

  process.stderr.write(
    `[RELAY] Brief written: ${briefFileName}\n` +
    `[RELAY] Stories remaining: ${remaining.length}\n` +
    `[RELAY] Trust: ${trust} | Depth: ${depth}/${maxDepth} | Mechanism: ${spawn.preferred}\n` +
    `[RELAY] Capabilities: ${capabilities.join(", ")}\n`
  );

  // The launcher contract, manual today. The relay successor spawn is retired
  // (scripts/wave-spawn.cjs), and the one registered `claude -p` launcher,
  // claude-harness/hooks/design-greenfield-trigger.cjs, exports
  // NOMARK_BRIEF_PATH for a greenfield brief with no relay leg — so no wired
  // path carries this brief anywhere. It reaches the successor's SessionStart
  // hook only if the lead exports this path by hand. Documented in
  // docs/reference/session-protocols.md and the relay skill; consumed by
  // observe-session-start.cjs#predecessorStamp.
  process.stderr.write(
    `successor launcher: export NOMARK_BRIEF_PATH=${briefPath} before the successor's SessionStart\n`
  );

  process.stdout.write(briefPath);
  process.exit(0);
}

main();
