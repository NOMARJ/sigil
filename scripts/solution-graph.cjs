#!/usr/bin/env node
"use strict";

/**
 * solution-graph.cjs — derive a structured graph projection from SOLUTION.md,
 * validate it against the live .nomark/graph.json, and apply (reconcile) it.
 *
 * SOLUTION.md prose is canonical and human-authored. The graph is the DERIVED,
 * runtime-queryable structured data. This script makes the traceability graph a
 * faithful, self-healing projection of SOLUTION.md (EP-019 follow-up).
 *
 * Modes:
 *   derive   — parse SOLUTION.md → { nodes, edges } projection (epic/feature/insight
 *              nodes; contains / depends_on / evidenced_by edges; AC counts).
 *   validate — diff projection against live graph; assert ZERO dangling edges.
 *   apply    — merge projection into live graph, preserving story/commit nodes and
 *              their edges; materialize stub nodes for referenced linear/story ids
 *              so no edge endpoint dangles; back up before writing.
 */

const fs = require("fs");
const path = require("path");

const REPO_ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const DEFAULT_SOLUTION = path.join(REPO_ROOT, "SOLUTION.md");
const DEFAULT_GRAPH = path.join(REPO_ROOT, ".nomark", "graph.json");

// ---------------------------------------------------------------------------
// id helpers
// ---------------------------------------------------------------------------

const F_RE = /\bF-\d{1,4}\b/g;
const EP_RE = /\bEP-\d{1,4}\b/g;
const INS_RE = /\bINS-\d{1,4}\b/g;

function idType(id) {
  // keyed story ids (e.g. "F-064/STORY-001", "F-049/US-198") classify as story
  // and must be tested before the bare feature/epic prefixes.
  if (/\/(US|STORY)-\d/.test(id)) return "story";
  if (/^US-\d/.test(id)) return "story";
  if (/^EP-\d/.test(id)) return "epic";
  if (/^F-\d/.test(id)) return "feature";
  if (/^INS-\d/.test(id)) return "insight";
  if (/^NOM-\d/.test(id)) return "linear";
  return "unknown";
}

// ---------------------------------------------------------------------------
// status normalization
// ---------------------------------------------------------------------------

/**
 * Statuses in SOLUTION.md are messy:
 *   "DONE"
 *   "Approved (owner approval 2026-04-26)"
 *   "DONE — built + shipped 2026-05-24 (14/14 stories; ...)"
 * Take the segment before the first em-dash / en-dash / open paren, trimmed.
 * Returns { status, clean } where clean=false when the raw had trailing detail.
 */
function normalizeStatus(raw) {
  if (!raw) return { status: "", clean: false };
  const trimmed = raw.trim();
  const cut = trimmed.split(/\s+[—–-]\s+|\s*\(/)[0].trim();
  const clean = cut === trimmed && /^[A-Za-z][A-Za-z /]*$/.test(cut);
  return { status: cut || trimmed, clean };
}

// ---------------------------------------------------------------------------
// SOLUTION.md parsing
// ---------------------------------------------------------------------------

function readFileSafe(p) {
  if (!fs.existsSync(p)) throw new Error(`file not found: ${p}`);
  return fs.readFileSync(p, "utf8");
}

/**
 * Parse the "### Epic Registry" markdown table.
 * Columns: | ID | Epic | Status | Target | Features | Evidence |
 */
function parseEpicRegistry(text) {
  const epics = {};
  const lines = text.split(/\r?\n/);
  let inTable = false;
  let sawHeader = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^###\s+Epic Registry/.test(line)) {
      inTable = true;
      sawHeader = false;
      continue;
    }
    if (!inTable) continue;
    // table ends at next header or horizontal rule after we've seen rows
    if (/^#{2,3}\s/.test(line) || (/^---\s*$/.test(line) && sawHeader)) break;
    if (!/^\s*\|/.test(line)) continue;
    const cells = line.split("|").slice(1, -1).map((c) => c.trim());
    if (cells.length < 2) continue;
    // skip header + separator rows
    if (/^-+$/.test(cells[0].replace(/[:\s]/g, "")) || cells[0] === "") continue;
    if (cells[0] === "ID") {
      sawHeader = true;
      continue;
    }
    if (!/^EP-\d/.test(cells[0])) continue;
    sawHeader = true;
    const [id, name, statusRaw, target, featuresCell, evidenceCell] = cells;
    const { status, clean } = normalizeStatus(statusRaw);
    const features = (featuresCell || "").match(F_RE) || [];
    const evidenceInsights = (evidenceCell || "").match(INS_RE) || [];
    epics[id] = {
      id,
      type: "epic",
      name: (name || "").trim(),
      status,
      statusRaw: (statusRaw || "").trim(),
      statusClean: clean,
      target: (target || "").trim(),
      features: [...new Set(features)],
      evidenceInsights: [...new Set(evidenceInsights)],
    };
  }
  return epics;
}

/**
 * Parse the "## Part I.5 — Insight Registry" → "### Insight Statements" table.
 * Columns: | ID | Insight | Source | Confidence | Linked Epics |
 */
function parseInsightRegistry(text) {
  const insights = {};
  const lines = text.split(/\r?\n/);
  let inSection = false;
  let inTable = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^###\s+Insight Statements/.test(line)) {
      inSection = true;
      continue;
    }
    if (!inSection) continue;
    if (/^#{2,3}\s/.test(line)) break; // next subsection ends it
    if (!/^\s*\|/.test(line)) continue;
    const cells = line.split("|").slice(1, -1).map((c) => c.trim());
    if (cells.length < 2) continue;
    if (cells[0] === "ID") {
      inTable = true;
      continue;
    }
    if (/^-+$/.test(cells[0].replace(/[:\s]/g, ""))) continue;
    if (!/^INS-\d/.test(cells[0])) continue;
    inTable = true;
    const id = cells[0];
    insights[id] = {
      id,
      type: "insight",
      text: cells[1] || "",
      source: cells[2] || "",
      confidence: cells[3] || "",
    };
  }
  return insights;
}

const BOLD_FIELD_RE = /^\*\*([^:*]+):\*\*\s*(.*)$/;

/**
 * Parse "## Part IV — Feature Registry". Each feature is
 *   ### F-0XX · Title
 * followed by **Epic:**, **Status:**, optional blocks incl.
 * **Acceptance criteria...** (checkboxes), **Dependencies:** (bullets),
 * and inline Evidence references (INS-XXX).
 */
function parseFeatureRegistry(text) {
  const features = {};
  const lines = text.split(/\r?\n/);

  // locate Feature Registry section bounds
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    if (/^##\s+Part IV\b/.test(lines[i]) || /^##\s+.*Feature Registry/.test(lines[i])) {
      start = i;
      break;
    }
  }
  if (start === -1) start = 0;

  // collect feature header line indices
  const heads = [];
  for (let i = start; i < lines.length; i++) {
    const m = lines[i].match(/^###\s+(F-\d{1,4})\s*[·.\-]\s*(.+)$/);
    if (m) heads.push({ index: i, id: m[1], title: m[2].trim() });
  }

  for (let h = 0; h < heads.length; h++) {
    const head = heads[h];
    const end = h + 1 < heads.length ? heads[h + 1].index : lines.length;
    const block = lines.slice(head.index + 1, end);

    const feature = {
      id: head.id,
      type: "feature",
      title: head.title,
      epic: "",
      status: "",
      statusRaw: "",
      statusClean: true,
      deps: { features: [], epics: [], insights: [] },
      acs_total: 0,
      acs_done: 0,
      parseWarnings: [],
    };

    // section state machine within the block
    let section = null; // "ac" | "deps" | "other"
    for (let j = 0; j < block.length; j++) {
      const line = block[j];
      const fieldMatch = line.match(BOLD_FIELD_RE);
      if (fieldMatch) {
        const key = fieldMatch[1].trim().toLowerCase();
        const val = fieldMatch[2].trim();
        if (key === "epic") {
          const ep = val.match(EP_RE);
          feature.epic = ep ? ep[0] : val;
        } else if (key === "status") {
          const norm = normalizeStatus(val);
          feature.status = norm.status;
          feature.statusRaw = val;
          feature.statusClean = norm.clean;
        }
        // section transitions
        if (/^acceptance criteria/.test(key)) section = "ac";
        else if (key === "dependencies") section = "deps";
        else section = "other";
        // Evidence references can live on field lines too (Status/Linear/etc.)
        for (const ins of val.match(INS_RE) || []) {
          if (!feature.deps.insights.includes(ins)) feature.deps.insights.push(ins);
        }
        continue;
      }

      if (section === "ac") {
        const cb = line.match(/^\s*-\s*\[( |x|X)\]/);
        if (cb) {
          feature.acs_total += 1;
          if (cb[1].toLowerCase() === "x") feature.acs_done += 1;
        }
      } else if (section === "deps") {
        // dependency bullets: "- F-026 / F-032 (...) — ..."
        for (const f of line.match(F_RE) || []) {
          if (f !== feature.id && !feature.deps.features.includes(f)) {
            feature.deps.features.push(f);
          }
        }
        for (const ep of line.match(EP_RE) || []) {
          if (ep !== feature.epic && !feature.deps.epics.includes(ep)) {
            feature.deps.epics.push(ep);
          }
        }
        for (const ins of line.match(INS_RE) || []) {
          if (!feature.deps.insights.includes(ins)) feature.deps.insights.push(ins);
        }
      }
    }

    if (!feature.epic) feature.parseWarnings.push("missing Epic field");
    if (!feature.statusRaw) feature.parseWarnings.push("missing Status field");
    if (!feature.statusClean) feature.parseWarnings.push("status did not normalize cleanly");
    features[feature.id] = feature;
  }

  return features;
}

// ---------------------------------------------------------------------------
// derive — build the projection
// ---------------------------------------------------------------------------

function derive(solutionText) {
  const epics = parseEpicRegistry(solutionText);
  const insights = parseInsightRegistry(solutionText);
  const features = parseFeatureRegistry(solutionText);

  const nodes = {};
  for (const ep of Object.values(epics)) {
    nodes[ep.id] = { type: "epic", name: ep.name, status: ep.status, target: ep.target };
  }
  for (const ins of Object.values(insights)) {
    nodes[ins.id] = { type: "insight", text: ins.text };
  }
  for (const f of Object.values(features)) {
    nodes[f.id] = {
      type: "feature",
      title: f.title,
      status: f.status,
      epic: f.epic,
      acs_total: f.acs_total,
      acs_done: f.acs_done,
    };
  }

  const edges = [];
  const seen = new Set();
  const addEdge = (from, to, rel) => {
    if (!from || !to) return;
    if (!nodes[from] || !nodes[to]) return; // only emit when both endpoints are real nodes
    const key = `${from}|${to}|${rel}`;
    if (seen.has(key)) return;
    seen.add(key);
    edges.push({ from, to, rel });
  };

  // contains: epic → feature. Source of truth = each feature's Epic field,
  // unioned with the Epic Registry Features column.
  for (const f of Object.values(features)) {
    if (f.epic) addEdge(f.epic, f.id, "contains");
  }
  for (const ep of Object.values(epics)) {
    for (const fid of ep.features) addEdge(ep.id, fid, "contains");
  }

  // depends_on: feature → feature (and feature → epic) from Dependencies block.
  for (const f of Object.values(features)) {
    for (const dep of f.deps.features) addEdge(f.id, dep, "depends_on");
    for (const dep of f.deps.epics) addEdge(f.id, dep, "depends_on");
  }

  // evidenced_by: epic → insight (Evidence column) + feature → insight (refs).
  for (const ep of Object.values(epics)) {
    for (const ins of ep.evidenceInsights) addEdge(ep.id, ins, "evidenced_by");
  }
  for (const f of Object.values(features)) {
    for (const ins of f.deps.insights) addEdge(f.id, ins, "evidenced_by");
  }

  return {
    nodes,
    edges,
    meta: {
      epics: Object.values(epics),
      features: Object.values(features),
      insights: Object.values(insights),
      counts: {
        epics: Object.keys(epics).length,
        features: Object.keys(features).length,
        insights: Object.keys(insights).length,
        contains: edges.filter((e) => e.rel === "contains").length,
        depends_on: edges.filter((e) => e.rel === "depends_on").length,
        evidenced_by: edges.filter((e) => e.rel === "evidenced_by").length,
      },
    },
  };
}

// ---------------------------------------------------------------------------
// graph io
// ---------------------------------------------------------------------------

function loadGraph(graphPath) {
  if (!fs.existsSync(graphPath)) {
    return { version: 1, $schema: "nomark-graph-v1", description: "", nodes: {}, edges: [] };
  }
  const g = JSON.parse(readFileSafe(graphPath));
  g.nodes = g.nodes || {};
  g.edges = g.edges || [];
  return g;
}

function danglingEdges(graph) {
  const ids = new Set(Object.keys(graph.nodes));
  return graph.edges.filter((e) => !ids.has(e.from) || !ids.has(e.to));
}

// ---------------------------------------------------------------------------
// validate
// ---------------------------------------------------------------------------

function validate(projection, graph) {
  const graphFeatures = new Set(
    Object.keys(graph.nodes).filter((k) => graph.nodes[k].type === "feature")
  );
  const graphEpics = new Set(
    Object.keys(graph.nodes).filter((k) => graph.nodes[k].type === "epic")
  );
  const projFeatures = new Set(
    Object.keys(projection.nodes).filter((k) => projection.nodes[k].type === "feature")
  );
  const projEpics = new Set(
    Object.keys(projection.nodes).filter((k) => projection.nodes[k].type === "epic")
  );

  const missingFeatures = [...projFeatures].filter((f) => !graphFeatures.has(f)).sort();
  const extraFeatures = [...graphFeatures].filter((f) => !projFeatures.has(f)).sort();
  const missingEpics = [...projEpics].filter((e) => !graphEpics.has(e)).sort();
  const extraEpics = [...graphEpics].filter((e) => !projEpics.has(e)).sort();

  const dangling = danglingEdges(graph);

  const ok = dangling.length === 0;
  return {
    ok,
    missingFeatures,
    extraFeatures,
    missingEpics,
    extraEpics,
    dangling: dangling.map((e) => `${e.from} -${e.rel}-> ${e.to}`),
    danglingCount: dangling.length,
  };
}

// ---------------------------------------------------------------------------
// apply — merge projection into the live graph
// ---------------------------------------------------------------------------

const DERIVED_RELS = new Set(["contains", "depends_on", "evidenced_by"]);

function mergeNode(existing, derived) {
  if (!existing) return { ...derived };
  // Field-level union. Derived (SOLUTION.md) wins on title/name/status/epic/ac
  // counts; existing (commit-linker) wins on runtime fields it owns.
  const out = { ...existing };
  for (const [k, v] of Object.entries(derived)) {
    if (k === "started" || k === "shipped" || k === "prd") continue; // preserve runtime
    out[k] = v;
  }
  // keep runtime fields from existing if derived lacks them
  for (const k of ["started", "shipped", "prd", "linear_id", "raw_id", "hash", "message", "date"]) {
    if (existing[k] !== undefined && out[k] === undefined) out[k] = existing[k];
  }
  return out;
}

function apply(projection, graph) {
  const stats = {
    nodesAdded: 0,
    nodesMerged: 0,
    edgesAdded: 0,
    danglingDropped: 0,
    stubsLinear: 0,
    stubsStory: 0,
    storyNodesPreserved: 0,
    commitNodesPreserved: 0,
  };

  // 1. Merge derived nodes (union fields; never clobber story/commit nodes).
  for (const [id, dnode] of Object.entries(projection.nodes)) {
    const existing = graph.nodes[id];
    if (existing && (existing.type === "story" || existing.type === "commit")) {
      // a derived id should never collide with a story/commit; skip defensively
      continue;
    }
    if (existing) stats.nodesMerged += 1;
    else stats.nodesAdded += 1;
    graph.nodes[id] = mergeNode(existing, dnode);
  }

  // 2. Merge derived edges (add-missing; never pre-clear a rel type).
  const edgeKey = (e) => `${e.from}|${e.to}|${e.rel}`;
  const existingEdgeKeys = new Set(graph.edges.map(edgeKey));
  for (const e of projection.edges) {
    if (existingEdgeKeys.has(edgeKey(e))) continue;
    graph.edges.push({ ...e });
    existingEdgeKeys.add(edgeKey(e));
    stats.edgesAdded += 1;
  }

  // 3. Materialize stub nodes for any edge endpoint that still isn't a node.
  //    These referents are asserted by commit-linker edges (tracked_in→NOM,
  //    resolves→NOM, shipped_by→US) that must NOT be lost. Stubbing the
  //    referent is normalization (the edge already asserts it), not fabrication.
  const ids = new Set(Object.keys(graph.nodes));
  const endpointsNeeded = new Set();
  for (const e of graph.edges) {
    if (!ids.has(e.from)) endpointsNeeded.add(e.from);
    if (!ids.has(e.to)) endpointsNeeded.add(e.to);
  }
  for (const id of endpointsNeeded) {
    const t = idType(id);
    if (t === "linear") {
      graph.nodes[id] = { type: "linear", id };
      stats.stubsLinear += 1;
    } else if (t === "story") {
      // do not guess which F-0XX/US-XXX a bare US-XXX maps to; stub the referent
      graph.nodes[id] = { type: "story", title: "", status: "", stub: true, raw_id: id };
      stats.stubsStory += 1;
    } else {
      // unknown referent type — leave it; it will be dropped as dangling below
    }
  }

  // 4. Drop any remaining dangling edges (endpoints we could not resolve/stub).
  const idsAfter = new Set(Object.keys(graph.nodes));
  const before = graph.edges.length;
  graph.edges = graph.edges.filter((e) => idsAfter.has(e.from) && idsAfter.has(e.to));
  stats.danglingDropped = before - graph.edges.length;

  stats.storyNodesPreserved = Object.values(graph.nodes).filter(
    (n) => n.type === "story" && !n.stub
  ).length;
  stats.commitNodesPreserved = Object.values(graph.nodes).filter(
    (n) => n.type === "commit"
  ).length;

  graph.last_rebuilt = new Date().toISOString();
  return stats;
}

// ---------------------------------------------------------------------------
// rebuild — wholesale, deterministic graph from ALL canonical sources
// ---------------------------------------------------------------------------

// Story ref regex — MUST match the commit-linker's storyRefs regex exactly.
const STORY_REF_RE = /(?:US|STORY|ADV|SEP|AUDIT)-\d+/g;
// Linear / feature / epic refs from commit messages. Word-bounded + digit-capped
// so substrings like "BRF-2026" or "UTF-8" don't mint garbage F-2026 / F-8 nodes
// (the legacy linker's unbounded /F-\d+/g did — rebuild is now the single writer,
// so correctness beats bug-for-bug parity).
const LINEAR_REF_RE = /\bNOM-\d+\b/g;
const COMMIT_F_RE = /\bF-\d{1,4}\b/g;

// A heading line that names a feature context (e.g. "## Active Feature: F-065 …",
// "### F-049: Hosted Sync …"). Used to track the nearest-preceding feature for a
// story block. Excludes story headings (handled separately) so an "### US-… (F-1)"
// line never registers as a feature heading.
const FEATURE_HEADING_RE = /^#{2,4}\s+.*?\bF-(\d{1,4})\b/;
// A story heading: "### US-001: …", "#### STORY-002 …", "### ADV-3 …".
const STORY_HEADING_RE = /^#{3,4}\s+((?:US|STORY|ADV|SEP|AUDIT)-[0-9A-Za-z]+)\b/;
// **Status:** field within a story block.
const STATUS_FIELD_RE = /^\s*[-*]?\s*\*\*Status:\*\*\s*(.+?)\s*$/;

function normFeatureId(num) {
  return `F-${String(num).padStart(3, "0")}`;
}

/**
 * Parse story blocks from a progress.md-style document.
 * A story's feature = the nearest preceding feature heading (broadened to cover
 * both "## … Feature: F-0XX" and "### F-0XX: …" group headers). Status = the first
 * **Status:** field inside the block, normalized.
 * Returns array of { id, raw_id, title, status, feature } in document order.
 */
function parseProgressStories(text) {
  const lines = text.split(/\r?\n/);
  const out = [];
  let curFeature = "";

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const sm = line.match(STORY_HEADING_RE);
    if (sm) {
      const rawId = sm[1];
      // title = heading text after the id and optional ": " / " — " separator
      const after = line.replace(STORY_HEADING_RE, "").replace(/^[:\s—–-]+/, "").trim();
      // pull status from the block before the next heading
      let status = "";
      for (let j = i + 1; j < lines.length; j++) {
        if (/^#{1,6}\s/.test(lines[j])) break;
        const stm = lines[j].match(STATUS_FIELD_RE);
        if (stm) {
          status = normalizeStatus(stm[1]).status;
          break;
        }
      }
      out.push({ raw_id: rawId, title: after, status, feature: curFeature });
      continue;
    }
    const fm = line.match(FEATURE_HEADING_RE);
    if (fm) curFeature = normFeatureId(fm[1]);
  }
  return out;
}

/**
 * Read ALL commits via git log. Each entry { hash, subject }.
 * hash uses %h (abbreviated, matching the linker's `git rev-parse --short`).
 */
function readCommits(repoRoot) {
  const { execSync } = require("child_process");
  let raw;
  try {
    raw = execSync("git log --format=%h%x09%s", { cwd: repoRoot, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  } catch {
    return [];
  }
  const commits = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line) continue;
    const tab = line.indexOf("\t");
    if (tab === -1) {
      commits.push({ hash: line.trim(), subject: "" });
    } else {
      commits.push({ hash: line.slice(0, tab).trim(), subject: line.slice(tab + 1) });
    }
  }
  return commits;
}

/**
 * Wholesale deterministic graph construction from ALL canonical sources.
 *   - SOLUTION.md (via derive): epic/feature/insight nodes + contains/depends_on/evidenced_by.
 *   - progress.md + progress-archive.md: story nodes + tracked_in (story→feature).
 *   - git log: commit nodes + contributes_to (commit→feature) + shipped_by (story→commit)
 *     + resolves (commit→linear). Edge directions match the commit-linker hook.
 *   - Zero dangling: any unresolved ref endpoint is materialized as a minimal stub.
 * Returns a fully-formed graph object; deterministic given identical inputs.
 */
function rebuild({ solutionText, progressTexts, commits }) {
  const projection = derive(solutionText);

  // 1. nodes object seeded from the SOLUTION.md projection (epic/feature/insight).
  const nodes = {};
  for (const [id, n] of Object.entries(projection.nodes)) nodes[id] = { ...n };

  // edges: start with SOLUTION.md-derived edges (already gated to real endpoints).
  const edges = [];
  const seen = new Set();
  const addEdge = (from, to, rel) => {
    if (!from || !to) return;
    const key = `${from}|${to}|${rel}`;
    if (seen.has(key)) return;
    seen.add(key);
    edges.push({ from, to, rel });
  };
  for (const e of projection.edges) addEdge(e.from, e.to, e.rel);

  // 2. story nodes from progress docs. Key = "<feature>/<raw_id>" when a feature
  //    context is known (matches live F-064/STORY-001 keying), else bare raw_id.
  //    Dedupe by key; first occurrence wins (active progress.md is read first).
  //    Maintain a resolver: raw_id -> set of full story keys (for commit linking).
  const storyKeysByRaw = new Map();
  const registerStory = (key, rawId) => {
    if (!storyKeysByRaw.has(rawId)) storyKeysByRaw.set(rawId, new Set());
    storyKeysByRaw.get(rawId).add(key);
  };
  for (const text of progressTexts) {
    for (const s of parseProgressStories(text)) {
      const key = s.feature ? `${s.feature}/${s.raw_id}` : s.raw_id;
      if (!nodes[key]) {
        nodes[key] = {
          type: "story",
          title: s.title,
          status: s.status,
          feature: s.feature,
          raw_id: s.raw_id,
        };
      }
      registerStory(key, s.raw_id);
      if (s.feature) addEdge(key, s.feature, "tracked_in");
    }
  }

  // 3. commit nodes + edges from git log. Directions match commit-linker:
  //    story→commit "shipped_by", commit→feature "contributes_to", commit→linear "resolves".
  for (const c of commits) {
    const commitId = `commit:${c.hash}`;
    nodes[commitId] = { type: "commit", hash: c.hash, subject: c.subject };

    const storyRefs = c.subject.match(STORY_REF_RE) || [];
    const featureRefs = c.subject.match(COMMIT_F_RE) || [];
    const linearRefs = c.subject.match(LINEAR_REF_RE) || [];

    for (const ref of storyRefs) {
      // resolve raw ref to scoped story key(s): exact, "<feat>/<ref>", or raw_id match
      const matches = [];
      const set = storyKeysByRaw.get(ref);
      if (set) for (const k of set) matches.push(k);
      // also catch keys that end with /ref but were registered under a different raw map entry
      if (matches.length === 0) {
        for (const k of Object.keys(nodes)) {
          if (nodes[k].type === "story" && (k === ref || k.endsWith(`/${ref}`) || nodes[k].raw_id === ref)) {
            matches.push(k);
          }
        }
      }
      if (matches.length > 0) {
        for (const sid of matches) addEdge(sid, commitId, "shipped_by");
      } else {
        addEdge(ref, commitId, "shipped_by"); // stubbed below
      }
    }
    for (const ref of featureRefs) addEdge(commitId, ref, "contributes_to");
    for (const ref of linearRefs) addEdge(commitId, ref, "resolves");
  }

  // 4. Materialize stub nodes for any edge endpoint not yet a node — never dangle,
  //    never fabricate titles/status. Stub type from idType; unknown → dropped.
  const ids = new Set(Object.keys(nodes));
  const needed = new Set();
  for (const e of edges) {
    if (!ids.has(e.from)) needed.add(e.from);
    if (!ids.has(e.to)) needed.add(e.to);
  }
  for (const id of needed) {
    const t = idType(id);
    if (t === "linear") {
      nodes[id] = { type: "linear", id };
    } else if (t === "story") {
      nodes[id] = { type: "story", title: "", status: "", stub: true, raw_id: id };
    } else if (t === "feature") {
      nodes[id] = { type: "feature", stub: true };
    }
    // unknown referent → leave unstubbed; edge dropped in the dangling sweep
  }

  // 5. Drop any still-dangling edge (endpoint we could neither resolve nor stub).
  const idsAfter = new Set(Object.keys(nodes));
  const liveEdges = edges.filter((e) => idsAfter.has(e.from) && idsAfter.has(e.to));

  // 6. Deterministic ordering: nodes sorted by id, edges by from|to|rel.
  const sortedNodes = {};
  for (const id of Object.keys(nodes).sort()) sortedNodes[id] = nodes[id];
  liveEdges.sort((a, b) => {
    const ka = `${a.from}|${a.to}|${a.rel}`;
    const kb = `${b.from}|${b.to}|${b.rel}`;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });

  return {
    version: 1,
    $schema: "nomark-graph-v1",
    description: "Traceability graph — deterministic projection of SOLUTION.md + progress + git log",
    nodes: sortedNodes,
    edges: liveEdges,
  };
}

// ---------------------------------------------------------------------------
// cli
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        args[key] = next;
        i++;
      } else args[key] = true;
    } else args._.push(a);
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const mode = args._[0];
  const solutionPath = args.solution || DEFAULT_SOLUTION;
  const graphPath = args.graph || DEFAULT_GRAPH;
  const asJson = !!args.json;

  if (!mode || !["derive", "validate", "apply", "rebuild"].includes(mode)) {
    console.error("usage: solution-graph.cjs <derive|validate|apply|rebuild> [--solution p] [--graph p] [--json]");
    process.exit(2);
  }

  const solutionText = readFileSafe(solutionPath);

  if (mode === "rebuild") {
    // repo root for git log + progress files: explicit --repo, else derived from
    // the graph path (.nomark/graph.json → repo root), else REPO_ROOT.
    const repoRoot = args.repo || (graphPath ? path.dirname(path.dirname(graphPath)) : REPO_ROOT);
    const progressPath = args.progress || path.join(repoRoot, "progress.md");
    const archivePath = args.archive || path.join(repoRoot, "progress-archive.md");
    const progressTexts = [];
    for (const p of [progressPath, archivePath]) {
      if (fs.existsSync(p)) progressTexts.push(fs.readFileSync(p, "utf8"));
    }
    const commits = readCommits(repoRoot);
    const graph = rebuild({ solutionText, progressTexts, commits });

    // back up existing graph (timestamped) before wholesale replace
    let backupPath = null;
    if (fs.existsSync(graphPath)) {
      backupPath = `${graphPath}.bak-${Date.now()}`;
      fs.copyFileSync(graphPath, backupPath);
    }
    fs.mkdirSync(path.dirname(graphPath), { recursive: true });
    fs.writeFileSync(graphPath, JSON.stringify(graph, null, 2) + "\n");

    // self-validate against the freshly-written graph
    const projection = derive(solutionText);
    const result = validate(projection, graph);

    const typeCounts = {};
    for (const n of Object.values(graph.nodes)) typeCounts[n.type] = (typeCounts[n.type] || 0) + 1;
    const relCounts = {};
    for (const e of graph.edges) relCounts[e.rel] = (relCounts[e.rel] || 0) + 1;

    if (asJson) {
      console.log(JSON.stringify({
        nodeCount: Object.keys(graph.nodes).length,
        edgeCount: graph.edges.length,
        nodesByType: typeCounts,
        edgesByRel: relCounts,
        danglingAfter: result.danglingCount,
        backup: backupPath ? path.basename(backupPath) : null,
      }, null, 2));
    } else {
      console.log(`rebuild: ${Object.keys(graph.nodes).length} nodes, ${graph.edges.length} edges`);
      console.log(`nodes by type: ${JSON.stringify(typeCounts)}`);
      console.log(`edges by rel: ${JSON.stringify(relCounts)}`);
      console.log(`dangling AFTER rebuild: ${result.danglingCount}`);
      if (backupPath) console.log(`backup at ${path.basename(backupPath)}`);
    }
    process.exit(result.danglingCount === 0 ? 0 : 1);
  }

  const projection = derive(solutionText);

  if (mode === "derive") {
    if (asJson) {
      console.log(JSON.stringify({ nodes: projection.nodes, edges: projection.edges }, null, 2));
    } else {
      const c = projection.meta.counts;
      console.log(`derive: ${c.epics} epics, ${c.features} features, ${c.insights} insights`);
      console.log(`edges: contains=${c.contains} depends_on=${c.depends_on} evidenced_by=${c.evidenced_by}`);
      const dirty = projection.meta.features.filter((f) => f.parseWarnings.length);
      if (dirty.length) {
        console.log(`features with parse warnings (${dirty.length}):`);
        for (const f of dirty) console.log(`  ${f.id}: ${f.parseWarnings.join("; ")} [status raw: "${f.statusRaw}"]`);
      } else {
        console.log("all features parsed cleanly");
      }
    }
    return;
  }

  const graph = loadGraph(graphPath);

  if (mode === "validate") {
    const result = validate(projection, graph);
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`validate: graph has ${result.danglingCount} dangling edges`);
      console.log(`features in SOLUTION.md missing from graph (${result.missingFeatures.length}): ${result.missingFeatures.join(", ") || "none"}`);
      console.log(`features in graph not in SOLUTION.md (${result.extraFeatures.length}): ${result.extraFeatures.join(", ") || "none"}`);
      console.log(`epics missing from graph (${result.missingEpics.length}): ${result.missingEpics.join(", ") || "none"}`);
      console.log(`epics in graph not in SOLUTION.md (${result.extraEpics.length}): ${result.extraEpics.join(", ") || "none"}`);
      if (result.danglingCount) {
        console.log("dangling edges:");
        for (const d of result.dangling.slice(0, 50)) console.log(`  ${d}`);
        if (result.dangling.length > 50) console.log(`  ... +${result.dangling.length - 50} more`);
      }
    }
    process.exit(result.ok ? 0 : 1);
  }

  if (mode === "apply") {
    // back up first
    const backupPath = `${graphPath}.bak-${Date.now()}`;
    if (fs.existsSync(graphPath)) fs.copyFileSync(graphPath, backupPath);
    const stats = apply(projection, graph);
    const remaining = danglingEdges(graph);
    fs.writeFileSync(graphPath, JSON.stringify(graph, null, 2) + "\n");
    if (asJson) {
      console.log(JSON.stringify({ stats, danglingAfter: remaining.length, backup: backupPath }, null, 2));
    } else {
      console.log(`apply: backup at ${path.basename(backupPath)}`);
      console.log(`nodes added=${stats.nodesAdded} merged=${stats.nodesMerged}`);
      console.log(`edges added=${stats.edgesAdded} dangling dropped=${stats.danglingDropped}`);
      console.log(`stubs: linear=${stats.stubsLinear} story=${stats.stubsStory}`);
      console.log(`preserved: story nodes=${stats.storyNodesPreserved} commit nodes=${stats.commitNodesPreserved}`);
      console.log(`dangling edges AFTER apply: ${remaining.length}`);
    }
    process.exit(remaining.length === 0 ? 0 : 1);
  }
}

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(`error: ${err.message}`);
    process.exit(2);
  }
}

module.exports = {
  derive,
  validate,
  apply,
  rebuild,
  parseProgressStories,
  readCommits,
  loadGraph,
  danglingEdges,
  normalizeStatus,
  parseEpicRegistry,
  parseInsightRegistry,
  parseFeatureRegistry,
  idType,
  mergeNode,
};
