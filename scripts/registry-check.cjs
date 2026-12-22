#!/usr/bin/env node
// registry-check.cjs
//
// Keeps the v1 code skill-registry.json consistent with what is actually on
// disk under .claude/skills/ and .claude/agents/. The registry is what CODE
// PUSH publishes to the harness, and CODE PULL keys skills by basename(dir)
// and agents by basename(file) — so an entry whose name != its dir/file
// basename, a missing entry, or an orphan entry all break downstream pulls.
//
// This registry is NOT auto-maintained by any hook (the graph-portfolio-sync
// hook only auto-registers into the v2 nomark_v2/skill-registry.json). Run
// this deliberately after adding/removing/renaming a skill or agent; CI runs
// it in --check mode as a loud failure gate.
//
// Usage:
//   node scripts/registry-check.cjs           # fix mode (default): reconcile + write
//   node scripts/registry-check.cjs --check    # check only, exit 1 on drift, no writes
//
// Exit codes:
//   0  — fix: reconciled or no-op | check: clean
//   1  — check mode only: drift detected
//   2  — fatal error (registry/dirs missing, parse failure)

const { guardedWrite } = require("./lib/method-evolution-write.cjs");
const fs = require("fs");
const path = require("path");
const { audit: auditEnforcementClaims } = require("./enforcement-claims.cjs");

const CHECK = process.argv.includes("--check");
const ROOT = process.env.CLAUDE_PROJECT_DIR
  ? process.env.CLAUDE_PROJECT_DIR
  : path.resolve(__dirname, "..");

// Canonical v1 code registry: prefer the source-repo copy, fall back to a
// flat .claude/ layout (harness / downstream project).
function resolveBase() {
  // Source repo vendors the harness as claude-harness/ so nested .claude
  // discovery doesn't double-list skills (ADR-0013); .claude kept as fallback.
  for (const dir of ["claude-harness", ".claude"]) {
    const srcBase = path.join(ROOT, "nomark_v2", "code", dir);
    if (fs.existsSync(path.join(srcBase, "skill-registry.json"))) return srcBase;
  }
  for (const dir of ["claude-harness", ".claude"]) {
    const flat = path.join(ROOT, dir);
    if (fs.existsSync(path.join(flat, "skill-registry.json"))) return flat;
  }
  return null;
}

function frontmatter(content) {
  const m = content.match(/^---\n([\s\S]*?)\n---/);
  return m ? m[1] : "";
}

function fmField(fm, key) {
  const lines = fm.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(new RegExp("^" + key + ":\\s*(.*)$"));
    if (!m) continue;
    let val = m[1].trim();
    if (val === ">" || val === "|" || val === ">-" || val === "|-" || val === "") {
      const collected = [];
      for (let j = i + 1; j < lines.length; j++) {
        if (/^\s+\S/.test(lines[j])) collected.push(lines[j].trim());
        else if (lines[j].trim() === "") continue;
        else break;
      }
      if (collected.length) return collected.join(" ");
    }
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    return val;
  }
  return "";
}

function basenameDir(dir) {
  return path.basename(String(dir).replace(/\/$/, ""));
}

function main() {
  const base = resolveBase();
  if (!base) {
    process.stderr.write("[registry-check] FATAL: no skill-registry.json found\n");
    return 2;
  }
  const regPath = path.join(base, "skill-registry.json");
  const skillsDir = path.join(base, "skills");
  const agentsDir = path.join(base, "agents");

  let reg;
  try {
    reg = JSON.parse(fs.readFileSync(regPath, "utf8"));
  } catch (e) {
    process.stderr.write(`[registry-check] FATAL: cannot parse ${regPath}: ${e.message}\n`);
    return 2;
  }
  if (!Array.isArray(reg.skills) || !Array.isArray(reg.agents)) {
    process.stderr.write("[registry-check] FATAL: registry.skills/agents are not arrays (unexpected schema)\n");
    return 2;
  }

  const drift = { skillsMissing: [], skillsOrphan: [], skillsRenamed: [], agentsMissing: [], agentsOrphan: [], agentsRenamed: [] };

  // ── Skills ──
  const skillDirs = fs.existsSync(skillsDir)
    ? fs.readdirSync(skillsDir).filter(d => fs.statSync(path.join(skillsDir, d)).isDirectory() && fs.existsSync(path.join(skillsDir, d, "SKILL.md")))
    : [];
  const skillEntryByDir = new Map(reg.skills.map(s => [basenameDir(s.dir), s]));

  for (const s of reg.skills) {
    const slug = basenameDir(s.dir);
    if (!skillDirs.includes(slug)) drift.skillsOrphan.push(slug);
    else if (s.name !== slug) drift.skillsRenamed.push({ from: s.name, to: slug });
  }
  for (const d of skillDirs) {
    if (!skillEntryByDir.has(d)) drift.skillsMissing.push(d);
  }

  // ── Agents ──
  const agentFiles = fs.existsSync(agentsDir)
    ? fs.readdirSync(agentsDir).filter(f => f.endsWith(".md"))
    : [];
  const agentEntryByFile = new Map(reg.agents.map(a => [path.basename(a.file), a]));

  for (const a of reg.agents) {
    const fileBase = path.basename(a.file);
    const nameBase = path.basename(a.file, ".md");
    if (!agentFiles.includes(fileBase)) drift.agentsOrphan.push(fileBase);
    else if (a.name !== nameBase) drift.agentsRenamed.push({ from: a.name, to: nameBase });
  }
  for (const f of agentFiles) {
    if (!agentEntryByFile.has(f)) drift.agentsMissing.push(path.basename(f, ".md"));
  }

  const total =
    drift.skillsMissing.length + drift.skillsOrphan.length + drift.skillsRenamed.length +
    drift.agentsMissing.length + drift.agentsOrphan.length + drift.agentsRenamed.length;

  // ── Enforcement-claim honesty (F-097) ──
  // This registry already answers "is what the harness says it has actually on
  // disk?" for NAMES. The same question for CLAIMS — does a skill assert a gate
  // that exists? — belongs here rather than in a separate gate, because a skill
  // naming a hook that was renamed away is drift of exactly the kind this script
  // exists to catch. It has no auto-fix, so it fails in BOTH modes: fix mode can
  // reconcile a registry, it cannot make a claim true.
  const claims = auditEnforcementClaims(ROOT, { skillsDir });
  if (claims.findings.length > 0) {
    process.stderr.write(`[registry-check] ${claims.findings.length} enforcement-claim finding(s) across ${claims.checked} skills:\n`);
    for (const f of claims.findings) {
      process.stderr.write(`  [rule ${f.rule}] ${f.skill}: ${f.detail}\n`);
    }
    process.stderr.write("  fix: add `enforced_by: [<hook|script|check-id>]` or `unenforced: <what>` to the skill frontmatter.\n");
    process.stderr.write("       CHARTER Article II — a false claim of enforcement is worse than an acknowledged absence.\n");
    return 1;
  }

  if (CHECK) {
    if (total === 0) {
      process.stdout.write(`[registry-check] clean — ${reg.skills.length} skills, ${reg.agents.length} agents consistent with disk; ${claims.checked} enforcement claims declared and resolvable\n`);
      return 0;
    }
    process.stderr.write("[registry-check] DRIFT detected in v1 code skill-registry.json:\n");
    if (drift.skillsMissing.length) process.stderr.write(`  skills on disk, not in registry (${drift.skillsMissing.length}): ${drift.skillsMissing.join(", ")}\n`);
    if (drift.skillsOrphan.length) process.stderr.write(`  registry skills with no dir (${drift.skillsOrphan.length}): ${drift.skillsOrphan.join(", ")}\n`);
    if (drift.skillsRenamed.length) process.stderr.write(`  skill name != dir (${drift.skillsRenamed.length}): ${drift.skillsRenamed.map(r => `${r.from}→${r.to}`).join(", ")}\n`);
    if (drift.agentsMissing.length) process.stderr.write(`  agents on disk, not in registry (${drift.agentsMissing.length}): ${drift.agentsMissing.join(", ")}\n`);
    if (drift.agentsOrphan.length) process.stderr.write(`  registry agents with no file (${drift.agentsOrphan.length}): ${drift.agentsOrphan.join(", ")}\n`);
    if (drift.agentsRenamed.length) process.stderr.write(`  agent name != file (${drift.agentsRenamed.length}): ${drift.agentsRenamed.map(r => `${r.from}→${r.to}`).join(", ")}\n`);
    process.stderr.write("  fix: node scripts/registry-check.cjs\n");
    return 1;
  }

  // ── Fix mode ──
  // Remove orphans
  reg.skills = reg.skills.filter(s => skillDirs.includes(basenameDir(s.dir)));
  reg.agents = reg.agents.filter(a => agentFiles.includes(path.basename(a.file)));
  // Normalize names to disk identity
  for (const s of reg.skills) s.name = basenameDir(s.dir);
  for (const a of reg.agents) a.name = path.basename(a.file, ".md");
  // Add missing skills
  for (const d of drift.skillsMissing) {
    const fm = frontmatter(fs.readFileSync(path.join(skillsDir, d, "SKILL.md"), "utf8"));
    reg.skills.push({
      name: d,
      dir: `.claude/skills/${d}/`,
      category: fmField(fm, "category") || "core",
      description: fmField(fm, "description") || "",
    });
  }
  // Add missing agents
  for (const nameBase of drift.agentsMissing) {
    const file = `${nameBase}.md`;
    const fm = frontmatter(fs.readFileSync(path.join(agentsDir, file), "utf8"));
    reg.agents.push({
      name: nameBase,
      file: `.claude/agents/${file}`,
      category: fmField(fm, "category") || "core",
      description: fmField(fm, "description") || "",
      model: fmField(fm, "model") || "inherit",
    });
  }
  // Recompute category counts
  for (const c of Object.keys(reg.categories || {})) {
    reg.categories[c].skills = 0;
    reg.categories[c].agents = 0;
  }
  reg.categories = reg.categories || {};
  for (const s of reg.skills) {
    (reg.categories[s.category] = reg.categories[s.category] || { agents: 0, skills: 0, description: "" }).skills++;
  }
  for (const a of reg.agents) {
    (reg.categories[a.category] = reg.categories[a.category] || { agents: 0, skills: 0, description: "" }).agents++;
  }

  guardedWrite(regPath, JSON.stringify(reg, null, 2) + "\n");
  process.stdout.write(
    `[registry-check] reconciled — +${drift.skillsMissing.length} skills, +${drift.agentsMissing.length} agents, ` +
    `${drift.skillsRenamed.length + drift.agentsRenamed.length} renamed, ` +
    `${drift.skillsOrphan.length + drift.agentsOrphan.length} orphans removed → ${reg.skills.length} skills, ${reg.agents.length} agents\n`
  );
  return 0;
}

process.exit(main());
