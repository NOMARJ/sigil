#!/usr/bin/env node
'use strict';
/**
 * F-097 — a skill may not claim a gate it does not have.
 *
 * The companion defect to the fail-open criterion evaluator. That one let a
 * manifest declare a gate that never ran; this one lets a SKILL.md tell the
 * model a mechanism exists when none does. `.claude/skills/tdd/SKILL.md:17`
 * states "In EXECUTE mode, source file modifications are blocked unless the
 * TDD cycle is being followed" — and `grep -rln tdd .claude/hooks/*.cjs`
 * matches nothing. Nothing blocks. An agent that believes the sentence relaxes
 * exactly where it should be most careful, which is worse than knowing the
 * discipline is on its honour.
 *
 * CHARTER Article II: a false claim of enforcement is worse than an
 * acknowledged absence. So the fix is not to delete the sentences — several of
 * these disciplines are real and worth stating — but to make every one of them
 * carry its status in a field a machine can check:
 *
 *   enforced_by: [test-integrity, scripts/analyze-consistency.cjs]
 *       every name must resolve to a hook id, a script on disk, a knight.yml
 *       exit-check id, or a check in the gate registry. An unresolvable name
 *       is drift — the enforcer was renamed or removed and the claim outlived it.
 *
 *   unenforced: prose-only
 *       the discipline is guidance to the model, and the skill says so out loud.
 *
 * Two rules, deliberately asymmetric in strictness:
 *
 *   RULE A (no false positives possible) — every name in `enforced_by:`
 *          resolves. Applies to every skill that declares the field.
 *   RULE B (narrow by design) — a skill whose body asserts a MECHANISM must
 *          declare one of the two fields. The detector is kept tight to the two
 *          shapes that actually assert one, because a lint that fights prose
 *          gets suppressed, and a suppressed lint enforces nothing.
 *
 * Usage:  node scripts/enforcement-claims.cjs [--json]
 * Exit:   0 clean · 1 findings · 2 fatal
 */

const fs = require('fs');
const path = require('path');

const ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(__dirname, '..', '..', '..', '..', '..');

/**
 * The two shapes that assert a mechanism rather than instruct the reader.
 *
 * "All tests must pass before proceeding" is an instruction to the model and is
 * deliberately NOT matched: it claims nothing about the world. "X is blocked"
 * and a "**Gate:**" heading both assert that something stops the work.
 */
const MECHANISM_CLAIM = /(?:\*\*GATE\*\*|\*\*Gate:\*\*|\b(?:is|are|will be) blocked\b)/;
// "Nothing is blocked; the buyer decides" asserts the ABSENCE of a mechanism.
// Subject-negated forms are stripped before matching so an explicit disclaimer
// is never read as the claim it disclaims.
const NEGATED_CLAIM = /\b(?:nothing|none|nobody|no one)\s+(?:is|are|will be)\s+blocked\b/gi;

/**
 * Lines that name their own enforcer are already honest — the claim is
 * checkable by reading the named thing. RULE B still wants the field, but these
 * are reported as `names-enforcer-inline` so the fix is obvious.
 */
const NAMES_ENFORCER = /\.cjs\b|\bhook\b|\bknight\b/i;

function frontmatter(content) {
  const m = content.match(/^---\n([\s\S]*?)\n---/);
  return m ? { raw: m[1], body: content.slice(m[0].length) } : { raw: '', body: content };
}

/**
 * Read a frontmatter field as a list.
 *
 * Accepts the two YAML shapes the repo's own skills already use — an inline
 * flow list and a block sequence — because requiring one would be a style rule
 * wearing a correctness rule's clothes.
 *
 * @returns {string[]|null} null when the key is absent (distinct from an empty list)
 */
function fmList(raw, key) {
  const lines = raw.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const m = lines[i].match(new RegExp(`^${key}:\\s*(.*)$`));
    if (!m) continue;
    const inline = m[1].trim();
    if (inline.startsWith('[')) {
      return inline
        .slice(1, inline.lastIndexOf(']'))
        .split(',')
        .map((s) => s.trim().replace(/^["']|["']$/g, ''))
        .filter(Boolean);
    }
    if (inline) return [inline.replace(/^["']|["']$/g, '')];
    const out = [];
    for (let j = i + 1; j < lines.length; j += 1) {
      const item = lines[j].match(/^\s+-\s*(.+)$/);
      if (item) { out.push(item[1].trim().replace(/^["']|["']$/g, '')); continue; }
      if (lines[j].trim() === '') continue;
      break;
    }
    return out;
  }
  return null;
}

/**
 * Everything a claim is allowed to point at, gathered once.
 *
 * Enforcers are collected from every ancestor of the starting root rather than
 * from one assumed layout. This repo has two live callers with different ideas
 * of "root" — the CLI runs from the repo root, while registry-check.cjs roots
 * itself at the code package so it can find `claude-harness/` — and a claim's
 * truth does not depend on which one is asking. Walking up finds the hooks,
 * scripts, knight.yml and gate registry wherever they actually sit.
 *
 * @param {string} root the deepest directory to start from
 * @param {number} [maxDepth] how many ancestors to consider
 */
function buildEnforcerIndex(root, maxDepth = 8) {
  const hooks = new Set();
  const scripts = new Set();
  const knightChecks = new Set();
  const gateChecks = new Set();

  const roots = [];
  let cur = path.resolve(root);
  for (let i = 0; i < maxDepth; i += 1) {
    roots.push(cur);
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }

  const addDir = (dir, set, prefix) => {
    if (!fs.existsSync(dir)) return;
    let entries;
    try { entries = fs.readdirSync(dir); } catch { return; }
    for (const f of entries) {
      if (!/\.(cjs|sh|py)$/.test(f)) continue;
      set.add(f);
      set.add(f.replace(/\.(cjs|sh|py)$/, ''));
      if (prefix) set.add(`${prefix}/${f}`);
    }
  };

  for (const base of roots) {
    addDir(path.join(base, '.claude', 'hooks'), hooks, '.claude/hooks');
    addDir(path.join(base, 'claude-harness', 'hooks'), hooks, '.claude/hooks');
    addDir(path.join(base, 'scripts'), scripts, 'scripts');

    const knightPath = path.join(base, 'knight.yml');
    if (fs.existsSync(knightPath)) {
      for (const line of fs.readFileSync(knightPath, 'utf8').split('\n')) {
        const m = line.match(/^\s*-\s*id:\s*(\S+)/);
        if (m) knightChecks.add(m[1]);
      }
    }

    const gatePath = path.join(base, '.nomark', 'config', 'implementation-gates.json');
    if (fs.existsSync(gatePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(gatePath, 'utf8'));
        Object.keys(parsed.checks || {}).forEach((id) => gateChecks.add(id));
      } catch { /* a broken gate registry is check-registry.cjs's finding, not this one's */ }
    }
  }

  return { hooks, scripts, knightChecks, gateChecks };
}

function resolves(name, index) {
  const bare = name.replace(/^\.?\/?(scripts|\.claude\/hooks)\//, '');
  return (
    index.hooks.has(name) || index.hooks.has(bare) ||
    index.scripts.has(name) || index.scripts.has(bare) || index.scripts.has(`scripts/${bare}`) ||
    index.knightChecks.has(name) ||
    index.gateChecks.has(name)
  );
}

/**
 * @returns {{findings: Array<{skill: string, rule: string, detail: string}>, checked: number}}
 */
function audit(root = ROOT, opts = {}) {
  // `skillsDir` is overridable because registry-check.cjs resolves the harness
  // as either `claude-harness/` or `.claude/` depending on layout, and this
  // audit should follow whichever one it found rather than guess a second time.
  const skillsDir = opts.skillsDir || path.join(root, '.claude', 'skills');
  if (!fs.existsSync(skillsDir)) return { findings: [], checked: 0, fatal: `no skills dir at ${skillsDir}` };

  const index = buildEnforcerIndex(skillsDir);
  const findings = [];
  let checked = 0;

  for (const dir of fs.readdirSync(skillsDir).sort()) {
    const file = path.join(skillsDir, dir, 'SKILL.md');
    if (!fs.existsSync(file)) continue;
    checked += 1;

    const content = fs.readFileSync(file, 'utf8');
    const { raw, body } = frontmatter(content);
    const enforcedBy = fmList(raw, 'enforced_by');
    const unenforced = fmList(raw, 'unenforced');

    // RULE A — every declared enforcer resolves.
    if (enforcedBy) {
      for (const name of enforcedBy) {
        if (!resolves(name, index)) {
          findings.push({
            skill: dir,
            rule: 'A',
            detail: `enforced_by names '${name}', which is not a hook, script, knight check id, or gate-registry check`,
          });
        }
      }
      if (enforcedBy.length === 0 && !unenforced) {
        findings.push({
          skill: dir,
          rule: 'A',
          detail: 'enforced_by is empty — say `unenforced: prose-only` rather than an empty promise',
        });
      }
    }

    // RULE B — a mechanism claim must declare its status.
    //
    // Two exclusions, both because the line is not an assertion about the world:
    //   · inside a code fence it is sample output ("**Gate:** WARN (2 warnings,
    //     0 failures)" is a report a skill prints, not a gate it claims to have)
    //   · a line ending in ':' is a label introducing what follows ("When a
    //     track is blocked:"), which describes a state rather than asserting a
    //     mechanism stops anything.
    // Narrowing here rather than annotating the false positives is deliberate: a
    // field applied to lines it does not fit stops meaning anything.
    const claimLines = [];
    let inFence = false;
    body.split('\n').forEach((rawLine, i) => {
      const line = rawLine.trim();
      if (line.startsWith('```')) { inFence = !inFence; return; }
      if (inFence) return;
      if (line.endsWith(':')) return;
      if (MECHANISM_CLAIM.test(line.replace(NEGATED_CLAIM, ''))) claimLines.push({ line, n: i + 1 });
    });

    if (claimLines.length > 0 && !enforcedBy && !unenforced) {
      const sample = claimLines[0];
      findings.push({
        skill: dir,
        rule: 'B',
        detail:
          `asserts a mechanism but declares neither enforced_by nor unenforced — ` +
          `"${sample.line.slice(0, 110)}"` +
          (NAMES_ENFORCER.test(sample.line) ? ' [names-enforcer-inline: lift it into enforced_by]' : ''),
      });
    }
  }

  return { findings, checked };
}

module.exports = { audit, fmList, resolves, buildEnforcerIndex, MECHANISM_CLAIM };

if (require.main === module) {
  const json = process.argv.includes('--json');
  const result = audit();
  if (result.fatal) {
    process.stderr.write(`[enforcement-claims] FATAL: ${result.fatal}\n`);
    process.exit(2);
  }
  if (json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else if (result.findings.length === 0) {
    process.stdout.write(`[enforcement-claims] clean — ${result.checked} skills, every enforcement claim declared and resolvable\n`);
  } else {
    process.stderr.write(`[enforcement-claims] ${result.findings.length} finding(s) across ${result.checked} skills:\n`);
    for (const f of result.findings) {
      process.stderr.write(`  [rule ${f.rule}] ${f.skill}: ${f.detail}\n`);
    }
    process.stderr.write('  fix: add `enforced_by: [<hook|script|check-id>]` or `unenforced: prose-only` to the skill frontmatter\n');
  }
  process.exit(result.findings.length === 0 ? 0 : 1);
}
