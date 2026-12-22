"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { runFinding, listSkillFiles } = require("./ndo-check-core.cjs");

// A skill EMITS a story scaffold when it co-locates a Status field that offers
// template options the user fills in (TODO / a piped enum / a [..]{..} placeholder)
// with a Done-when field label. A worked example (concrete "Status: DONE") or a
// bare "acceptance criteria" mention is NOT an emitted scaffold — those are read or
// discussed, not handed to the user to fill. This is the over-breadth refinement:
// the bare phrase no longer fires; only a genuine emitted scaffold does.
const STORY_STATUS_TEMPLATE = /\*\*\s*Status\s*:?\s*\*\*[^\n]*(\bTODO\b|\||\[|\{)/i;
const STORY_DONEWHEN_LABEL = /\*\*\s*Done[\s-]?when\s*:?\s*\*\*/i;
const VERIFICATION_MANDATE = /Done[\s-]?when discipline|verification command|command or check|pass\/fail|verifiable|Done[\s-]?when[^\n]*command/i;

/** HR-008 (Law 7): story-emitting skills must mandate a mechanical Done-when. */
function checkDoneWhenMandate(root, req) {
  const out = [];
  for (const file of listSkillFiles(path.join(root, ".claude", "skills"))) {
    const text = fs.readFileSync(file, "utf8");
    const emitsScaffold = STORY_STATUS_TEMPLATE.test(text) && STORY_DONEWHEN_LABEL.test(text);
    if (emitsScaffold && !VERIFICATION_MANDATE.test(text)) {
      out.push(runFinding(req.severity_if_violated, "DONEWHEN_NOT_MANDATED", req, path.relative(root, file), "skill emits a story scaffold (Status + Done-when template) but never mandates a mechanical (command/check) verification."));
    }
  }
  return out;
}

/**
 * Parse `evidence: <path>` citations off DONE lines in progress.md, keeping the
 * citing line for context. The single evidence-path parser shared by HR-004 and
 * HR-026 (do not duplicate the extraction regex). Returns [{ ref, line }].
 */
function parseEvidenceCitations(progressText) {
  const out = [];
  for (const line of String(progressText || "").split(/\r?\n/)) {
    if (!/\bDONE\b/.test(line)) continue;
    const m = line.match(/evidence:\s*([^\s,)]+)/i);
    if (!m) continue;
    const ref = m[1];
    // Only treat tokens that look like filesystem paths as evidence artefacts.
    if (/[/\\]/.test(ref) || /\.[a-z0-9]+$/i.test(ref)) out.push({ ref, line });
  }
  return out;
}

/** HR-004 back-compat: just the cited evidence paths. */
function parseEvidencePaths(progressText) {
  return parseEvidenceCitations(progressText).map((c) => c.ref);
}

/** HR-004 (Law 2): DONE stories must cite evidence paths that exist on disk. */
function checkEvidencePaths(root, req) {
  const progressPath = path.join(root, "progress.md");
  if (!fs.existsSync(progressPath)) return [];
  const out = [];
  for (const ref of parseEvidencePaths(fs.readFileSync(progressPath, "utf8"))) {
    if (!fs.existsSync(path.join(root, ref))) {
      out.push(runFinding(req.severity_if_violated, "EVIDENCE_MISSING", req, ref, `DONE story cites evidence path "${ref}" which does not exist on disk.`));
    }
  }
  return out;
}

/** HR-024 (Policy): hooks registered in dispatch-registry.json exist on disk. */
function checkRegisteredHooks(root, req) {
  const regPath = path.join(root, ".claude", "hooks", "dispatch-registry.json");
  let registry;
  try {
    registry = JSON.parse(fs.readFileSync(regPath, "utf8"));
  } catch {
    return [runFinding("INFO", "NO_REGISTRY", req, path.relative(root, regPath), "dispatch-registry.json absent or unreadable; nothing to check.")];
  }
  const hooksDir = path.join(root, ".claude", "hooks");
  const out = [];
  for (const [event, entries] of Object.entries(registry)) {
    if (event.startsWith("_") || !Array.isArray(entries)) continue;
    for (const entry of entries) {
      if (typeof entry !== "string") continue;
      if (!fs.existsSync(path.join(hooksDir, entry))) {
        out.push(runFinding(req.severity_if_violated, "HOOK_MISSING", req, entry, `hook "${entry}" is registered for ${event} but is not present in .claude/hooks/.`));
      }
    }
  }
  return out;
}

/**
 * HR-010 (Owner ratification): trust-gated lifecycle transitions must require owner
 * ratification, never self-approve. Asserts the engine that gates on `trust_gate`
 * also encodes an owner-approval path (a pending gate that blocks advance + an
 * owner_approval handler). Fires only if trust gates exist with no ratification path.
 */
function checkLifecycleOwnerRatification(root, req) {
  const enginePath = path.join(root, "scripts", "lifecycle-engine.cjs");
  if (!fs.existsSync(enginePath)) return [runFinding("INFO", "NO_ENGINE", req, path.relative(root, enginePath), "lifecycle-engine.cjs absent; nothing to check.")];
  const text = fs.readFileSync(enginePath, "utf8");
  if (!/trust_gate/.test(text)) return []; // no trust gates → nothing to ratify
  const hasOwnerRatification = /owner_approval/.test(text) && /_pending_gate|pending[_ ]gate/i.test(text);
  if (!hasOwnerRatification) {
    return [runFinding(req.severity_if_violated, "NO_OWNER_RATIFICATION", req, path.relative(root, enginePath), "lifecycle engine gates on trust but has no owner-ratification path (owner approval of a pending gate) — trust-gated transitions would self-approve.")];
  }
  return [];
}

// Evidence is attributable to a concrete artefact when it names a path, a file
// extension, a command invocation, an exit code, an output tally, or an inline
// `code` reference — as opposed to being summarized away as bare prose.
const ATTRIBUTABLE_EVIDENCE = /[/\\]|\.[a-z0-9]+\b|exit\s+\d|\b\d+\s*\/\s*\d+\b|`[^`]+`|\b(pytest|npm|node|grep|git|jest|vitest|cargo|go test|tsc)\b/i;

/**
 * HR-017 (Evidence): evidence cited by a DONE claim must be attributable to a
 * concrete artefact (file, command output), not summarized away. Extends HR-004
 * (which checks cited paths exist) to any DONE line that cites `evidence:` — the
 * citation must resolve to a concrete artefact, not bare prose.
 */
function checkEvidenceAttributable(root, req) {
  const progressPath = path.join(root, "progress.md");
  if (!fs.existsSync(progressPath)) return [];
  const out = [];
  for (const line of fs.readFileSync(progressPath, "utf8").split(/\r?\n/)) {
    if (!/\bDONE\b/.test(line)) continue;
    const m = line.match(/evidence:\s*(.+)$/i);
    if (!m) continue; // no evidence cited on this line → HR-004/HR-026 territory, not HR-017
    if (!ATTRIBUTABLE_EVIDENCE.test(m[1])) {
      out.push(runFinding(req.severity_if_violated, "EVIDENCE_NOT_ATTRIBUTABLE", req, line.trim().slice(0, 80), "DONE claim cites evidence that is not attributable to a concrete artefact (no path, command, or output token) — summarized away."));
    }
  }
  return out;
}

// ── HR-026 (Evidence provenance): the lead-verification block ──────────────
//
// NDO's Agent entity: "an agent's output is not automatically Evidence." A story's
// DONE claim that cites a delegate-produced evidence file must show the LEAD
// independently re-ran verification — a structural *lead-verification block*: a
// heading naming lead re-verification (canonical `## Lead verification`, or the
// historical variants "Lead verification (fresh)" / "Commands (lead re-ran fresh)" /
// "lead re-ran"), whose section carries at least one backticked-or-fenced command
// AND a result indication (an exit code, PASS/passed, "exit 0", or a "→" result).
//
// Scope is the per-story DONE claim (`**Status:** … DONE`) — a feature roll-up banner
// is not a story claim. A cited path missing on disk is HR-004's EVIDENCE_MISSING
// finding, never double-reported here. Evidence whose DONE date (or file-mtime
// fallback) predates the F-070 cutoff is exempt — no retroactive debt on the historical
// corpus. The check asserts structure, not truth of execution: fabricating the block is
// itself an S3 false-completion breach the trust machinery already catches.
const LEAD_VERIFICATION_HEADING = /lead.{0,4}verification|lead re-?ran|commands \(lead/i;
const LEAD_BLOCK_COMMAND = /`[^`]+`|```/;
const LEAD_BLOCK_RESULT = /\bexit\s*(?:code\s*)?\d|\bPASS(?:ED)?\b|\bpassed\b|→/i;
const STORY_STATUS_DONE = /\*\*\s*Status\s*:?\s*\*\*[^\n]*\bDONE\b/i;
// Evidence written before this instant predates the F-070 convention (conformance,
// not retroactive law). Kept at 2026-07-14T00:00:00Z so today's live corpus is judged
// on real structure rather than blanket-exempted.
const EVIDENCE_PROVENANCE_CUTOFF_TS = "2026-07-14T00:00:00Z";

/** True when the evidence text carries a qualifying lead-verification section. */
function hasLeadVerificationBlock(text) {
  const lines = String(text || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (!/^#{1,6}\s/.test(lines[i]) || !LEAD_VERIFICATION_HEADING.test(lines[i])) continue;
    const body = [];
    for (let j = i + 1; j < lines.length && !/^#{1,6}\s/.test(lines[j]); j += 1) body.push(lines[j]);
    const section = body.join("\n");
    if (LEAD_BLOCK_COMMAND.test(section) && LEAD_BLOCK_RESULT.test(section)) return true;
  }
  return false;
}

/** DONE-line date (first YYYY-MM-DD on the line) → ms, else file mtime, else NaN. */
function evidenceDateMs(line, filePath) {
  const m = String(line).match(/\b(\d{4}-\d{2}-\d{2})\b/);
  if (m) {
    const d = Date.parse(`${m[1]}T00:00:00Z`);
    if (!Number.isNaN(d)) return d;
  }
  try {
    return fs.statSync(filePath).mtimeMs;
  } catch {
    return NaN;
  }
}

/** HR-026 (Evidence provenance): DONE-story evidence must carry a lead-verification block. */
function checkEvidenceProvenance(root, req) {
  const progressPath = path.join(root, "progress.md");
  if (!fs.existsSync(progressPath)) return [];
  const cutoff = Date.parse(EVIDENCE_PROVENANCE_CUTOFF_TS);
  const out = [];
  for (const { ref, line } of parseEvidenceCitations(fs.readFileSync(progressPath, "utf8"))) {
    if (!STORY_STATUS_DONE.test(line)) continue; // per-story DONE claim only; roll-up banners excluded
    const abs = path.join(root, ref);
    if (!fs.existsSync(abs)) continue; // missing path is HR-004's finding, not a double-report
    const dateMs = evidenceDateMs(line, abs);
    if (!Number.isNaN(dateMs) && dateMs < cutoff) continue; // predates the F-070 convention → exempt
    if (!hasLeadVerificationBlock(fs.readFileSync(abs, "utf8"))) {
      out.push(runFinding(req.severity_if_violated, "NO_LEAD_VERIFICATION", req, ref, `DONE story cites evidence "${ref}" with no lead-verification block (a "## Lead verification" heading carrying ≥1 command and a result) — an agent's claim is not automatically Evidence.`));
    }
  }
  return out;
}

/**
 * HR-019 (Trust basis): trust score updates must carry a recorded basis (breach
 * classification or commend reason). Asserts the session-end auditor writes breach
 * events with a `category` and a basis field (`description`/`reason`), not a bare
 * delta. Fires only if breach events are written without a recorded basis.
 */
function checkTrustEventBasis(root, req) {
  const auditorPath = path.join(root, ".claude", "hooks", "session-end-auditor.cjs");
  if (!fs.existsSync(auditorPath)) return [runFinding("INFO", "NO_AUDITOR", req, path.relative(root, auditorPath), "session-end-auditor.cjs absent; nothing to check.")];
  const text = fs.readFileSync(auditorPath, "utf8");
  if (!/type:\s*["']breach["']/.test(text)) return []; // writes no breach events → nothing to check
  const carriesCategory = /category:/.test(text);
  const carriesBasis = /description:|reason:/.test(text);
  if (!carriesCategory || !carriesBasis) {
    return [runFinding(req.severity_if_violated, "TRUST_EVENT_NO_BASIS", req, path.relative(root, auditorPath), "trust breach events are written without a recorded basis (category + description/reason).")];
  }
  return [];
}

// The governance hooks HR-011 scopes by name. Absence is not a violation
// (conformance, not existence) — a present hook that only warns is.
const GOVERNANCE_HOOKS = ["governance-capture.cjs", "allocation-guard.cjs"];
const READS_HOOK_PROFILE = /NOMARK_HOOK_PROFILE/;
const STRICT_MODE_REF = /["']strict["']/;
const BLOCKING_EXIT = /exitCode\s*:\s*2\b|process\.exit\(\s*2\s*\)|\bexit\(\s*2\s*\)/;

/**
 * HR-011: governance hooks must be able to BLOCK (exit 2), not only warn, when
 * NOMARK_HOOK_PROFILE=strict. Static source scan — no live env execution: the hook
 * must read the profile env var AND carry a strict-conditioned blocking exit (an
 * exit-code-2 path plus a "strict" reference). Conservative — a hook that only ever
 * warns (no exit-2 path, or no "strict" reference) fires; the strict comparison need
 * not be syntactically adjacent to the exit, only both present in a hook that reads
 * the profile (governance-capture gates exit 2 on a `shouldBlock` flag that strict
 * sets, so requiring adjacency would false-positive a compliant hook).
 */
function checkGovernanceHooksBlockable(root, req) {
  const hooksDir = path.join(root, ".claude", "hooks");
  const out = [];
  for (const name of GOVERNANCE_HOOKS) {
    const f = path.join(hooksDir, name);
    if (!fs.existsSync(f)) continue; // conformance, not existence
    const text = fs.readFileSync(f, "utf8");
    if (!READS_HOOK_PROFILE.test(text)) {
      out.push(runFinding(req.severity_if_violated, "HOOK_NO_PROFILE_READ", req, path.relative(root, f), `governance hook "${name}" does not read NOMARK_HOOK_PROFILE — cannot detect strict mode to block.`));
      continue;
    }
    if (!STRICT_MODE_REF.test(text) || !BLOCKING_EXIT.test(text)) {
      out.push(runFinding(req.severity_if_violated, "HOOK_NOT_BLOCK_CAPABLE", req, path.relative(root, f), `governance hook "${name}" reads NOMARK_HOOK_PROFILE but has no strict-conditioned blocking exit (exit code 2) — can only warn, not block.`));
    }
  }
  return out;
}

module.exports = {
  checkDoneWhenMandate,
  parseEvidenceCitations,
  parseEvidencePaths,
  checkEvidencePaths,
  checkEvidenceAttributable,
  hasLeadVerificationBlock,
  evidenceDateMs,
  checkEvidenceProvenance,
  checkTrustEventBasis,
  checkGovernanceHooksBlockable,
  checkRegisteredHooks,
  checkLifecycleOwnerRatification,
  EVIDENCE_PROVENANCE_CUTOFF_TS,
};
