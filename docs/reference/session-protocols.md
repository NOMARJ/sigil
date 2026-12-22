# Session Protocols — Reference

> Progressive-disclosure reference for the governance kernel (CLAUDE.md).
> Governed by CHARTER.md. Load when managing long-session context: brackets,
> auto-clear, compaction, relay.

## Context Brackets

Session behavior adapts as context depletes. Brackets computed by `node scripts/drift-scorer.cjs {exchange_count}`.

| Bracket | % of window | Exchanges | Behavior |
|---------|-------------|-----------|----------|
| **FRESH** | 0-19% | 0-15 | Normal. Full exploration, thorough responses. |
| **MODERATE** | 20-44% | 16-25 | Terse responses. Skip re-reading files already read. Checkpoint progress.md frequently. |
| **DEPLETED** | 45-69% | 26-35 | Current story only. Single-sentence status updates. Write progress.md state dump. No new exploration. |
| **CRITICAL** | 70%+ | 36+ | Save memory, capture instincts, update progress, commit code and prepare a relay brief for manual launch (or auto-clear if relay is unconfigured). |

**Percent beats exchanges, and it is the reason the percent column exists.** A
turn count is a poor proxy for depletion: one build turn that reads six files
costs an order of magnitude more context than a discussion turn. Worse, every
automated caller passes `exchange_count=0`, so before F-095 the bracket reported
FRESH essentially always — including at 75% of the window.

`scripts/context-depletion.cjs` reads the newest assistant `usage` block from the
live transcript (`input + cache_read + cache_creation`; output tokens are not
resident context) and measures it against the window. The window is inferred from
a tier ladder (200k / 500k / 1M) because Claude Code runs more than one and a hook
cannot ask which is active — set `NOMARK_CONTEXT_WINDOW` to state it exactly.

A reading is **opt-in** at the scorer, so nothing changes its verdict behind your
back: pass `--transcript <path>` (what a hook does with its payload's
`transcript_path`), `--auto-transcript`, or set `NOMARK_CONTEXT_TRANSCRIPT`. With
no flag the scorer counts exchanges exactly as before. The emitted JSON names
which was used in `bracket_source`, and carries `depletion` when a reading exists.

**Drift multiplier:** When drift score >= 7, thresholds shift down — by 5
exchanges in counting mode (MODERATE at 11, DEPLETED at 21, CRITICAL at 31), or by
10 percentage points in depletion mode. A drifting session reaches each bracket
earlier either way.

Bracket transitions logged in progress.md: `## Context: {BRACKET} (exchange {N})`.
Thresholds editable in `.nomark/config/context-brackets.json` — `min_exchange` for
counting mode, `min_percent` for depletion mode.

## Workspace Drift Score

Computed at session start and after each story completion. Score 0-10 from 5 filesystem indicators.

| Threshold | Score | Action |
|-----------|-------|--------|
| Healthy | 0-3 | Report only |
| Groom available | 4-6 | Suggest `/prune`, `/resources verify` with specific counts |
| Auto-groom | 7+ | Loudly flag all indicators with per-indicator remediation commands |

Drift score stored in `.nomark/metrics/drift.json`. Never destructive — flag-and-suggest only.

## Auto-Clear Protocol

At approximately 50% of session context, you MUST:

1. Save memory — `/memory save`
2. Capture instincts — `/capture`
3. Update progress.md — full state dump of current story
4. Commit **code** changes only — never hand-commit `.nomark/metrics/`, `tasks/instincts/pending/`, or other telemetry. Standalone installs keep telemetry local. Portfolio projects with `graph-portfolio-sync` installed can sync it. Do not invent `chore(metrics)` commits.
5. Run `/clear` to reset context

**Relay alternative:** When remaining stories exceed `compact_max_remaining_stories` (default 2), autopilot invokes `node scripts/relay-brief-writer.cjs` to write a continuation brief instead of clearing context. The relay mechanism is configured in `.nomark/config.json` under `relay` and `spawn`.

**Launcher contract — manual today.** The lead exports `NOMARK_BRIEF_PATH` with the path printed by the relay writer, starts the successor from that shell and records the hop in `progress.md`. Given a valid relay brief, `observe-session-start.cjs` stamps `predecessor_session_id`, `brief_id` and `brief_hash` on the signed `session_started` record in `.nomark/evidence/session-evidence.jsonl`. If the variable is unset, the record carries `predecessor_source: no declared brief — launcher did not export NOMARK_BRIEF_PATH`.

For a verified lineage report, use the reader from a Method source checkout. From the governed project directory, set `NOMARK_MONO` to the checkout’s absolute path and run:

```sh
CLAUDE_PROJECT_DIR="$PWD" node "$NOMARK_MONO/packages/method/nomark_v2/code/scripts/session-handoffs.cjs" --json
```

The reader verifies the project’s evidence chain and labels each row Reported, Inferred or Absent. Standalone installs record the evidence locally and do not include this reporting script.

**Triggers:** Exchange count > 30, re-reading files already read this session, 4th edit to same file, fixing a fix of a fix, can't remember what you did 10 exchanges ago.

After /clear: read progress.md FIRST, identify current story, re-read needed files, resume from "Current state."

## Owner Interjection — Steer vs. Interrupt

An owner instruction that arrives while autopilot or an Agent Team is already mid-flight is delivered in one of exactly two modes. The mode is named explicitly by the executor receiving it, never inferred silently:

- **Steer — weave it in.** The current unit of work stands; the instruction changes how it is finished. Acknowledge the steer, say where it changes the plan, and continue the same unit of work.
- **Interrupt — it supersedes.** The current unit of work stops at the next safe checkpoint and the instruction becomes the work. Record what was abandoned and how far it got, so superseded work is recoverable rather than lost.

**Neither mode is ever silently dropped.** An interjection that lands while a stage is running is still an owner instruction: if it cannot be acted on at that instant it is acknowledged and held until the checkpoint, never discarded because the executor was busy. A lost interjection is an integrity breach (CHARTER Article II), not a scheduling detail — the owner has no way to tell "you decided against it" from "it never arrived", so the delivery must be visible either way.

This subsection is vocabulary only. The cancel/redispatch plumbing — how a running stage is actually halted, what queues while it drains, how a superseded worker is torn down, and whether an Interrupt can preempt before a checkpoint — is a separate, later decision and is deliberately not specified here.

## Compaction Protocol

**Compact AFTER:**
- Research/exploration phase, before implementation
- Completing a milestone, before starting the next
- Debugging resolution, before continuing feature work
- A failed approach, before trying a new one

**NEVER compact during:**
- Mid-implementation (loses variable names, file paths, partial state)
- Active debugging (loses reproduction context)
- Multi-file refactoring (loses cross-file relationships)

## Loop Detection

If any of these conditions are met, STOP and run `/trust-agent`:

1. Same file edited 4+ times in a session without a passing test
2. 3+ consecutive failed attempts at the same operation
3. Build/test command run 5+ times with same error output
4. Reverting a change that was just made

These are symptoms of drift, not progress. The trust agent will diagnose.

## Session Health — Red Flags

Stop and run auto-clear if you notice:
- Editing the same file for the 4th+ time
- Fixing a fix of a fix
- Generating test data instead of using real data
- Writing code you can't run or test
- About to say "this should work" without running it
- Exchange count over 30
- About to work on STORY-003 but can't recall if STORY-002 is actually done

## Breadth Controls — knight, ultracode, /goal

The repo-root `knight.yml` (skill: `claude-harness/skills/knight/`) is the
declarative control plane: breadth (effort/workflow opt-in/budget), entry
context, step denials, and the exit convergence gate. Only edit `knight.yml`
outside a gated session — the gate deny-guards its own spec.

Harness capabilities the breadth block leans on, verified against live docs
2026-07-27 (all six claims CONFIRMED with URLs — see
`.nomark/evidence/2026-07-27-knight-incorporation.md`):

- **ultracode keyword** — including the word `ultracode` in a prompt opts that
  turn into Workflow orchestration; `/effort ultracode` sets xhigh effort plus
  proactive workflow planning (requires an xhigh-capable model). Toggle via
  `/config` ("Ultracode keyword trigger"). Docs:
  https://code.claude.com/docs/en/workflows
- **Budget directives** — a `+500k`-style token target in the prompt becomes a
  hard ceiling exposed to workflow scripts as `budget.total/spent()/remaining()`.
- **Workflow sizing** — `workflowSizeGuideline` settings key: small (<5),
  medium (<15, default), large (<50), unrestricted; advisory. Kill switches:
  `disableWorkflows` / `CLAUDE_CODE_DISABLE_WORKFLOWS=1`. Hard caps regardless:
  16 concurrent, 1000 agents per workflow.
- **`CLAUDE_CODE_EFFORT_LEVEL` pitfall** — this env var overrides every other
  effort method and does NOT accept `ultracode`; pinning it to any non-xhigh
  value silently suppresses ultracode. Never pin it in gated environments.
- **`/goal <condition>`** (v2.1.139+) — installs a prompt-type Stop hook whose
  condition a Haiku judge evaluates against the transcript at each stop
  (4000-char cap, one goal per session, `/goal clear` to remove, restored on
  `--resume` with counters reset). Docs: https://code.claude.com/docs/en/goal
  knight's exit gate is the deterministic complement: `/goal` judges intent,
  knight runs checks. Prefer knight for repo invariants; use `/goal` for
  conditions only a transcript can witness.
- **Gating** — `/goal` and skill-installed hooks both require a trusted
  workspace and fail under `disableAllHooks` / `allowManagedHooksOnly`.
  Managed-settings lockdowns therefore disarm the whole lattice: treat
  "hooks restricted" as a deployment blocker, not a soft degradation.
