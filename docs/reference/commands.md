# Command Catalog — Reference

> Progressive-disclosure reference for the governance kernel (CLAUDE.md).
> Governed by CHARTER.md. Load this file when you need a command's exact
> flags or behavior; `/capabilities` and `/route {task}` discover the same
> surface interactively.

## Governance Board

Run `/board` to evaluate ambiguous decisions through the eleven seats of CHARTER Article III — three benches (True / Sound / Worth It), with Authority and Alignment always seated and the rest matched to the decision's variety; verdicts resolve by seat class, not tally. The `governance-board` skill auto-activates at judgment points not covered by explicit rules — trade-offs, unclear escalation boundaries, architecture decisions without owner guidance.

- `/board "question"` — evaluate a specific decision
- `/board --review` — evaluate the current IN PROGRESS story's approach
- `/board --decision "X vs Y"` — evaluate a trade-off

If any voice rejects, address the concern or escalate. 2+ rejections = escalate to owner.

## TDD Workflow

The BUILD phase uses TDD (Red-Green-Refactor). These commands are in core:

| Command | Action |
|---------|--------|
| `/tdd-cycle` | Full Red-Green-Refactor cycle with agent orchestration |
| `/tdd-red` | Write comprehensive failing tests |
| `/tdd-green` | Implement minimal code to pass tests |
| `/tdd-refactor` | Improve code quality with test safety net |
| `/tdd-feature` | Full pipeline: plan_feature → plan_assessment → build → verify |
| `/test-generate` | Generate unit tests for existing code |

## CI/CD & Shipping

| Command | Action |
|---------|--------|
| `/ci` | Generate/maintain CI pipeline config (GitHub Actions) |
| `/ci --dry-run` | Preview generated config without writing |
| `/nmship` | Governed deploy (pre-flight, attestation gate, promotion) |
| `/nmship --env prod` | Deploy to production (explicit only) |
| `/nmship --rollback` | Roll back with confirmation and reason logging |
| `/nmship --override "reason"` | Override red attestation (logged in audit trail) |

## Autonomous Execution

| Command | Action |
|---------|--------|
| `/autopilot <prd>` | Full PRD-to-done: decompose → plan → build (TDD) → verify → report |
| `/autopilot <prd> --dry-run` | Decompose and plan only, don't build |
| `/autopilot <prd> --parallel` | Use Agent Teams for parallel story execution |
| `/autopilot <prd> --skip-plan` | Resume build from existing stories in progress.md |
| `/kitt "<goal>"` | Full autonomous SDLC: brainstorm → think → design → plan → build → UAT → ship (owner hard gate at ship only) |
| `/kitt "<goal>" --ungated` | Skip only the ship wait (explicit owner pre-authorization) |
| `/kitt --resume <run_id>` | Continue a parked run from its last valid artifact |
| `/kitt "<goal>" --scale 0-4` | Override the detected scale level (owner instruction; the agent may only raise, never lower) |

KITT is right-sized by `scripts/kitt-scale.cjs`: level 0 runs build/uat/ship only, level 1 adds plan, levels 2-4 run all seven phases with a rising artifact floor (level 3+ adds a threat model and compliance map, and is never `--ungated`). Every skipped phase is ledgered as `phase_skip`. Story workers are dispatched with a just-in-time context pack from `scripts/kitt-story-context.cjs` — `verify` before every dispatch; a STALE pack is rebuilt, never dispatched. Mid-run divergence records a `course_correction` (one per phase) instead of parking.

## The Commitment Layer

Above `/kitt`: which goal is funded, in what order, against what budget, on what claim, and when to stop. Every object is an NDO entity at funding altitude — a commitment is a Composite Decision, authorising one is an Authorization, adjudicating one is an Outcome, and the reserve floors are the Risk dial.

| Command | Action |
|---------|--------|
| `/portfolio` | Read the board — columns, concurrency occupancy, the ranked queue, budgets, reserve overrides |
| `node scripts/portfolio-flow.cjs init` | Create the portfolio store (`.nomark/portfolio/`) |
| `node scripts/portfolio-flow.cjs envelope --name <env> --budget-usd N --reserves '{...}'` | Define a funding envelope, its budget and its reserve floors (must sum to 1.0) |
| `node scripts/portfolio-flow.cjs commit --id CM-x --title "..." --kind outcome\|capability\|maintenance` | Create a commitment; capability work must declare `--capability-type` |
| `node scripts/portfolio-flow.cjs claim --id CM-x --json-file <path>` | Set the outcome claim (`expected_outcome` must carry a number) |
| `node scripts/portfolio-flow.cjs rank --id CM-x --value N --urgency N --risk-reduction N --effort N` | Delay-cost rank on the bounded scale 1,2,3,5,8,13,20 |
| `node scripts/portfolio-flow.cjs rank --queue` | Order the authorised queue; unranked commitments are reported unranked, never ranked as zero |
| `node scripts/portfolio-flow.cjs advance --id CM-x --to <state>` | Lifecycle transition — refuses on gate, concurrency limit, rank order, budget or reserve |
| `node scripts/portfolio-flow.cjs adjudicate --id CM-x --verdict sustain\|redirect\|halt --observed "..."` | Judge the claim against reality; required before a commitment may close |
| `node scripts/portfolio-flow.cjs spend --id CM-x --spent-usd N --run <kitt_run_id>` | Push a KITT run's cost up, and record the run as a `child_decision_id` |

States: `proposed → framed → evidenced → authorised → executing → adjudicated`. Manifest: `portfolio.yaml`. Design: `docs/plans/2026-08-30-kitt-upscale-commitment-layer-design.md` (§8 records why this layer is built from the NDO rather than ported from an external framework). Parallel decomposition of one commitment is `/wave`'s job, not a separate layer.

Autopilot executes through the lifecycle engine (`code.yaml` manifest). Phases map: decompose → discover+plan, build → build, verify → verify, report → ship. Trust gates enforce at each stage transition.

## Lifecycle Engine

| Command | Action |
|---------|--------|
| `/lifecycle start {name} {instance}` | Start a new lifecycle instance |
| `/lifecycle status` | Show all active instances |
| `/lifecycle advance {name} {instance}` | Complete current stage + enter next |
| `/lifecycle approve {name} {instance}` | Owner approval for trust-gated stage |
| `/lifecycle artifacts {name} {instance}` | List produced artifacts |

Engine: `node scripts/lifecycle-engine.cjs {command} [args]`

### Stage criteria (F-097)

A stage's `entry_criteria` / `exit_criteria` are evaluated against a **closed**
grammar. Anything outside it **denies** the transition — until F-097 an
unrecognised criterion returned `passed: true`, so a stage could declare
`tests:pass` and advance without running anything.

| Criterion | Holds when |
|-----------|-----------|
| `artifact:<name>` | the instance produced that artifact |
| `check:<id>` | the registered command exits 0 — **the executable gate** |
| `precondition:<id>` | the registered predicate holds before the stage starts |
| `trust >= <n>` | the trust score clears the CHARTER XI threshold |
| `<a> OR <b>` | either branch holds |
| `optional:<c>` | advisory — records `skipped`, never blocks |

A criterion names a check **id**; it never carries a command. Commands live only
in `.nomark/config/implementation-gates.json`, are spawned as argv with
`shell: false`, and take no interpolated input — so a manifest author chooses
*which* gate runs, never *what* it runs.

**Anti-weakening:** `optional:` may not wrap `check:` or `precondition:`. An
optional gate is not a gate, and allowing it would be a one-word opt-out of the
only criterion kind that runs code.

| Command | Action |
|---------|--------|
| `node scripts/check-registry.cjs list` | Show every declared check and scope |
| `node scripts/check-registry.cjs validate` | Registry parses, every scope resolves, no key dropped |
| `node scripts/check-registry.cjs run <id>` | Run one check; exit code is the verdict |
| `node scripts/check-registry.cjs gate` | Run every check whose scope matches the session's changed files |
| `node scripts/enforcement-claims.cjs` | A skill may not claim a gate it does not have (also runs inside `registry-check.cjs`) |

`code.yaml`'s build stage names `check:changed-scope`, so it can no longer exit
on a markdown file existing. Bounding rules (id cap, timeout ceiling, deny on
error) follow `fail-closed-evaluation.md`.

## Cross-Boundary Coordination

| Command | Action |
|---------|--------|
| `/dispatch <task>` | Classify and route work — direct, subagent, Agent Team, or cross-repo |
| `/work-brief --target <repo>` | Create structured handoff brief for another session or repo |
| `/intake` | Read pending briefs and start execution |
| `/intake --auto` | Auto-claim highest priority brief (for scheduled triggers) |
| `/report` | Produce structured completion report with evidence and portfolio sync |
| `/schedule create` | Create scheduled governance loop (CronCreate or RemoteTrigger) |
| `/schedule list` | Show active schedules with status |
| `/schedule preset enable` | Enable built-in governance preset (nightly regression, resource verify, etc.) |
| `node scripts/relay-brief-writer.cjs` | Write continuation brief from live session state (feature slug, PRD path, relay depth) |
| `claude -p "..." --permission-mode bypassPermissions` | Spawn successor session from relay brief (non-interactive, budget-capped) |

The coordination loop: `/work-brief` → portfolio queue → `/intake` → `/dispatch` → `/autopilot` → `/report` → portfolio completions
The autonomous loop: `/schedule create` → CronCreate/RemoteTrigger → `/intake --auto` → `/dispatch` → execution → `/report`
The relay loop: autopilot → threshold hit → `relay-brief-writer.cjs` → `claude -p` spawn → successor `/intake --auto` → resume autopilot

## Prompt Engineer (Handoff Quality Gate)

| Command | Action |
|---------|--------|
| `/refine` | Translate natural language input at current handoff into structured brief |
| `/refine --check` | Validate acceptance criteria are verifiable (dry run) |
| `/optimise` | Analyse trust graph for breach patterns, propose skill refinements |
| `/optimise --skill {name}` | Focus breach analysis on a specific skill |
| `/amplify <prompt>` | Rewrite an under-specified prompt with MEE-resolved context + direction; approval-gated execution |
| `/amplify` | No args — amplify the previous user message ("nothing to amplify" if none) |
| `/amplify --dry` | Preview the three-block upgrade only — never executes |

PE auto-activates at handoff points when input is natural language. Structured data (JSON, exit codes, file paths) passes through untouched. At H3 (PRD to Autopilot), PE validates every AC has a verification command — not just a description. Amplify auto-suggests itself when the Meaning Extraction Engine block's instability signal fires (resolution winner < 0.4 or >= 2 critical_ask fields unfilled) — /refine is the gate at H1–H5, /amplify is the assistant anywhere.

## Structured Planning

For multi-component features, use structured planning before `/build`:

| Command | Action |
|---------|--------|
| `/plan_feature <name>` | Create feature PRD with atomic user stories |
| `/plan_assessment <name>` | Technical feasibility analysis |
| `/plan_architecture <name>` | Architecture specification |
| `/derisk <spec>` | Resolve spec/PRD ambiguity — taxonomy scan, `[NEEDS CLARIFICATION]` markers, ≤5 bounded questions, `## Clarifications` (F-061) |
| `/analyze [--prd f]` | Pre-build consistency gate — cross-check Feature↔PRD↔stories; CRITICAL blocks build (F-060) |

### Spec-Driven Gates (EP-017)

The PLAN→BUILD boundary has two gates that catch problems *before* a line is written:

1. **`/derisk`** runs on the PRD/Feature after `/plan_feature`. It surfaces under-specification and resolves it via bounded Q&A, leaving zero unresolved `[NEEDS CLARIFICATION]` markers. Markers are first-class artifacts — `/plan_feature` and `/prd` emit them instead of guessing (CHARTER Article II).
2. **`/analyze`** runs after stories are decomposed and is a precondition of `/build`, `/autopilot`, `/wave`, `/tdd-feature`. It produces `analysis-report.json` (the `plan`-stage exit artifact in `code.yaml`). The mechanical checks are a tested script (`scripts/analyze-consistency.cjs`); a CRITICAL finding BLOCKS the build, exactly like a RED attestation blocks `/nmship`.

`/analyze` is the planning-phase twin of `verification-before-completion`: the Iron Law runs after build, `/analyze` runs before it — where the fix is 10× cheaper.

## Trust Agent

Run `/tc` (trust check) for session integrity monitoring:
- After any claim that feels too smooth
- After 25+ exchanges
- After the 3rd edit to the same file
- After any command failure that was "fixed" without proof
- Before committing or deploying anything

## Social Contract Commands (CHARTER Article XI)

| Command | Action |
|---------|--------|
| `/contract` | Current trust score, autonomy level, breach history |
| `/contract audit` | Force session integrity audit mid-session |
| `/contract history` | Trust trend across last 10 sessions |
| `/commend "reason"` | Owner trust boost (+0.2) — specific behaviour only |
| `/promote agent --scope X` | Promote to Operator in bounded domain (requires trust 1.5+) |
| `/demote agent` | Revoke promotion |

## Memory & Learning

| Command | Action |
|---------|--------|
| `/memory save` | Write session with YAML frontmatter to .nomark/memory/ |
| `/memory <query>` | Index search + full-text search across all memory |
| `/memory graph` | Show traceability chain (epic → feature → story → commit) |
| `/lessons add` | Capture correction rule after any mistake |
| `/capture` | Type-aware instinct creation with lineage (replaces learn) |
| `/learn` | Alias for `/capture` |
| `/instincts` | View all instincts by status and confidence |
| `/fix {id}` | In-place instinct repair with lineage |
| `/derive {id}` | Create specialised variant from parent instinct |
| `/lineage {id}` | View instinct version history |
| `/learn-confirm {id}` | Validate instinct (+0.3 confidence) |
| `/learn-reject {id}` | Mark instinct as wrong (-0.4 confidence) |
| `/prune` | Remove expired instincts, apply decay |
| `/observe` | Session start/end instinct observations with outcome linking |
| `/health` | Instinct health metrics with outcome correlation |
| `/improve` | Manual improvement workflow — identify worst performer, suggest action |
| `/evolve` | Promote instinct clusters (3+) to skills |
| `/skill-create {name}` | Bootstrap instincts/skills from git history |
| `/progress` | Status overview |
| `/board` | Governance Board evaluation (eleven seats, CHARTER Article III) |
| `/sync code push` | Publish code harness to portfolio (NOMARK repo only) |
| `/sync code pull` | Pull code harness into current project |
| `/sync cowork push` | Publish cowork harness to portfolio (NOMARK repo only) |
| `/sync cowork pull` | Pull cowork harness into registered Cowork projects |
| `/sync cowork status` | Diff Cowork projects against cowork harness |
| `/sync data` | Push project graph data to portfolio |
| `/sync core` | Propagate CHARTER/method core method→cloud/sdk (dry-run; `apply` to write). nomark-method only. |
| `/ecosystem-setup` | Install/configure ecosystem tools |
| `/resources` | Verified infrastructure registry — lookup, discover, verify |
| `/resources lookup {name}` | Quick value lookup before writing any infra reference |
| `/resources discover` | Build graph from live cloud infrastructure |
| `/resources verify` | Re-verify stale or unverified nodes |
| `/resources scan` | Find code references not in the graph |
| `/allocate` | Score a delegation → model+effort verdict (F-065); models, prices and the rubric come only from `.nomark/config/model-allocation.json` and `.nomark/config/provider-catalog.json` (`docs/reference/router.md`) |
| `/allocate verify` | Catalog + agent-pin drift check |
| `/allocate tune` | Telemetry proposals, owner-gated apply |

## Operational Visibility

| Command | Action |
|---------|--------|
| `/costs` | Token usage and estimated cost breakdown |
| `/context-budget` | What's consuming the context window |
| `/eval define {name}` | Create persistent eval suite |
| `/eval run {name}` | Execute eval checks, record results |
| `/eval ship {name}` | Ship/no-ship decision from pass rates |
| `/route {description}` | Route a task to the right commands/skills |
| `/capabilities` | Skill & pipeline discovery with contract details |
