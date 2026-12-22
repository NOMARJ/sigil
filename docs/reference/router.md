# Router reference

> Load when delegating work to a model, recording or replaying a routing
> Decision, or changing which models and providers NOMARK may use. Full design
> and story log: `docs/plans/2026-12-12-nomark-router-design.md`.

## The only source

Model names, model ids, prices, effort tiers and the routing rubric live in
two config files and nowhere else:

| File | Holds |
|---|---|
| `.nomark/config/model-allocation.json` | The model aliases and their model ids, tier, prices and evidence; the S/D/K rubric (`rubric.routing`, first match wins, then `rubric.default`) and its thresholds |
| `.nomark/config/provider-catalog.json` | One row per route (provider, surface, account org, model id, pricing basis, terms status, `verified_at`) and the data-class × surface eligibility matrix |

Prose in the method (NOMARK.md, the allocate skill, this file, commands.md)
points to these files and never restates them. A prose table, price or
"use model X for work Y" sentence drifts from the config the day the config
changes. `node scripts/check-router-registry.cjs --prose` fails on any of them,
and on a model id no catalog row carries.

To see what the rubric picks for a task, ask the tool rather than reading a
table: `node scripts/allocate.cjs score --task "<description>"` prints the
rule that matched, the model, the effort and the expected cost.

## Contract

The router is a deterministic library (`packages/method/packages/router`). It
never holds keys and never calls a model. A caller gives it a `TaskSpec` (the
task, its S/D/K signals, data class, org, `Done when` command, budget and
Article XII authority) and gets back a `Decision`: the primary route (provider,
surface, model, effort), the escalation ladder, the budget and the verification
command. Field lists: design doc §4.1 and §4.2.

`node scripts/route.cjs` is the command-line entry point:

| Subcommand | Does |
|---|---|
| `verify` | Checks the catalog against the resource graph and the registry gate |
| `score --spec f --state f [--record]` | Returns a Decision; `--record` appends it to `.nomark/metrics/routing/decisions.jsonl` |
| `explain --spec f --state f` | Shows why each route was kept or dropped |
| `outcome --decision id --attempt n --verified true\|false --verified-by <route_id\|owner>` | Records an attempt's verified result in `outcomes.jsonl` |
| `replay [--decision id]` | Re-runs recorded Decisions on their recorded inputs and reports any difference |
| `costs` | Totals recorded cost by task class |
| `dream-routes [--write\|--check]` | Builds `.nomark/config/model-routes.json` (the file `dream-router.cjs`, `red-team.cjs` and `plan-review-round.cjs` read) from the catalog rows the router policy's review, enforce and redteam rows name, plus `model-routes.template.json`. A metered row is priced by the catalog; a seat row (no token price) takes the template's named notional estimate, and the route says which in `cost_basis`. It also writes an `identities` table (provider, model id, canonical id of every catalog row) for `dream-router.cjs`. `--check` fails when the committed file differs, bytes included; it skips only a root whose `.nomark/config` holds neither catalog nor template, and exits 2 for a root with no `.nomark/config`. |
| `dream-decision --phase <review\|enforce\|redteam> [--reviewer-model id]` | Prints `{decision_id, action, route_id, reason}` for a dream phase's role. Writes no ledger; `dream-router.cjs` records it in its verdict as `route_decision`. |

`model-routes.json` is generated: edit the catalog or the template, then run
`node scripts/route.cjs dream-routes --write`. `dream-router.cjs enforce
--reviewer-model <canonical id>` also refuses (exit 3) an enforce route whose
canonical model is the reviewer's, compared case-insensitively through the
`identities` table; a reviewer or enforce identity the table does not hold counts
as the same model (invariant 5, D12). The caller takes the value from the review
verdict's `canonical_model_id`. A CLI on its default model (`gemini-cli-default`,
`codex-cli-default`) is the same model as any model of its provider. The three
arm rows (`P3-review`, `P3-enforce`, `P3-redteam`) serve their own role only: no
other role, escalation or checker pool contains them.

## The loop

1. **Eligibility.** Drop every route the task may not use: wrong org, a data
   class the surface does not permit, unaccepted terms, trust too low, no
   Article XII authority.
2. **Funding.** Rank what is left: seat headroom first, then budgeted API. An
   exhausted seat never silently buys API.
3. **Quality.** The rubric picks the tier and effort.
4. **Verify and escalate.** The lead runs the task's `Done when` command fresh.
   A failure moves one step up the ladder (same route at the next effort, then
   the next tier); the third failure stops the task as BLOCKED. A route that is
   rate-limited or unavailable re-ranks within the same tier and does not count
   as an attempt.

## Invariants

- Only the verifier triggers escalation; a model's confidence never does.
- The ledger refuses an outcome whose verifier is the route that produced the
  work (anti-collusion).
- Escalation never crosses eligibility: a client-confidential task never
  escalates onto a seat or consumer surface.
- A Decision is replayable: the same recorded inputs give the same Decision.
- Routing accepts only a routing-scoped Article XII grant (`route:<provider>`).
- At use time, `allocation-guard` checks that a spawned agent's model matches
  the open Decision, and `route-egress-guard` checks a vendor CLI call against
  it (hooks.md), re-running the router's own `eligible()` on the current route
  row with today's date, the current trust score, catalog, matrix and resource
  graph (STORY-R23); a harness that ships no router fails that check closed.
  The data-class rule blocks in every hook profile.

## Credential custody

The data class decides which OS account runs the work, because a hook that
reads commands as text cannot see every way a shell reaches a vendor:

| Data class | Worker account |
|---|---|
| `public`, `internal`, `org-confidential` | `seat`: may hold seat logins |
| `client-confidential`, `sovereign-au`, anything unknown, miscased or missing | `restricted`: holds no seat credential |

`workerAccountFor(dataClass)` in the router library returns that answer; its
seat list mirrors the egress guard's, and a test fails if they differ.

Under a restricted Decision, `route-egress-guard` blocks every tool call
(Bash, Monitor, Read, MCP process tools and the rest), in every profile, while
a seat credential is reachable from the session: `CLAUDE_CODE_OAUTH_TOKEN`
or `COPILOT_GITHUB_TOKEN` set, or a Claude `.credentials.json`, Codex `auth.json` or
Gemini `oauth_creds.json` under `CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
`GEMINI_CLI_HOME` (a relative value resolves against the shell's working
directory) and always under `HOME` and the account's passwd home. A file counts
when this process can open it, or when the open is denied but the file or a
directory above it belongs to this user (the owner can chmod it back). The
walk stops at that base, or, when the base itself cannot be stat'd, at the
first ancestor above it that can be. So a root-owned file this user cannot
read still blocks when it sits in any directory the user owns. It names each
credential and never prints a value; a path with characters it will not echo
is named by its kind and the variable it came from. GitHub credentials other
than Copilot's own `COPILOT_GITHUB_TOKEN` do not count: restricted work still
needs git. API-surface keys (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`,
`CODEX_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`) do not count either: the
§7 matrix lets some restricted work use an allowlisted API route. A 64-hex
Decision id with no ledger line, a deleted ledger included, counts as data
class unknown, so the check runs.

The class comes from `decisions.jsonl`. If the guard cannot read that ledger
(not a regular file, unreadable, over 64 MiB, or a line over 1 Mi characters),
it cannot tell a seat-permitted Decision from a restricted one, so it treats
the class as unknown, which is restricted. A seat session holds seat
credentials, so under any named Decision every tool call then blocks. That is
deliberate (fail closed). To recover, work from outside the blocked session:
start a new session with `NOMARK_ROUTE_DECISION_ID` unset, or set to a
Decision in a readable ledger, and rotate or repair the ledger from a shell
that is not under the guard (move the bad file aside and start a fresh
`decisions.jsonl`).

The hook only catches a misplaced credential. It does not replace the account
split, and an agent that can write the routing ledger can forge the data class
and turn it off. The split itself is an owner action on the KITT VM: create the
restricted account, keep seat credentials out of it, and have the orchestrator
pick the account from the Decision. Until that exists, restricted work relies
on the egress guard's command parser alone.
