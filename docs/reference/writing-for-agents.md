# Writing for Agents — Reference

> Adapted from `mattpocock/skills` (skills/productivity/writing-for-agents) — rewritten for NOMARK governance.
>
> Progressive-disclosure reference for the governance kernel (CLAUDE.md).
> Load when writing or editing any document an agent consumes: a skill, the
> kernel, an agent prompt, a reference doc reached by a pointer. The packaging
> differs; the writing does not — the same levers make each one predictable,
> because the agent repeats the same *process* every run. Progressive
> disclosure itself is settled in ADR-0013; this file is how you execute it.

## Context pointers

A **context pointer** is a reference held in the agent's context that names
out-of-context material and encodes the condition for reaching it. The row in
this repo's Reference Map is one; a skill's `description` is the same object
(mechanics in the `skill-create` skill). The pointer's *wording*, not its
target, decides when the agent reaches the material and how reliably. A
must-have target behind a weakly worded pointer is a variance bug: sharpen the
wording first, inline the material only if sharpening fails.

A pointer does two jobs — state what the material is, and list the **branches**
that should trigger reaching it (a branch is a distinct case the document
handles, so different runs take different paths through it). Every word of an
always-loaded pointer costs on every turn, so it earns harder pruning than the
body:

- **Front-load the leading word.** The pointer is where it does its triggering work.
- **One trigger per branch.** Synonyms that rename a single branch are one branch written twice. Collapse them; keep only genuinely distinct branches.
- **Cut identity the body already carries.**

## The two loads

Every document and pointer you add spends one of two budgets:

- **Context load** — the cost of always-loaded material on the agent's window: a Reference Map row, a skill description, anything resident every turn, spending tokens and attention whether or not it fires.
- **Cognitive load** — the cost on the owner: which documents exist and when to reach for each. The owner is the index. This is explicitly **not** a cost to minimise: it is the price of human agency. Spend it where human judgement matters; remove it where it does not.

Material reached only through a pointer escapes context load at the price of the
pointer's own line. Material with no pointer at all rides entirely on cognitive
load.

## Information hierarchy

A document is built from two content types: **steps** (ordered actions the agent
performs) and **reference** (definitions, rules, facts consulted on demand). They
mix freely — all steps, all reference (this file), or both. The decision is where
each piece sits on the **information hierarchy**, a ladder ranked by how
immediately the agent needs the material:

1. **In-file step** — the primary tier: what the agent does, in order.
2. **In-file reference** — consulted on demand. Often a legitimately flat peer set (every rule of a gate on one rung). That is an arrangement, not a smell.
3. **Disclosed reference** — pushed into a separate file, reached by a context pointer, loaded only when the pointer fires. Spans a sibling file in the same folder through fully external reference any document can point at.

Push too little down and the top bloats; push too much and you hide material the
agent actually needs. That tension is the whole decision.

**The branching test** settles it: inline what every branch needs, push behind a
pointer what only some branches reach. When a document has steps, in-file
reference that should have been disclosed buries them and turns attending to
them into a coin flip — a variance lever, not merely a legibility one.

**Co-location** is the within-file companion: the ladder decides *how far down* a
piece sits, co-location decides *what sits beside it* once placed. Keep a
concept's definition, rules, and caveats under one heading, so reading one part
brings its neighbours with it. Distinct from duplication — that repeats one
meaning in two places; scattering fragments one meaning across many.

**Sprawl** is the failure mode here — a document simply too long, even when every
line is live and unique. Attention thins across the excess, and every extra line
is one more to keep relevant. The cure is the ladder: disclose reference behind
pointers, and split by branch or sequence so each path carries only what it needs.

## Evidence trust order

An agent reading a repository to say what is true ranks its sources, and the
ranking is fixed: the code and directory layout first (what exists),
git log second (what actually moved, and when), decision logs and in-flight
build or handoff documents third (what is claimed to be in flight), and README, roadmap
and progress prose last, and only for open intent. Prose is a Reported source
in the sense of `session-conventions.md` ("Evidence classes"): it records that
something was said. A status in it is confirmed only by finding the
implementing source, the artifact, or a runnable check that passes — and the
document that carries the status cites that evidence next to it, so a reader
can audit every tick. What cannot be evidenced stays unconfirmed and says so;
it is never promoted to match a neighbour, a count, or a deadline.

Applied to `progress.md`: a `**Status:** DONE` line is a claim until its
`Evidence:` names the command and the output that proved it. The
re-verification pass in `.nomark/evidence/2026-09-20-progress-reverification.md`
is the form: one row per DONE line in the branch-scoped sections, the command
re-run, the pasted result, or the qualifier `unverified (re-labelled)` written
onto the Status line. Re-labelling edits the qualifier — the log is the audit
trail and is never deleted.

Prior art: agenttrail's backfill prompt (`bin/agenttrail.mjs`, `BACKFILL_PROMPT`;
sodiumsun/agenttrail, MIT) — "study this repo in trust order … verify every
status against the CODE, not the docs … if you cannot find evidence, leave it
unchecked and say so". Paraphrased; no agenttrail code is used.

## Completion criteria

Every step ends on a **completion criterion**, the condition that tells the agent
the work is done. Two properties make it a lever:

- **Clarity** — can the agent tell done from not-done? A vague bound ("understanding reached") invites **premature completion**: ending the step before it is genuinely done, attention slipping to *being done*. The visible **post-completion steps** supply the pull; the criterion's clarity is the resistance.
- **Demand** — how much it requires. "Every modified model accounted for" forces thorough work where "produce a change list" does not. Demand drives **legwork**, the digging latent in the wording rather than written as its own step. It is not step-bound: "every rule applied" binds a body of flat reference exactly as "every step done" binds a sequence, which is how an all-reference document still carries an exhaustiveness bar.

Defend in this order: **sharpen the bound first** — local and cheap. Only if the
bound is irreducibly fuzzy *and* you observe the rush, split the sequence to hide
the later steps. Hiding only works across a real context boundary (a hand-off or
a subagent dispatch); an inline call leaves the later steps in context and clears
nothing.

The strongest criteria are both checkable and exhaustive — which is the same bar
the Verification Protocol sets for a story's "Done when".

## Leading words

A **leading word** is a compact concept already living in the model's pretraining
that the agent thinks with while running the document (*evidence*, *gate*,
*drift*, *breach*). Repeated as a token, never as a sentence, it accumulates a
distributed definition and anchors a whole region of behaviour in the fewest
tokens by recruiting priors the model already holds.

It anchors twice. In the body, *execution*: the agent reaches for the same
behaviour every time the word appears, and inside flat reference it focuses
attention on a class of thing to look for. In a pointer, *invocation*: when the
word also lives in the owner's prompts and the codebase, the agent links that
shared language to the material and reaches it more reliably.

Coin your own only if nothing pretrained fits, and then define it clearly — an
invented word recruits no priors, so you pay in definition tokens what a
pretrained word gives free. Hunt for passages begging to collapse into one
token: a triad spelled out at three sites, a pointer spending a sentence to
gesture at one idea. You win twice — fewer tokens, and a sharper hook.

**Negation** is the failure mode beside this lever. Steering by prohibition drags
the forbidden behaviour into context and makes it *more* available, not less.
*Don't think of an elephant*, and the elephant is all there is: the negation is a
weak modifier that the strongly-activated concept overruns, so the ban half-reads
as an instruction to do the thing. **Prompt the positive** — state the target
behaviour so the banned one is never spoken. A prohibition earns its place only
as a hard guardrail you cannot phrase positively, and even then pair it with the
positive target so attention lands on what to do.

## Pruning

- **Single source of truth.** Keep each meaning in one authoritative place, so changing the behaviour is a one-place edit. **Duplication** — the same meaning in more than one place — costs maintenance and tokens, and inflates a meaning's prominence on the ladder past its real rank. It is the accidental inverse of a leading word, which repeats a token on purpose and never the meaning.
- **The environment is a source of truth too** — package manifests, config files, the directory layout, `--help` output — and a document that restates it is a **cache**: a copy of a lookup, earning its load only when the lookup is expensive. Cache what the agent cannot find by looking: the unwritten convention, the reason behind a choice, the gotcha no config confesses. Leave one-file, one-command lookups to the environment, where they cannot go stale.
- **Relevance.** Check every line: does it still bear on what the document does? A line loses relevance by never bearing on the task (mere exposition, or a branch that should be disclosed) or by going stale as the behaviour it describes changes. Shorter documents are easier to keep relevant. Without a pruning discipline the default fate is **sediment** — stale layers that settle because adding feels safe and removing feels risky, until you must core down through them to find what is still live.
- **The no-op test.** Hunt no-ops sentence by sentence: an instruction the model already obeys by default pays load to say nothing. The test — does this line change behaviour versus the default? — is model-relative, not reader-relative. Two people disagreeing about a no-op disagree about the default, and settle it by running the document, not by debate. When a sentence fails, delete the whole sentence rather than trim words from it. The test also grades leading words: a word too weak to beat the default (*be thorough*, when the agent is already thorough-ish) is a no-op, and the fix is a stronger word, not a different technique.

## The invocation choice (skills)

When the document is a skill, one frontmatter decision trades the two loads
against each other:

- **Model-invoked** keeps a `description`, so the agent can fire the skill autonomously and other skills can reach it. Typing its name still works — model invocation always *includes* owner reach; a description only adds agent discovery, never removes the human's. That description is permanent context load in exchange for discoverability.
- **User-invoked** (`disable-model-invocation: true`) strips the description from the agent's reach entirely: only the owner typing the name can invoke it, and no other skill can. Zero context load, paid for in the owner's memory — the `description` becomes human-facing, trigger lists stripped.

Pick model invocation only when the agent must reach the skill on its own, or
another skill must. If it only ever fires by hand, make it user-invoked and pay
no context load.

The consequence to plan for: two user-invoked skills can never call each other,
so shared reference between them must live in a third place — a plain reference
file outside the skill system, which any skill may point at. And when
user-invoked skills multiply past what the owner can remember, that piled-up
cognitive load is cured by a **router skill**: one user-invoked skill naming the
others and when to reach for each. A router can only hint, never fire — with no
description, nothing but the owner reaches those skills.

## A live tension in this harness

The negation lever above sits in direct tension with how this repo is written
today, and the tension is flagged here for the owner to weigh rather than
resolved unilaterally.

Measured 2026-09-05 against `claude-harness/skills/`: 300 skills, 229 of them
model-invocable, carrying roughly 41 KB of always-resident single-line
description text (multi-line descriptions add more — the measure counted the
first line only). The always-loaded kernel runs a 14-item "DO NOT" list, and 36
of those skill files carry the literal token `NEVER` somewhere in the body. That
is a lot of steering by prohibition.

Some of it is the sanctioned case — a hard guardrail with no positive phrasing,
where the ban is the point (fabricated evidence, guessed infrastructure, bypassed
gates). Some is probably restatable as a positive target and would steer better
for it. Which items fall in which bucket is an owner judgment carrying real
governance weight — CHARTER Article II lives in that list — so treat this section
as evidence for a `/board` call or a `harness-doctor` finding, never as licence
to rewrite the kernel's prohibitions.
