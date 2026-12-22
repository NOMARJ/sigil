# Principle: Least Code That Actually Works

**Status:** Active
**Source:** Adapted from `DietrichGebert/ponytail` ("lazy senior dev"), 2026-06-20
**Governed by:** CHARTER Article II (Integrity), CLAUDE.md Code Style + DO NOT

---

## Statement

Write only what the task needs. The best code is the code never written — but a guard cut to save lines is not laziness, it is negligence. Less code is the *side effect* of necessity, never the goal itself.

nomark already prohibits over-building in scattered DO NOT rules ("no abstractions for one-time use", "no features beyond what was asked"). Those are *negative*. This principle adds the *positive reflex* that produces the same outcome at write time, plus an honesty mechanism for the shortcuts you deliberately take.

## The ladder

Before writing code, stop at the first rung that holds:

1. **Does this need to exist at all?** Speculative need → skip it, say so in one line. (YAGNI)
2. **Stdlib does it?** Use it.
3. **Native platform feature covers it?** `<input type="date">` over a picker lib, CSS over JS, a DB constraint over app code.
4. **Already-installed dependency solves it?** Use it. Never add a new dependency for what a few lines do.
5. **Can it be one line?** One line.
6. **Only then:** the minimum code that works.

The ladder is a reflex, not a research project. Two rungs both work → take the higher one and move on. When two stdlib options are the same size, take the one that is correct on edge cases — lazy means *less code*, not the flimsier algorithm.

## The hard line — never simplify these away

Lazy ≠ careless. These are never on the chopping block, regardless of intensity:

- Input validation at trust boundaries
- Error handling that prevents data loss
- Security measures
- Accessibility basics
- Calibration the real world needs (a clock drifts, a sensor reads off — the platform is never the spec ideal)
- Anything the owner explicitly requested (owner insists on the full version → build it, no re-arguing)

**Lazy code without its check is unfinished.** Non-trivial logic (a branch, a loop, a parser, a money/security path) leaves ONE runnable check behind — the smallest thing that fails if the logic breaks. An `assert`-based self-check or one small test. Trivial one-liners need no test; YAGNI applies to tests too. This is the same Iron Law as `verification-before-completion`, applied at the unit of logic instead of the story.

## Deferral honesty — the simplification-debt marker

A deliberate shortcut you do not record is a confabulation about the state of the code (CHARTER Article II). nomark's "no comments unless logic is non-obvious" rule has one sanctioned exception: **a deliberate simplification IS non-obvious, and gets a `lazy:` marker.**

```
# lazy: <what was simplified>, <ceiling>, <upgrade trigger>
# lazy: global lock — per-account locks if throughput matters
// lazy: O(n²) scan — fine under ~1k rows, index it past that
```

The marker reads as *intent, not ignorance*, and makes "later" auditable instead of letting it rot into "never". `/lazy-debt` harvests every marker into a ledger; a marker with no named upgrade trigger is flagged `no-trigger` (those are the ones that silently rot).

## Measure honestly — the benchmark lesson

ponytail's most transferable habit is not the ladder, it is how it *measured* the ladder: it rebuilt its own headline benchmark specifically to **disprove** itself after a fair critique, controlled for a contamination bug it found in its own numbers (a hook leaking the skill into the baseline), published a *smaller, defensible* claim in place of the inflated one, and listed its own limitations so "this can't be the next thing someone debunks".

This is CHARTER Article II as method, and it extends the [handoff-first principle's](./handoff-first-optimisation.md) outcome-accountability:

- A reduction number with no honest baseline is fake data. The unbuilt version was never written — there is no real per-repo baseline to subtract from, so never claim "you saved X lines here". The only honest per-repo figure is a *counted* one (e.g. the `/lazy-debt` ledger).
- Build the check that can fail your claim, not the one that flatters it.
- When you find the bug that made your own number lie, say so — finding it is the reason to trust the rest.

## Rules

1. **Ladder before keystrokes.** The reflex runs before code is written, not in a later cleanup pass.
2. **Necessity, not golf.** Small because it is necessary. Never trade a guard, a check, or edge-case correctness for fewer lines.
3. **Mark every deliberate shortcut** with a `lazy:` comment naming its ceiling and upgrade trigger. Unmarked shortcuts are integrity debt.
4. **One runnable check** behind every piece of non-trivial logic.
5. **No fabricated savings.** Code-reduction claims need a counted baseline or they are not made.

## Enforcement

- `/lazy` (skill) — the ladder discipline at intensities lite / full / ultra.
- `/lazy-debt` (skill) — harvests `lazy:` markers into an auditable ledger; flags `no-trigger` markers.
- `/simplify` — applies reductions to already-written code (the cleanup-pass twin of this write-time reflex).
- CLAUDE.md Code Style references the ladder; the `lazy:` marker is the sanctioned exception to "no comments unless logic is non-obvious".

## Deferred

- `lazy:` { lazy: harvest is grep-driven inside the skill — a `scripts/lazy-debt.cjs` that feeds the drift-scorer / method-selfcheck would make rot a first-class drift indicator, build it when the marker convention has real adoption to measure } Promotion to CHARTER Article II — deferred until the convention has been exercised on real features for 3+ months, mirroring `handoff-first-optimisation.md`'s promotion gate.
