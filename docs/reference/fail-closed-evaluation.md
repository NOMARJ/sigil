# Fail-closed bounded rule evaluation

A checklist for any hook, gate, or scorer that evaluates a condition or
expression against untrusted or variable input — measured-gate thresholds,
future instinct `context_match` predicates, lifecycle `entry_criteria` /
`exit_criteria`, and anywhere else the kernel or a script grows an expression
evaluator. Source patterns: `crates/buzz-acp/src/filter.rs` (bounded,
fail-closed expression evaluation) and `crates/buzz-core/src/git_perms.rs`
(anti-weakening union semantics), block/buzz.

A slow or broken guard must narrow what's allowed, never widen it.

Every constant, test name, and behaviour below was read from block/buzz at
`eed74bde2f4797714335ac10c56c0b0244c1def4` (2026-08-30), not recalled. If you
extend this checklist, read the source — do not quote it from memory.

## The checklist

1. **Expression byte cap.** Reject oversized input before evaluating it —
   `filter.rs` caps at 4096 bytes (`MAX_EXPR_LEN`) specifically because the
   blocking thread it runs on cannot be cancelled once dispatched, so the cap
   has to hold before dispatch, not after.
2. **Hard timeout.** Wrap the evaluation itself in a wall-clock timeout —
   `filter.rs` uses 100ms (`EVAL_TIMEOUT`) — so one pathological expression
   cannot stall the caller indefinitely.
3. **Concurrency permit owned by the evaluating closure.** Bound concurrent
   evaluations with a semaphore (`MAX_CONCURRENT_FILTER_EVALS = 4`), and move the *owned* permit into the
   blocking closure itself (not held by the caller). The permit is then only
   released when the closure actually finishes, so a caller that times out
   cannot leak a permit that a wedged evaluation still holds — the semaphore
   stays a true bound on live evaluations even under repeated timeouts.
4. **Any error or timeout ⇒ deny the whole call.** Never fall through to the
   next rule on failure. `filter.rs` returns `None` for the entire match —
   not "skip this rule, try the next" — on both a timeout and an eval error,
   pinned by `test_filter_error_fails_closed_no_fallthrough`. A gate that
   treats "I couldn't evaluate this" as "this rule doesn't apply" is a gate
   an attacker can trip on purpose.
5. **Circuit breaker on repeated timeouts.** Track consecutive timeouts per
   rule; after N in a row (`filter.rs` uses `MAX_CONSECUTIVE_TIMEOUTS = 5`),
   log at ERROR and treat the rule as permanently disabled — fail closed
   (no match) — instead of retrying forever. Check the counter *before*
   evaluating, and reset it on any evaluation that completed, whether it
   returned true or an explicit `false`, so a single slow expression doesn't
   retire a rule that later recovers. Only timeouts increment the counter: a
   plain eval error already denies the call, so counting it too would retire
   rules for a fault the breaker isn't there to absorb.
6. **The anti-weakening invariant.** An explicit grant or override may never
   *lower* a destructive-operation default below its built-in floor.
   `git_perms.rs`'s branch protection unions all matching rules, but an
   explicit `push:member` rule that permits fast-forward pushes still cannot
   permit force-push or branch deletion — those stay gated at the built-in
   Admin default regardless of the weaker explicit rule. Pin each such
   invariant with one named regression test per destructive operation, not
   a single combined test — `git_perms.rs`'s
   `evaluate_push_member_cannot_weaken_destructive_defaults` asserts FF-push
   allowed, force-push denied, and delete denied as three separate
   assertions in one test, each traceable to the operation it protects.

## Anti-gaming

If a rule keeps tripping the circuit breaker or keeps getting denied by the
anti-weakening invariant, the fix is narrowing the rule or the input — never
raising the byte cap, extending the timeout, bumping the consecutive-timeout
threshold, or adding an override path around the destructive-default floor to
make the failure go away.
