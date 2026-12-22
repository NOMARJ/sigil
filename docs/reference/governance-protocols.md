# Governance Protocols — Reference

> Progressive-disclosure reference for the governance kernel (CLAUDE.md).
> Governed by CHARTER.md. The kernel carries the binding rules; this file
> carries the full mechanics: Article XII grants, delegation manifests,
> worktree isolation, F-025 trust mechanics, calibration format.

## CHARTER Article XII — `--high-agency` pathway

The external-action hook requires a signed grant for tools classified as `block`. Strict profiles also require a grant for flagged tools and unclassified MCP calls. Protected file edits require a signed grant at every profile. The hook checks the session, project, tool and complete arguments against the signed scope. Transcript recency supplies context for the decision log.

The grant CLI accepts a command, review reason, Ed25519 approval, scope and expiry within 24 hours. It writes approved records to `.nomark/audit/high-agency-grants.jsonl`. Both `active` and `revalidate` verify the current public key, signed conditions, expiry, revocation and issuing trust level on lookup. The latter returns the decision reason.

See [protected-action approval](protected-action-approval.md) for key provisioning, approval and migration.

### CLI exit-code contract

`high-agency-grant.cjs`, `authorize.cjs` and `mee-event.cjs` report failures through the closed contract in `scripts/lib/cli-error.cjs`: one JSON line on stderr, `{"error":<category>,"message":…,"retryable":<bool>}`, and the category's exit code.

| Category | Exit | Retryable | Used for |
|---|---|---|---|
| `ok` | 0 | — | success |
| `input` | 1 | no | bad arguments, malformed JSON, a manifest or event that fails validation, a missing precondition |
| `network` | 2 | yes | not emitted by these three CLIs, with one recorded exception: `high-agency-grant.cjs sign` still exits 2 on a missing owner key (pinned by `high-agency-grant-ed25519.test.cjs`; re-homing it to `auth` is a follow-on) — a caller must not retry that exit |
| `auth` | 3 | no | the approval signature is rejected, or a well-formed manifest does not authorise (revoked, expired, scope escalation) |
| `other` | 4 | no | an unexpected exception at the CLI boundary, or a derived-state regeneration (`mee-event.cjs aggregate` / `project`) that failed to write — nothing to reconcile, re-running is safe |
| `conflict` | 5 | no | refusing to clobber existing state — `keygen` without `--force` |
| `delivery_unknown` | 6 | **never** | a ledger append or manifest write threw, so the record may be absent, complete or truncated |

**`delivery_unknown` is never retried, by any caller, ever.** Node reports *that* `appendFileSync`/`writeFileSync` threw, never how many bytes reached the file, and nothing observable afterwards separates "no bytes landed" from "half a record did". Every failure of the write call itself therefore classifies as `delivery_unknown` — fail-closed, because the alternative (assume nothing landed, retry) double-writes an append-only governance ledger, which is a CHARTER Article II integrity failure, not a storage inconvenience. Failures *before* the write — creating the parent directory — stay ordinary errors: nothing was written yet. Some write-call errors are open-time (ENOENT, EACCES) and so also pre-write; they are still reported as exit 6, because an errno allowlist that is wrong once licenses the double-write, and an over-report costs only a manual read. The correct response to exit 6 is to read the file and reconcile, never to re-run the command. `authorize.cjs rotate` says which of its three steps failed and names the archive that now holds the only copy of the history.

Two caller-observed behaviours sit deliberately outside the contract, because adoption must not break a working caller:

- `active --tool <t>` with no covering grant prints `null` and exits **1** with empty stderr. That is an answer, not an error; `claude-harness/hooks/receipt-emit.cjs` and `peer-governance-proxy.cjs` read any nonzero status as "no grant". `revalidate` likewise exits 1 with its reasoned deny verdict on stdout.
- `sign` without an owner key exits **2** with a plain-text message, pinned by `scripts/__tests__/high-agency-grant-ed25519.test.cjs`. `sign()` is read-only, so it has no `delivery_unknown` case; re-homing it is a separate, caller-facing change.

Guards live in `scripts/lib/durable-write.cjs`. `fail()` is called only from a CLI entrypoint — never from a function that is also required in-process (`hook-dispatch.cjs`, `wave-report.cjs`, `allocate.cjs` and the test suites inspect the returned `{ok, errors}` object), because `fail()` exits the process. Those functions return `{ok:false, deliveryUnknown:true, errors}` instead; `mee-event.cjs`'s `writeCalibrationEvent` keeps its documented never-throw, never-exit contract that way.

### Point-of-use re-validation

`active()` returns the grant or null. `revalidate(tool, at, opts)` returns the same decision with a reason. Both read one ledger snapshot and check the signed grant under the current verification key.

- **Revoked?** A later ledger entry `{"type":"revocation","revokes":"<grant-id>"|"*","ts":"<ISO-8601>"}` withdraws the grant from its own timestamp onward. Write one with `revoke --id <grant-id> [--reason "…"]`. Revocation is by **appending**, never by deleting a line — the ledger is append-only, and a revocation that erases its own evidence is not an audit trail. A revocation is not owner-signed, deliberately: revoking is *tightening*, and requiring a signature to surrender authority would make surrender the harder path.
- **Has trust dropped since issuance?** `write()` stamps `trust_at_issue` on every entry. If the autonomy level (CHARTER XI.3) is lower at the point of use than it was at issuance, the grant no longer holds. The comparison is deliberately **relative**: an absolute trust floor on an Article XII action would let a high trust score stand in for an owner instruction.

Every unanswerable question denies. A `trust_at_issue` that is absent (a grant predating this check), unreadable, or non-numeric, and a trust score that cannot be read at the point of use, all return `ok: false`. `null` is distinct from absent — it records that no score existed at issuance, so there is no baseline a drop could be measured from, and that is reported as `trust_comparison: "no-baseline"` rather than passed silently.

Callers: `.claude/hooks/peer-governance-proxy.cjs` (external-action provenance) and `.claude/hooks/hook-dispatch.cjs` (disabling a protected governance hook). A negative verdict supplies no grant.

Reference: CHARTER Article XII; hook `.claude/hooks/peer-governance-proxy.cjs` (the gate that reads the ledger); `/authorize` for batched multi-worker delegation.

### ed25519 grant signatures

Grant issuance requires an Ed25519 public key. For a protected action, the hook requires the owner public key in the managed launch environment. A legacy freeform configuration cannot issue a grant.

**Approval format.** `ed25519:v1:<conditions>:<sig_b64>` — `<sig_b64>` is the standard-alphabet base64 of the 64-byte signature (88 chars, `==`-terminated); it is split off at the *last* `:` because `<conditions>` contains the colons of the ISO expiry.

**Conditions grammar (canonical, strict).** Exactly:

```
command=<cmd>&scope=<csv>&expiry=<ISO-8601>
```

in that key order. Three clauses, no more, no fewer. No whitespace anywhere in the string; no unknown keys; no duplicate keys; no reordering tolerance; no `=` inside a value; no empty value. Any deviation rejects — the verifier never normalises, reorders, or repairs a clause before checking it, because a repaired clause is a clause the owner did not sign. `<csv>` is the scope list joined with `,` after trimming, which is exactly what `sign` emits.

**Signed message.** `"nomark:grant-auth:v1\0" + <conditions>`, as UTF-8 bytes, signed with ed25519 via `crypto.sign(null, msg, key)` (no pre-hash). The NUL byte terminates the domain separator so no conditions string can be re-read as a different domain.

**Two independent checks in `validate()`.** The signature must verify over the embedded conditions, *and* the embedded conditions must match the grant argv (`--command`, the normalised `--scope` csv, `--expiry` byte-for-byte). A signature over conditions other than the grant being validated fails with `signed conditions mismatch: …`, distinct from a signature failure. Expiry rules (not past, within 24h) still apply — a validly signed expired grant is still refused.

**`write()` re-establishes all of it, independently.** `validate()` is not the only door into the ledger: `write()` is exported, and its job is to stop entries smuggled past `validate()`. So it re-verifies the signature, re-binds the signed conditions to the grant it is being asked to persist, and re-applies the 24h expiry ceiling. Verifying only the signature there would be a hole rather than a defense — an authentic owner signature over `scope=Edit` would carry a `scope=[Edit,Bash]` grant into the ledger, and `active("Bash")` would then return it. The expiry ceiling is re-applied for the same reason: a bound enforced on only one call path is not a bound. The one deliberate looseness is that `write()` compares expiry by *instant* rather than bytes, because `validate()` re-serialises a signed `…T16:00:00Z` to `…T16:00:00.000Z`; a byte comparison there would reject every legitimate grant.

The [protected-action approval procedure](protected-action-approval.md) documents owner-side signing and worker-side verification.

**Not done here.** The chains owner-approval gate (`chains/gates/owner-approval.control.json` — requires an unsigned `owner-approval.json` artifact carrying `approved: true`, a statement, and an ISO timestamp) still answers "did the owner approve" separately from this verifier. Unifying the two behind one verifier is the deliberate follow-up named in the buzz assessment (pick 7) and is out of scope for this change.

## Delegation Authorization

When a parent session delegates work to multiple child workers and claims "owner authorized X", the children have no independent way to verify the parent's claim. The **authorization manifest** at `.nomark/authorizations/` provides verifiable provenance.

**Owner creates** a manifest via `/authorize` (skill at `.claude/skills/authorize/SKILL.md`) when authorizing a batched delegation:
- Verbatim owner quote preserved (`source.owner_quote`)
- Scoped operations + features (`scope.operations`, `scope.features`)
- Cost ceiling (`scope.cost_ceiling_usd`)
- Expiry (`expires_at`)
- Freeform owner signature matching `.nomark/config/owner-signature.json` pattern (`approval`)

**Workers verify before acting:**
```
node scripts/authorize.cjs verify --path <manifest>
```
A worker that proceeds on an unverifiable claim (manifest missing, expired, revoked, signature pattern mismatch) is committing an integrity breach per CHARTER Article II.

**Workers cite after acting:**
```
node scripts/authorize.cjs cite --id <manifest_id> --worker <agent> --action <op> [--cost-usd N]
```
The append-only audit log at `.nomark/audit/authorizations.jsonl` links the worker's actions to the manifest. Future audits can verify `source.owner_quote` against persisted session transcripts and reject any commit citing a non-existent or expired manifest.

**Convention notes:**
- Manifest IDs are UTC-dated (`auth-YYYY-MM-DD-{slug}`). Use UTC date when constructing filenames or referring to manifests; local-date drift will produce broken references.
- Manifests are forward-only — never edit a created manifest. Revoke or let expire; create a new one if scope needs to change.
- The MVP authorization signal is text-quotation provenance. Cryptographic signing is a future hardening path — switch `owner-signature.json` `format` to `pgp` or `hmac` when needed.

See `.nomark/authorizations/README.md` for the full convention; `scripts/authorize.cjs --help` for CLI usage.

**Owner approvals are signal-triggered gates, by design.** Every owner approval in nomark is a discrete, externally-observable signal that flips a fail-closed gate — never a suspended workflow waiting to be resumed. Two mechanisms carry it. The **`owner-approval` chain gate** (`packages/method/chains/gates/owner-approval.control.json`, `fail_closed: true`) is three checks against `{run_dir}/owner-approval.json` — the file exists, it parses, and it carries `approved=true` with a non-empty owner statement and an ISO timestamp — so absence of the artifact is absence of permission, and no agent writes that artifact on its own authority. The **lifecycle approve signal** (`node scripts/lifecycle-engine.cjs approve <name> <instance>`) records an `owner_approval` entry in `gate_decisions` with `source: 'cli'` and advances `current_stage`, gated purely on the owner running the command. Neither mechanism holds queued or suspended state between the request and the answer, so there is no intermediate state to lose, expire, or resume incorrectly. A suspend/resume workflow engine is therefore deliberately NOT built, and buzz is the validation rather than the counter-example: its purpose-built `request_approval` executor — the engine that shape would require — is unfinished in buzz itself, while its `reaction_added` trigger (a discrete signal flipping a gate) is the part that works. Adding a third coordination engine here would be the ADR-0006 failure mode; the signal-triggered shape is the cheaper and more durable one.

## Worktree Isolation

When a parent session spawns a worker with `isolation: worktree`, the worker MUST verify it is genuinely operating in an isolated worktree before its first commit. Manifest verification alone does not prove isolation — a worker can hold a valid manifest yet still be running in the primary repo if its worktree never engaged, committing directly to the real default branch and bypassing the isolation contract.

**Workers verify before first commit:**

```bash
node scripts/verify-worktree-isolation.cjs || { echo "BLOCKED: worktree isolation check failed — refusing to act in primary repo"; exit 1; }
```

The script reads `git rev-parse --show-toplevel`, `git rev-parse --absolute-git-dir`, and `git rev-parse --abbrev-ref HEAD`, then asserts:

- `toplevel` is NOT the primary repo (resolved from `$CLAUDE_PROJECT_DIR`, overridable via `--primary`), and
- the current branch starts with one of `worktree-` (covers the Workflow tool's `isolation:'worktree'` branches — used by `/wave` fan-out — and the legacy `worktree-agent-`), `worker/`, or `wave-`.

It exits 0 when isolated, 1 with a `BLOCKED:` stderr line otherwise, and 2 on git-invocation failure. Output is always a single-line JSON envelope on stdout (`{ isolated, toplevel, gitDir, branch, primary_repo, reason }`).

**The `--allow-primary` escape hatch** exists for the rare legitimate case where a session genuinely runs from primary on the owner's behalf (e.g. an interactive owner-driven autopilot run, not a worker spawned via delegation). Using `--allow-primary` while operating under a delegation brief that specified `isolation: worktree` is a breach.

This check is also a hard precondition in `.claude/skills/autopilot/SKILL.md` (Preconditions §7).

## Social Contract Mechanics (F-025)

### Difficulty-Weighted Scoring
Story completions earn trust based on scope: trivial +0.02, moderate +0.05, complex +0.10. Scope is read from `**Scope:**` field or `[scope]` in story title in progress.md. Monotony detector flags sessions where all completions are trivial.

### Drift Canary
Session-end auditor compares early vs late session structured commit ratio. If late-session governance discipline significantly degrades, drift is flagged in the reputation summary. Only activates on sessions with 6+ commits.

### Cross-Model Enforcer
Session-end hook writes `pending-audit.json`. A separate enforcer session (`/enforcer`) independently validates audit findings from isolated context. Enforcer verdict wins on disagreement. Owner can override with logged reason.

### Anti-Collusion
In Agent Team parallel execution, lead must independently re-run verification for each teammate's stories. Accepting DONE without re-verification = S1 breach. Trust entries are agent-scoped with role tags.

## Calibration & Confidence Annotation

When making predictions or judgments in high-stakes contexts (architecture decisions, trust assessments, feasibility estimates, debugging diagnosis), **frame predictions explicitly with stated confidence**. This enables calibration analysis—tracking whether your stated confidence aligns with actual outcomes (Tetlock-style judgment quality tracking).

### Format

```
I predict [prediction statement] with ~[Y]% confidence because [reasoning].
```

Where:
- `[prediction statement]` is a clear, verifiable claim (e.g., "this PR will pass CI", "the bug is in parser.rs line 47", "this refactoring won't break the API")
- `[Y]%` is your confidence as an integer 0–100
- `[reasoning]` briefly explains your basis (e.g., "similar case worked before" or "we haven't modified this section")

### Examples

**Example 1 (high confidence, explicit reasoning):**
> I predict this test will pass with ~85% confidence because the logic mirrors a working case from last week and we added no edge-case handling.

**Example 2 (moderate confidence, acknowledging uncertainty):**
> I predict the OOM is from the new batch processor with ~45% confidence because the heap profile shows growth there, but we haven't ruled out concurrent garbage collection interaction.

**Example 3 (low confidence, appropriate for exploratory work):**
> I predict the schema migration will be the bottleneck with ~20% confidence because load testing hasn't covered this workload and the vendor docs are sparse.

### Calibration bands (internal use)

The archive uses five equal-width confidence bands for stratified analysis:

- **[0–20%):** "Coin flip" predictions; effectively guessing. Used when no clear signal exists; outcome data is primarily noise.
- **[20–40%):** "Leaning against" — more uncertainty than confidence. Useful for highlighting surprising or counterintuitive findings.
- **[40–60%):** "Near-even odds" — genuine uncertainty. Appropriate for novel situations, novel-edge-case combinations, or first-time patterns.
- **[60–80%):** "Leaning toward" — reasonable confidence with acknowledged caveats. The most common band for day-to-day decisions.
- **[80–100%):** "High confidence" — strong signal from repeated exposure, clear pattern, or rigorous verification. Reserve this for facts, not judgment calls.

### Purpose

Calibration data feeds MEE (Meaning Extraction Engine) outcome inference. As sessions accumulate predictions and outcomes, the archive computes Brier scores (mean squared accuracy gap) per band. Over time, this reveals whether you're overconfident, underconfident, or well-calibrated—and in which contexts (debugging vs. architecture, familiar vs. novel domains). This is the foundation for Tetlock-style judgment training and for calibration-aware autonomy gradients (STORY-005).
