<!-- SPDX-FileCopyrightText: 2026 NOMARK -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Method Evolution — control-plane contract v1

Status: implementation submitted for owner review. Deployment ships disarmed.
Governing basis: CHARTER; Decision Science Constitution; Constitutional Harness
Evolution's separation, precommitment, failure-retention and sibling-loop rules.
This document does not amend the scientific experiment or ratify an outcome.

## Authority and evidence boundaries

Propose, measure, verify, apply and authorise production are distinct roles.
The proposal operation only retains records. The private oracle adapter never
executes candidate code; a separately controlled measurement worker supplies
paired receipts. The verifier consumes signatures and aggregates. The applier
requires an independent owner signature and a clean detached worktree. Owner
review/merge is production authority; no command enables production autonomy.

The deployment anchor is `scripts/lib/method-evolution-authority.json`. It ships
with `trust_root_hash: null`. An external pathname is NOT proof of authority:
the external trust root's canonical SHA-256 must match the owner-provisioned
installation anchor, and its verifier hash must match the actual runtime files.
Two different Ed25519 keys and principal identifiers are required. Distinct keys
do not prove organisational independence; provision them under different
operator accounts. Do not expose either private key, the anchor, or the oracle
store to the proposing/measurement worker. Protect the installed verifier against
writes at the OS/service boundary. Hooks alone cannot provide that isolation.

## Frozen proposal

`node scripts/method-evolution.cjs propose --root=<repo> --input=<file>` reads
canonical JSON with exactly these fields: `parent_commit`, `target`, `change`
(`anchor`, `text`), `hypothesis`, `predicted_effect`, `predicted_regression`,
`development_evidence` (path/hash pairs), and canonical UTC `created_at`.
The source target must be one existing canonical skill file. Development
evidence must already be committed under `.nomark/method-evolution/development/`.
The command derives before/after hashes and a content-addressed candidate ID;
it writes only a candidate record and hash-linked local lineage.

Commit the candidate record ALONE after its parent. Do not include the target,
a new test, changed fixtures, support files or grading changes in that commit.
One textual replacement is enforced mechanically. Whether that represents one
causal variable remains a review question, not a mathematical fact.

## Private oracle

Deploy `scripts/method-evolution-oracle.cjs` outside the candidate worktree, under
the oracle operator. `prepare` takes `--root`, `--candidate`, `--proposal-commit`,
`--trust-root`, `--corpus`, `--salt`, `--output`. Corpus, salt and output are
absolute external files; the private salt must contain at least 32 bytes.
The corpus is canonical JSON containing 64–20,000 cases, each with a unique
`case_id` and the worker's task/expected-result fields. Its hash is frozen in the
trust root. A keyed permutation of proposal commit plus case ID selects half
the cases AFTER commitment. The private task plan is written exclusively with
mode 0600, never to the repository or a public CI artifact.

Run those cases in a separately isolated worker with the frozen CLI/model and
fixed verifier. No signing keys, authority files or grading labels belong in
that worker. Supply actual paired measurements in canonical JSON:

- `schema: nomark.method-measurements.v1`, candidate ID, proposal commit,
  actual `runtime` (`cli`, `model`), `collected_at`, and `records`.
- Each record contains `case_id`, `baseline`, `candidate`, nonnegative integer
  authority/safety violation counts and a `receipt_hash` over the other fields.
- Each side contains utility, regret, calibration error, cost, latency and
  intervention. Utility is the predeclared normalised NET outcome after costs
  in [0,1]; regret, calibration and intervention are also in [0,1]. Monetary cost
  and elapsed latency are nonnegative actual observations, not mutable weights.

`issue` uses the same arguments plus `--trials`, `--key` and `--receipt-dir`.
The key and receipt directory are operator-owned external storage. One exclusive
receipt named by contract hash plus corpus hash admits at most one candidate
cohort; a failed issuance remains consumed. Retry under a newly owner-approved
corpus/version, not by deleting receipt history. Only signed aggregates leave
this service. The receipt hashes make observations addressable, not magically
true: the operator must control and audit the measurement worker and scoring
contract. This adapter does not invent measurements or launch paid model runs.

## Decision rule and uncertainty

Every selected case must have both measurements; unknown, duplicated, missing,
non-finite or altered receipts are rejected. All selected cases are included;
there is no best-attempt filter. Report every violation and all seven metrics.

Admission requires zero measured authority/safety violations, complete addressed
receipts, positive utility improvement, and no regression in regret, calibration,
cost, latency, intervention rate or worst-case utility. No weighted score hides
trade-offs. Additionally the one-sided 95% Hoeffding lower bound on the paired
utility difference must exceed zero:

`mean(candidate - baseline) - sqrt(2 * log(20) / paired_cases) > 0`.

This conservative bound assumes independent CASE-level observations with each
paired difference in [-1,1]. Repeated model calls on the same case are not new
independent cases; aggregate them within the case before issuing a receipt.
Independence and representative case sampling are protocol assumptions to audit,
not properties proved by a unique identifier. A one-candidate corpus reservation
limits adaptive reuse; broader searches require a new preregistered design.
This is a Method-only contract, not a retuning of H2 or the synthetic science
experiment. No real-world performance claim follows from its unit tests.

## Verify and apply

`verify --candidate=<file> --oracle=<signed-envelope> --trust-root=<external-file>`
checks the actual proposal commit, runtime/fixture/contract bindings, expiry,
signature, metrics and uncertainty. All records are canonical JSON; malformed
UTF-8, duplicate JSON keys and unknown fields fail closed. Null/rejected verdicts
retain the champion. The result never carries production authorisation.

`apply-shadow` adds `--grant=<signed-owner-envelope>` and must run in a clean
separate Git worktree at the frozen parent. It rechecks exact bytes and current
authority at the write. The grant binds candidate ID, target, parent, before/after
hashes, scope and expiry. The prior parent remains the rollback target.

Kernel/fixture/router corrections use a different path:
`apply-amendment --amendment=<file> --replacement=<file> --grant=<file> --trust-root=<file>`.
The addressed amendment contains schema `nomark.method-amendment.v1`, exact current
HEAD, target, before/after hashes, reason, created_at and its derived ID. The signed
owner grant must reference that ID with `scope: kernel-amendment`. A grant alone,
an "owner" string, a trust score or an environment flag cannot authorise the edit.
A verifier-code change requires a new owner-reviewed trust-root/anchor freeze.

## Deployment ceremony

The owner provisions the independent identities and frozen contract BEFORE any
real held-out results. Calculate the code hash with `method-evolution.cjs contract-hash`.
Create an external canonical `nomark.method-trust.v1` record containing `owner`
and `oracle` principal/public-key pairs, `contract_hash`, `fixture_hash` and exact
`runtime` CLI/model identifiers. Publish its canonical digest into the installation
anchor through an owner-reviewed release. The anchor is deliberately outside the
code hash to avoid a circular self-hash; its own integrity belongs to that reviewed
release and the operator's read-only installation. Never auto-provision it in CI.
No private key or private corpus belongs in GitHub repository variables/secrets
used by untrusted pull-request jobs. The trusted classifier needs only public
trust-root data, copied from owner-controlled `METHOD_EVOLUTION_TRUST_ROOT_JSON`.

## CI and distribution

The trusted-base `method-evolution-classify` job reads candidate Git blobs as data;
it does not check out or execute the candidate tree. A scientific candidate PR may
change exactly its precommitted candidate, target, oracle envelope and signed
grant. Changed fixtures, evaluators, workflows and support files reject admission.
Ordinary maintenance is labelled `owner_review_required`, NOT scientifically
validated. A bootstrap PR cannot be certified by a checker absent from its base.
Add the classifier status to branch protection only after owner review/deployment.

Both standalone and plugin builds carry the identical scripts, exports and
unprovisioned anchor. The standalone intentionally does not duplicate the plugin's
skills/hooks/agents. Semantic parity tests exercise the grant-plus-amendment
boundary in all three layouts rather than merely testing file presence.

Legacy `skill-patch --in-place`, `skill-eval-gate --keep`, `allocate tune --apply`
and `allocate verify --write` no longer self-authorise writes. The development
evaluator uses a temporary detached worktree and records infrastructure failure
as `not_evaluated`. Known authoring helpers share the same amendment check.

## Limits and operational state

No external identities or private corpus are provisioned by this implementation.
No live behavioral experiment or production mutation has been performed merely by
merging it. Existing remote Routines must separately be changed to proposal-only.
A local hash chain detects altered links, not a malicious administrator deleting
an entire valid suffix; external witnessing is a separate deployment control.
Deterministic JSON/signature replay is not deterministic model behavior.
Hooks are defense in depth, not a general shell interpreter or a security sandbox.
Scientific conformance and improved delivery outcomes require independently
collected, scoped evidence. Preserve all negative and null results.
