# Contract Headers — Reference

> Loaded by the `Code Style` rule in the kernel. Read this before adding a header
> to a hook, a gate, or a published entry point — and before deciding a function
> does not need one.

The kernel's standing rule is **no comments unless logic is non-obvious**. This
document does not weaken it. It carves out one narrow class of code where the
non-obvious part is not the logic but the *contract* — what a reader must know to
trust the thing, and what happens when it is wrong — and states what a header on
that class has to answer.

The eight fields come from the [Skylos repo-map docstring
standard](https://duriantaco.github.io/skylos/repo-map/). They are adopted here
because they describe what this repository's best files already do: read the
header of `scripts/generate-assessment-rollup.cjs` (intent, then the determinism
constraints that make its gate meaningful, then the honesty labels a reader would
otherwise mistake for compliance) or `scripts/check-link-integrity.cjs` (intent,
the three matcher classes, and the one line that is load-bearing rather than
hygiene). Both answer the eight questions informally. Naming them stops the
answer from depending on who wrote the file.

## Which code carries a header

A contract header is **required** when a unit is any of:

1. **A hook or a gate entry point** — anything under `.claude/hooks/`, any
   `scripts/check-*.cjs`, any generator whose output CI compares byte-for-byte.
2. **A trust boundary** — it reads input this process did not produce (agent
   output, a webhook body, a file another tool writes), spawns a process, or
   writes governance state (`.nomark/` evidence, trust, resources, locks).
3. **A published entry point** — a function or module exported from a package
   whose `private` is not `true`, where the caller is outside this repository.

Everything else carries **no header**. An ordinary helper with a clear name and
an explicit return type is finished; adding eight fields to it is ceremony, and
ceremony is what makes readers stop reading headers that matter.

## The fields

Three are always present on a unit that qualifies. The rest appear only when the
unit has something true to say — an absent field means "not applicable", never
"not considered", and inventing one to fill the shape is fabrication under
CHARTER Article II.

**Always:**

- **Intent** — what this exists to make true, in the caller's terms. Not a
  restatement of the name. If the honest answer is "it wraps X", the unit
  probably should not exist (`/lazy`).
- **Failure Mode** — what happens when it goes wrong, stated as behaviour, not
  as a wish. "Denies and logs the id" is a failure mode. "Handles errors
  gracefully" is not. Say explicitly whether it fails closed or open.
- **Validation** — the command a reader runs to see it work, and what passing
  looks like. This is the Verification Protocol at function scale: a header
  claiming behaviour with nothing to run behind it is a claim without evidence.

**When applicable:**

- **Trust Boundary** — what crosses in, from whom, and what is assumed about it.
  Name the check that makes the assumption safe. A unit that reads agent-supplied
  input and has no answer here is the finding, not the header.
- **Invariants** — what must hold on entry and still hold on exit. The properties
  a refactor is allowed to break only by breaking the unit.
- **Evidence Contract** — what this writes that something else later reads as
  proof: the record, its schema, and what a consumer may conclude from it.
  Required for anything touching `.nomark/` evidence, trust, or the NEP ledger.
  Name the evidence class of each value a consumer will display or count —
  Reported, Observed, Inferred, Unknown or Partial, as defined in
  `session-conventions.md` ("Evidence classes") — so a view never promotes a
  Reported status to an Observed fact, and never renders a missing value as a
  number.
- **Performance Shape** — the cost as a function of input, and the bound. Include
  it where the input is unbounded or attacker-influenced; omit it where the shape
  is obvious and small.
- **Extension Point** — where the next change is expected to go, and the one
  place to change it. Where a reader will otherwise pattern-match a second copy
  into existence.

## Form

A block comment above the unit, fields as prose under named leads, in the order
above. No fixed syntax and no tag characters to parse — nothing reads these
mechanically, so a machine-shaped format would buy nothing and cost legibility.
Existing headers in `scripts/` that already answer the questions in their own
prose are conformant; do not rewrite them into a field list.

The fields are a checklist for the writer, not a template for the reader.

## What this does not do

It is not enforced by a gate. A header cannot be checked for truth — only for
presence, and presence is exactly the property that goes stale first: a header
that describes last quarter's contract passes a presence check and misleads a
reader who trusts it. A gate here would manufacture the false confidence the
standard exists to remove.

`# lazy: unenforced by design, ceiling = headers that drift from the code they
describe, upgrade trigger = a review finds a contract header that is wrong rather
than merely absent — at that point the answer is a review rule, not a presence
gate.`
