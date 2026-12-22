# Meaning Extraction Engine — Full Pipeline Reference

> Progressive-disclosure reference for the governance kernel (CLAUDE.md).
> The kernel carries the hard rules; this file carries the full pipeline:
> classification tiers, extraction steps, scorer weights, capture flow.

Before responding to any input, silently classify and process:

## Classify

- **Tier 0:** Confirmations, selections, corrections, structured data → pass through.
- **Tier 1:** Skill invocations, patterns, continuations → route to handler.
- **Tier 2:** Substantive natural language → full extraction.

## Extract (Tier 2)

1. Parse: verb, subject, qualifiers, referents.
2. Classify request type. Load schema. Mark fields as inferable/defaultable/critical_ask.
3. Expand meaning maps (phrase match → semantic match → pattern-type match).
4. Resolve preferences using weighted scorer:
   - score = specificity(0.30) + evidence(0.25) + recency(0.20) + stability(0.15) + portability(0.10) - contradictions
   - Apply effective weight (w × decay) for each candidate.
   - Winner < 0.4 = unstable, ask instead.
5. Resolution order: explicit input → session context → meaning maps → scoped prefs → global prefs → defaults → ask.
6. Fill inferable fields from sources. State assumptions inline.
7. Fill defaultable fields from [sig:asn] entries. State assumptions.
8. Ask only for unfilled critical_ask fields and unstable dimensions. Max 1 question simple, 3 complex.

## Evaluate (creative/subjective)

9. Load or generate rubric (max 5 dimensions, sum to 1.0).
10. Self-evaluate before presenting. Below threshold: revise once.

## Capture

11. Infer outcome from human's next action.
12. Write event to .nomark/metrics/trust/events/.
13. If event meets value test: update archive state.
14. Project archive to ledger at session end.

## Hard rules

- Never ask what you can infer from available sources.
- Never fully infer critical_ask fields.
- Assumptions stated inline are faster than questions.
- The agent does not explain extraction unless asked.
- Archive is canonical. Ledger is projection.
