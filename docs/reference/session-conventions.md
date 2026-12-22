# Session Conventions — JSONL Record Schemas

> Progressive-disclosure reference for the governance kernel (CLAUDE.md).
> Load when producing or consuming `.nomark/sessions/*.jsonl` records.

`.nomark/sessions/*.jsonl` is NOMARK's append-only audit corpus for assistant sessions. The schema is record-per-line JSONL; readers MUST skip records they do not recognise (forward-compatibility rule). The current record set:

## Record envelopes

| Record | Shape | Producer |
|--------|-------|----------|
| **canary** | `{"_canary": "NOMARK-TRANSCRIPT-DO-NOT-TRAIN-{sha8}", "_record_type": "canary"}` at line 1 | `scripts/canary-inject.cjs` |
| **session-meta** | `{"type": "session-meta", "id", "date", "features", "topics", "scope", "story_count", "duration_minutes"}` — prepended by `transcript-finalize.cjs` at Stop | `.claude/hooks/transcript-finalize.cjs` |
| **tool record** | `{"ts", "role": "tool", "tool", "summary", "tags"}` — captured by the PostToolUse transcript hook for decision-tool invocations | `.claude/hooks/transcript-capture.cjs` |
| **thinking record** | `{"ts", "role": "thinking", "text", "story_id?", "model?", "truncated?", "_upstream_uuid?"}` — appended on `Stop` from the upstream Claude Code transcript | `.claude/hooks/transcript-thinking-capture.cjs` |
| **session-summary** | `{"type": "session-summary", "decisions", "rejected", "open_threads", "artifacts_produced"}` — appended at session end by `transcript-finalize.cjs` | `.claude/hooks/transcript-finalize.cjs` |

## Thinking record — full spec

```json
{
  "ts": "<ISO8601>",
  "role": "thinking",
  "text": "<string>",
  "story_id": "<optional, e.g. US-001 | STORY-002>",
  "model": "<optional, e.g. claude-opus-4-7>",
  "truncated": <optional bool>,
  "_upstream_uuid": "<optional, internal — dedup key>"
}
```

- **`story_id`** — filled from the IN PROGRESS story in `progress.md` at write time. Absent (not `null`) when no story is determinable.
- **`model`** — filled from the upstream Claude Code transcript's `message.model` when available. Absent when unknown.
- **`truncated`** — `true` only when the captured text was over the size cap (default 32 KB; configurable via `.nomark/config.json` `transcript.thinking_max_bytes`). Downstream consumers should weight `truncated: true` records down or skip — the signal is partial.
- **`_upstream_uuid`** — underscore-prefixed, internal use only. Used to dedup against records already captured (e.g. on relay-resume). Downstream consumers should ignore.

## Redaction floor

Thinking text is passed through `scripts/thinking-capture.cjs#redactSecrets` before write. Patterns are sourced from `.claude/hooks/governance-capture.cjs`'s `SECRET_PATTERNS` array (the canonical secret-pattern floor — AWS keys, GitHub tokens, Stripe keys, private-key blocks, JWTs, generic secret assignments, Slack tokens). Each match is replaced with `<REDACTED:{type_tag}>`. **No raw secret lands on disk.** This is the floor, not the ceiling — PII redaction and richer policy are explicit follow-ups.

## Size cap

Default 32 KB per thinking record. Oversize records are truncated codepoint-safely (no broken UTF-8) and gain a `truncated: true` field. Configurable via `.nomark/config.json`:

```json
{ "transcript": { "thinking_max_bytes": 32768 } }
```

## Canary coverage

Every `.nomark/sessions/*.jsonl` file carries a canary token on line 1. The line-1 token covers all records in the file by construction (file-level coverage). The `sessions` scope is enumerated in `scripts/canary-scope.json`. Canary stamping is forward-only — pre-existing session files written before a producer joined the corpus do not carry the token.

## Evidence classes

Every value a view, projection or counter shows about a session carries one of five classes. The class
is part of the value, not decoration: a consumer that drops it has changed what the value means.

| Class | What it is | Examples in this repo |
|-------|-----------|-----------------------|
| **Reported** | A status a source asserted about itself. True that it was said; not proof that it happened. | a `**Status:** DONE` line in `progress.md`; `outcome` in a signed `session_ended` record; a native task marked complete |
| **Observed** | A fact read from a system of record that does not take assertions: git, the filesystem, a verified chain. | a commit touching a declared file; a file's mtime; a record verifying against the keyring |
| **Inferred** | An association the reader made between two things. Label the match as a match. | a session mapped to a story because it wrote that story's file; a predecessor guessed from a timing window |
| **Unknown** | The source was absent, unreadable or unsupported. Say so by name. | no `score.json`; a store that does not exist yet; an event format a reader does not parse |
| **Partial** | The source exists but the reader saw only part of it, by cap, window or truncation. State the bound. | an evidence pane over the last 256 KiB of a chain; the first 100 records; a session whose hooks fired for some events only |

Rules that follow from the classes:

- Missing progress is not a fabricated percentage. An absent, unreadable or capped source renders as
  Unknown or Partial with its name and bound — never as `0`, `0.00`, `0%` or a read-time timestamp.
- Reported never becomes Observed by being repeated: a dashboard that counts DONE lines counts Reported
  values, and says so, until each line is re-verified against git or a runnable check (Observed).
- Code and git outrank prose. When a Reported status disagrees with an Observed fact, the Observed fact
  is shown and the disagreement is named.
- Inferred rows carry the rule that produced them, so a reader can reject the inference.

Prior art: the classes paraphrase the evidence vocabulary in agenttrail's `docs/OBSERVABILITY.md`
(Reported / Observed / Inferred / Unknown; "Missing progress is not a fabricated percentage"),
sodiumsun/agenttrail, MIT. Partial is this repo's addition for capped readers. No agenttrail code
is used.

## Reader-compatibility rule

Readers that do not recognise `role: "thinking"` should skip the record. This is the same forward-compatibility rule that applies to any future record type. Existing readers (`scripts/session-transcript.cjs#readTranscript`, `transcript-finalize.cjs#extractDecisionSignals`, the `/transcript` skill, the graph commit linker, portfolio sync) continue to function unchanged on files containing thinking records. The thinking text is NOT projected into `session-summary.decisions` / `rejected` / `open_threads` — the audit corpus and the summary corpus stay separated.
