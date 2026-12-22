# Managed-Settings Mapping — what the repo enforces vs what needs the platform

> F-096 (STORY-SDLC-006). Reference for regulated EP-021 deployments: which nomark
> governance controls are enforced by repository content (hooks, scripts, CI), and
> which require Claude Code **managed settings** — platform-level configuration
> deployed via MDM or an admin console that an engineer cannot modify.
>
> Setting names below are sourced from Anthropic's AI-Native SDLC Playbook
> ("Hooks as approval gates", fetched 2026-08-29). Before deploying, verify each
> against the current Claude Code settings documentation — this file maps intent,
> it is not the authority on key names.

## The trust boundary this file draws

Everything in this repository — the dispatcher, protected hooks, grants, CI gates —
is enforced *inside* an environment the engineer controls. A user who edits
`settings.json`, bypasses the dispatcher binary, or runs a different harness is
outside its reach. Repository enforcement is the right tier for integrity-by-default;
it is not tamper-proofing. Buyers who need "cannot, not should-not" need the
platform tier.

## Mapping

| nomark control (repo tier) | What it enforces | Platform escalation (managed settings) |
|---|---|---|
| Sealed hook tier — `dispatch-registry.json` `protected` + F-071/F-096 dispatcher seals | `NOMARK_DISABLED_HOOKS` / `NOMARK_HOOK_PROFILE=minimal` cannot silence governance hooks without an owner grant; real silencing attempts audited. Covers those two generic controls only — hook-specific bypass envs (e.g. `NOMARK_SHARED_LOCK_BYPASS`) are outside the seal | `allowManagedHooksOnly` — only managed-settings hooks execute at all; user/project/local hooks are inert, so the dispatcher itself cannot be unwired |
| Article XII high-agency grants (`high-agency-grant.cjs`, audit JSONL) | External actions need an owner grant; fabricated/expired grant = S4 breach | `permissions.deny/allow` — deny secret reads and arbitrary network calls at tool level regardless of what the session believes about its grants |
| `governance-capture` secret/destructive-command detection (WARN, strict blocks) | Advisory-to-blocking detection of secrets and destructive commands in tool calls | `credentials` (deny SSH-key/cloud-credential reads, strip listed secrets from sandboxed env) + `sandbox` with `failIfUnavailable` and `allowUnsandboxedCommands: false` for OS-level enforcement |
| Permission-mode discipline (session-level; `bypassPermissions` is a session choice) | The harness assumes permission prompts mean something | `disableBypassPermissionsMode` + `allowManagedPermissionRulesOnly` — no engineer, project file, or CLI flag can widen permissions |
| Skill/plugin surface (`.claude/skills`, skill registry — repo-reviewed content) | Skills ship with the repo and change through PR review | `disableSideloadFlags` + `strictKnownMarketplaces` — plugins/agents/hooks/MCP servers only from approved org marketplaces |
| MCP servers configured per-repo/session | Tool surface is whatever the session attached | `allowManagedMcpServersOnly` — the tool surface becomes a platform-owned allowlist |
| CI version pinning (actions pinned, toolchains verified in workflows) | The *repo's* jobs run assessed toolchains | `requiredMinimumVersion` — the Claude Code build itself refuses to start below an assessed version |

## What stays repo-tier on purpose

- The **audit trail** (`.nomark/audit/*.jsonl`, evidence chain, trust ledger): its
  value is reviewability in the repo, not tamper-proofness; the platform tier does
  not replace it.
- **CHARTER Article II** behavioural rules: no settings key enforces honesty; the
  integrity runtime (`/integrity`, EP-020) is the structural answer, and it is
  repo/product tier by design.
- **CI gates** (boundary gate, verification-claims, canary, harness-sim): they run
  server-side on GitHub, already outside the engineer's machine — branch protection
  is their platform tier, and promoting checks into it is an owner action.

## Deployment note

For a regulated rollout, the order that works is the playbook's own: managed
permissions → sandbox → managed hooks → marketplace/MCP restriction → minimum
version, with this repo's harness layered inside that shell. The repo tier keeps
its full value under the platform tier — the seals above are defense in depth, and
their audit ledgers are what the platform tier cannot produce: a governance
narrative in the repository itself.
