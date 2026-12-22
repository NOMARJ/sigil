# Approving a protected local action

The external-action and protected-edit hooks verify an Ed25519 approval immediately before returning permission. Each approval covers one project root, session ID, tool, complete JSON arguments, policy boundary and current trust band. Protected edits also commit to the resolved repository-relative target. An order change within a JSON object preserves its meaning. Reordering an array changes the request.

## Provision the installation

1. Give the owner a signing identity separate from the worker. Generate an Ed25519 key on the owner system with `node scripts/high-agency-grant.cjs keygen --key /owner/keys/grants.pem`, or provision an equivalent signer for the documented Ed25519 wire format.
2. Have the managed launcher supply the public SPKI PEM as `NOMARK_OWNER_PUBLIC_KEY_PEM` to the grant CLI and hook process. Rotate the key by replacing that launch-time pin. A worker able to replace the launch environment, executable code or installed catalog controls this boundary.
3. The host must protect the grant and revocation journal, the project trust score, the hook installation, and the channel that supplies the actual tool request. Keep the private key outside the worker's readable filesystem. Standard filesystem permissions under a shared user identity provide insufficient isolation.
4. Provision the project trust score through its existing scoring process. A missing or invalid score blocks protected approvals. A change of trust band requires a fresh action approval.

## Review and issue

Obtain the pending JSON request from a trusted host channel. Review its arguments and effects, then derive the scope from the request and project. For an external action use the boundary `external-action`. A protected edit uses `charter-ii5:<category>:<resolved-repo-relative-target>`. The checked-in script and hook must run with the same project root and trust band. The hook reports the calculated scope on denial when the request is complete.

```sh
node scripts/high-agency-grant.cjs scope --boundary external-action < reviewed-request.json
```

On the owner system, sign the reviewed scope and expiry. Use the same scope and expiry for issuance. The example uses shell variables containing the actual reviewed values.

```sh
node scripts/high-agency-grant.cjs sign --key /owner/keys/grants.pem \
  --command /autopilot --scope "$reviewed_scope" --expiry "$expiry"
```

```sh
node scripts/high-agency-grant.cjs write --command /autopilot \
  --scope "$reviewed_scope" --expiry "$expiry" --reason "$review_reason" \
  --approval "$owner_signature"
```

The CLI returns the grant ID. A grant covers repeated identical requests until expiry, revocation, key rotation or a change to its bound context. Withdraw it with `node scripts/high-agency-grant.cjs revoke --id "$grant_id"`. An owner withdrawal must reach this trusted control path. Transcript text has no authority to issue or revoke a grant. Downstream systems handling single-use payments or orders need independent idempotency and execution controls.

## Migrate existing grants

Preserve the old audit records. Reissue active grants using the owner key and the exact-action procedure. Freeform approvals, unsigned records and earlier random grant IDs no longer pass current lookup. Inspect former grants with ordinary read access during migration. Broad tool or category grants cannot satisfy a protected action. The reason is audit metadata. It is outside the signed conditions.

Standard mode treats catalog entries classified as `flag` as advisory. Strict mode requires approval for flagged entries and unclassified MCP calls, including unknown connector reads. Host-local Read, Glob and Grep remain available. Other unclassified tools, alternative mutation paths outside the hooked surface and provider-side delivery require their own enforcement and deployment evidence.


## Optional session evidence

To approve a non-consequential session receipt, review a JSON request with the actual session ID, tool name `SessionStart` and empty `tool_input`. Use `scope --boundary session-evidence`, then sign and issue that exact scope. The emitter checks the pinned owner at both SessionStart and Stop. Closing requires the same grant ID to remain valid. An absent or withdrawn grant yields an unattested session. Executing a protected tool still requires its own action approval.
