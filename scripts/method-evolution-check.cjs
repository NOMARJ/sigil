#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: classify committed PR changes using trusted-base code; candidate blobs are never executed.
 * Failure mode: mixed support changes, stale bases or unsigned scientific claims reject.
 * Evidence contract: maintenance requires owner review; this classifier never authorises production.
 * Validation: node --test scripts/__tests__/method-evolution-check.test.cjs
 */
"use strict";
const C = require("./lib/method-evolution-contract.cjs"), S = require("./lib/method-evolution-store.cjs");
function classify(root, base, head, trustPath) {
  C.commit(base); C.commit(head);
  S.git(root,["merge-base","--is-ancestor",base,head]);
  const changed = S.git(root,["diff","--no-ext-diff","--name-only",base,head]).trim().split("\n").filter(Boolean);
  const proposals = changed.filter(p=>p.startsWith(`${S.STATE}/candidates/`));
  if (!proposals.length) return { classification: changed.some(S.isProtected) ? "owner_review_required" : "outside_mutation_surface",
    changed_count: changed.length, scientific_conformance: "not_claimed", production_authorised: false };
  if (proposals.length !== 1) C.fail("one precommitted candidate per adjudication");
  const c = C.validateCandidate(C.parse(S.parentBytes(root,head,proposals[0])));
  if(c.parent_commit!==base || proposals[0]!==`${S.STATE}/candidates/${c.id}.json`) C.fail("candidate does not bind current reviewed base");
  const oraclePath=`${S.STATE}/oracle/${c.id}.json`, grantPath=`${S.STATE}/grants/${c.id}.json`;
  const allowed = new Set([proposals[0],c.target,oraclePath,grantPath]);
  if(changed.length!==4 || changed.some(p=>!allowed.has(p))) C.fail("candidate PR must not change fixtures, kernel, support files or other targets");
  const mode=S.git(root,["ls-tree",head,"--",c.target]).split(" ")[0];
  if(mode!=="100644") C.fail("candidate target must remain a regular non-executable file");
  const envelope=C.parse(S.parentBytes(root,head,oraclePath));
  S.checkCandidate(root,c,envelope.payload?.proposal_commit);
  S.git(root,["merge-base","--is-ancestor",envelope.payload.proposal_commit,head]);
  const proposalAt=Number(S.git(root,["show","-s","--format=%ct",envelope.payload.proposal_commit]).trim())*1000;
  if(C.timestamp(envelope.payload.issued_at)<proposalAt) C.fail("oracle predates actual proposal commit");
  if(C.hash(S.parentBytes(root,head,c.target))!==c.candidate_hash) C.fail("final candidate tree mismatch");
  const trust=S.loadTrust(root,trustPath), selection=C.verifyOracle(c,envelope,trust);
  C.verifyGrant(C.parse(S.parentBytes(root,head,grantPath)),trust,{parent_commit:c.parent_commit,target:c.target,
    before_hash:c.base_hash,after_hash:c.candidate_hash,candidate_id:c.id,scope:"apply-shadow"});
  return { classification:selection.status,selection,changed_count:changed.length,production_authorised:false };
}
function main(argv=process.argv.slice(2)) {
  const o={}; for(const a of argv){const m=/^--(root|base|head|trust-root)=(.+)$/.exec(a); if(!m||o[m[1]])C.fail("invalid classifier arguments");o[m[1]]=m[2];}
  const result=classify(S.rootAt(o.root),o.base,o.head,o["trust-root"]);
  console.log(C.canonical(result)); if(result.classification==="retain_champion")process.exitCode=1;
}
if(require.main===module){try{main();}catch(e){console.error(e.message);process.exitCode=2;}}
module.exports={classify,main};
