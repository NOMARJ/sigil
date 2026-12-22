#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: private operator-side case selection and signed aggregate issuance.
 * Failure mode: repository-local secrets/fixtures, reused corpus, or uncommitted proposals refuse.
 * Trust boundary: deploy under a separate OS identity; callers supply actual measured trials, never scores invented here.
 * Validation: node --test scripts/__tests__/method-evolution-oracle.test.cjs
 */
"use strict";
const fs = require("node:fs"), path = require("node:path");
const C = require("./lib/method-evolution-contract.cjs"), S = require("./lib/method-evolution-store.cjs");
const O = require("./lib/method-evolution-oracle.cjs");
function external(root, file, missing = false) {
  if (typeof file !== "string" || !path.isAbsolute(file)) C.fail("oracle files require absolute external paths");
  const parent = fs.realpathSync(path.dirname(file));
  if (parent !== path.dirname(file)) C.fail("oracle path symlink");
  const rel = path.relative(root, file);
  if (!rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel)) C.fail("oracle data must be outside candidate repository");
  if (!missing || fs.existsSync(file)) {
    if (!fs.lstatSync(file).isFile() || fs.lstatSync(file).isSymbolicLink()) C.fail("oracle file must be regular");
  }
  return file;
}
function main(argv = process.argv.slice(2)) {
  const [command, ...rest] = argv; const o = {};
  for (const a of rest) {
    const m=/^--(root|candidate|proposal-commit|trust-root|corpus|trials|salt|key|output|receipt-dir)=(.+)$/.exec(a);
    if (!m || o[m[1]]) C.fail("unknown/duplicate oracle option"); o[m[1]]=m[2];
  }
  if (!["prepare","issue"].includes(command)) C.fail("oracle command must be prepare or issue");
  const root=S.rootAt(o.root), c=C.validateCandidate(S.readRecord(o.candidate)), t=S.loadTrust(root,o["trust-root"]);
  S.checkCandidate(root,c,o["proposal-commit"]);
  const corpus=S.readRecord(external(root,o.corpus),16777216);
  if(C.digest(corpus)!==t.fixture_hash) C.fail("private corpus mismatch");
  const salt=fs.readFileSync(external(root,o.salt));
  const selected=O.selectCases(corpus,o["proposal-commit"],salt);
  const out=external(root,o.output,true);
  if(command==="prepare") { fs.writeFileSync(out,C.canonical(selected)+"\n",{flag:"wx",mode:0o600}); return; }
  const rows=S.readRecord(external(root,o.trials),16777216), receipt=external(root,path.join(o["receipt-dir"],`${t.contract_hash}-${t.fixture_hash}.json`),true);
  // One fixed candidate cohort per corpus/contract. File creation is atomic; failures consume the admission.
  const lock=fs.openSync(receipt,"wx",0o600);
  try {
    const id=C.digest({candidate_id:c.id,proposal_commit:o["proposal-commit"],fixture_hash:t.fixture_hash,contract_hash:t.contract_hash});
    fs.writeSync(lock,C.canonical({status:"admitted",id})+"\n"); fs.fsyncSync(lock);
    const now=new Date();
    const envelope=O.issue(c,o["proposal-commit"],corpus,rows,salt,t,fs.readFileSync(external(root,o.key)),now.toISOString(),new Date(+now+86400000).toISOString());
    fs.writeFileSync(out,C.canonical(envelope)+"\n",{flag:"wx",mode:0o600});
    console.log(C.canonical({status:"issued",candidate_id:c.id,oracle_hash:C.digest(envelope)}));
  } finally { fs.closeSync(lock); }
}
if(require.main===module){try{main();}catch(e){console.error(e.message);process.exitCode=2;}}
module.exports={external,main};
