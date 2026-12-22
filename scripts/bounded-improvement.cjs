#!/usr/bin/env node
// Intent: measure one contract-documentation defect class and propose one reviewable repair.
// Failure Mode: unknown WIP, protected paths, stale evidence and regressions reject.
// Trust Boundary: a plan is unauthenticated input for the existing wave actuator;
// it neither executes changes nor grants permission, and feedback cannot promote policy.
// Validation: node --test scripts/__tests__/bounded-improvement.test.cjs
'use strict'
const fs=require('node:fs'),path=require('node:path'),{createHash}=require('node:crypto')
const PROFILE='nomark/bounded-improvement/1',FIELDS=['Intent','Failure Mode','Validation']
const hash=x=>createHash('sha256').update(x).digest('hex')
const digest=x=>hash(JSON.stringify(x))
function check(ok,message){if(!ok)throw new Error(message)}
function permitted(p){
  check(typeof p==='string'&&!path.isAbsolute(p)&&!p.includes('\\')&&!p.split('/').some(s=>s==='..'||s==='.'||s===''),'scope escape')
  check(/^packages\/[a-z0-9_-]+\/(?:scripts|src)\/.+\.(?:cjs|mjs|ts)$/.test(p),'path outside bounded source scope')
  check(!/(?:authority|auth|security|policy|risk[-_]?limits|permission|governance|trust|guard|verifier|recovery|migration|schema|secret|credential|bounded-improvement|wave-control|rig-runner|rig-workers|dispatch|orchestrat)/i.test(p),'protected path requires a separate owner-directed task')
  return p
}
function readFile(root,relative){
  permitted(relative);let cursor=fs.realpathSync(root)
  for(const part of relative.split('/')){cursor=path.join(cursor,part);check(!fs.lstatSync(cursor).isSymbolicLink(),'symlink input denied')}
  const stat=fs.statSync(cursor);check(stat.isFile()&&stat.size<=1024*1024,'source byte limit')
  const data=fs.readFileSync(cursor);check(Buffer.from(data.toString('utf8')).equals(data),'invalid UTF-8 source')
  return data
}
function validateMeasurement(m){
  check(m?.profile===PROFILE&&m.sensor==='contract-header-fields'&&Array.isArray(m.files)&&m.files.length>0&&m.files.length<=32,'invalid measurement')
  const {measurement_sha256,...content}=m;check(digest(content)===measurement_sha256,'measurement digest mismatch')
  const ids=new Set();let total=0
  for(const f of m.files){permitted(f.path);check(!ids.has(f.path),'duplicate path');ids.add(f.path);check(/^[0-9a-f]{64}$/.test(f.sha256),'file digest required');check(Array.isArray(f.missing)&&new Set(f.missing).size===f.missing.length&&f.missing.every(v=>FIELDS.includes(v)),'invalid missing fields');total+=f.missing.length}
  check(total===m.total_missing,'sensor total mismatch');return m
}
function sense({root,paths}){
  check(Array.isArray(paths)&&paths.length>0&&paths.length<=32,'inventory bound: 1..32 files');check(new Set(paths).size===paths.length,'duplicate path')
  const files=[...paths].sort().map(p=>{const data=readFile(root,p),header=data.toString('utf8').split('\n').slice(0,50).join('\n');return {path:p,sha256:hash(data),missing:FIELDS.filter(f=>!new RegExp('^\\s*(?://|\\*)\\s*'+f+':\\s*\\S','m').test(header))}})
  const content={profile:PROFILE,sensor:'contract-header-fields',set_point:0,files,total_missing:files.reduce((n,f)=>n+f.missing.length,0)}
  return {...content,measurement_sha256:digest(content)}
}
function plan(measurement,openPrs){
  const m=validateMeasurement(measurement)
  check(Array.isArray(openPrs)&&openPrs.length<=128&&openPrs.every(p=>Number.isSafeInteger(p.number)&&p.number>0&&p.state==='open'),'fresh open WIP inventory required')
  const candidates=m.files.filter(f=>f.missing.length).sort((a,b)=>b.missing.length-a.missing.length||(a.path<b.path?-1:a.path>b.path?1:0))
  const status=openPrs.length?'blocked_wip':candidates.length?'proposed':'target_met'
  const targets=status==='proposed'?[structuredClone(candidates[0])]:[]
  const content={profile:PROFILE,status,measurement_sha256:m.measurement_sha256,targets,open_prs:structuredClone(openPrs),max_open_prs:1,authority:'unverified',feedback_status:'pending_owner_review',review_outline:targets.length?`Why: complete the existing contract header in ${targets[0].path}.\nBefore: ${targets[0].missing.join(', ')} missing.\nChange: one file via the existing wave actuator and current task authority.\nAfter: rerun identical sensor and required package tests; independent reviewer checks accuracy.\nFeedback: proposed lesson only; owner review before policy promotion.`:'No repair proposed.'}
  return {...content,plan_sha256:digest(content)}
}
function review(proposal,before,after){
  validateMeasurement(before);validateMeasurement(after)
  const {plan_sha256,...content}=proposal;check(digest(content)===plan_sha256,'plan digest mismatch')
  check(proposal.status==='proposed'&&proposal.targets.length===1&&proposal.open_prs.length===0,'one permitted target required')
  check(proposal.measurement_sha256===before.measurement_sha256,'stale before measurement')
  check(proposal.plan_sha256===plan(before,proposal.open_prs).plan_sha256,'plan target differs from deterministic selection')
  check(before.files.length===after.files.length&&before.files.every((f,i)=>f.path===after.files[i].path),'inventory changed')
  const target=proposal.targets[0];check(permitted(target.path),'target required')
  for(let i=0;i<before.files.length;i++){
    const a=before.files[i],b=after.files[i]
    if(a.path===target.path){check(a.sha256===target.sha256,'stale target');check(b.missing.length<a.missing.length,'no measured improvement');check(b.missing.every(x=>a.missing.includes(x)),'new contract gap')}
    else check(a.sha256===b.sha256,'unselected file changed')
  }
  return {profile:PROFILE,status:'ready_for_independent_review',plan_sha256,before:before.total_missing,after:after.total_missing,before_sha256:before.measurement_sha256,after_sha256:after.measurement_sha256,authority:'unverified',policy_promotion:false,required_next:'Independent review of header accuracy and package verification; no merge authority implied.'}
}
module.exports={sense,plan,review}
if(require.main===module){
  try{
    const [mode,...args]=process.argv.slice(2),read=p=>{const st=fs.statSync(p);check(st.isFile()&&st.size<=1024*1024,'input byte limit');const b=fs.readFileSync(p);check(b.length<=1024*1024,'input byte limit');return JSON.parse(b.toString('utf8'))}
    let result
    if(mode==='sense'&&args.length===1)result=sense({root:process.cwd(),paths:read(args[0])})
    else if(mode==='plan'&&args.length===2)result=plan(read(args[0]),read(args[1]))
    else if(mode==='review'&&args.length===3)result=review(read(args[0]),read(args[1]),read(args[2]))
    else throw new Error('Usage: bounded-improvement.cjs sense paths.json | plan measurement.json open-prs.json | review plan.json before.json after.json')
    process.stdout.write(JSON.stringify(result,null,2)+'\n')
  }catch(error){process.stderr.write(error.message+'\n');process.exitCode=1}
}
