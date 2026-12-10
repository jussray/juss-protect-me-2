import test from 'node:test';
import assert from 'node:assert/strict';
import { exactMainSuccess, requireReleaseCI } from './release-ci-gate.mjs';
const sha='a'.repeat(40);
const good={head_sha:sha,event:'push',head_branch:'main',run_number:10,run_attempt:1,status:'completed',conclusion:'success'};
test('only the latest exact-main push success qualifies',()=>{
  for(const [runs,want] of [[[],false],[[{"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"push","head_branch":"main","run_number":10,"run_attempt":1,"status":"completed","conclusion":"success"}],true],[[{"head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","event":"push","head_branch":"main","run_number":10,"run_attempt":1,"status":"completed","conclusion":"success"}],false],[[{"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"pull_request","head_branch":"main","run_number":10,"run_attempt":1,"status":"completed","conclusion":"success"}],false],[[{"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"push","head_branch":"feature","run_number":10,"run_attempt":1,"status":"completed","conclusion":"success"}],false],[[{"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"push","head_branch":"main","run_number":10,"run_attempt":1,"status":"completed","conclusion":"success"},{"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"push","head_branch":"main","run_number":11,"run_attempt":1,"status":"queued","conclusion":null}],false],[[{"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"push","head_branch":"main","run_number":10,"run_attempt":1,"status":"completed","conclusion":"success"},{"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"push","head_branch":"main","run_number":10,"run_attempt":2,"status":"completed","conclusion":"failure"}],false],[[{"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"push","head_branch":"main","run_number":10,"run_attempt":1,"status":"completed","conclusion":"skipped"}],false]])assert.equal(exactMainSuccess(runs,sha),want);
});
test('both hosted workflows must succeed; incomplete or failed readback denies release',async()=>{
 const base={repo:'fixture/protect',sha,token:'fixture-only'};
 const goodResponse=()=>Response.json({total_count:1,workflow_runs:[good]});
 const called=[];
 await requireReleaseCI({...base,fetchImpl:async url=>{called.push(url.pathname);assert.equal(url.searchParams.get('head_sha'),sha);return goodResponse();}});
 assert.equal(called.length,2);
 for(const bad of [()=>Response.json({total_count:101,workflow_runs:[good]}),()=>Response.json({total_count:1,workflow_runs:[{...good,conclusion:'failure'}]}),()=>new Response(null,{status:403})]){
 let i=0;await assert.rejects(requireReleaseCI({...base,fetchImpl:async()=>++i===1?goodResponse():bad()}));
 }
});
