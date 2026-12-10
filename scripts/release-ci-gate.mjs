import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

export function exactMainSuccess(runs, sha){
  if(!Array.isArray(runs)||!/^[0-9a-f]{40}$/.test(sha))return false;
  const matches=runs.filter(r=>r?.head_sha===sha&&r.event==='push'&&r.head_branch==='main');
  if(!matches.length||matches.some(r=>!Number.isSafeInteger(r.run_number)||!Number.isSafeInteger(r.run_attempt)))return false;
  const latest=matches.slice().sort((a,b)=>b.run_number-a.run_number||b.run_attempt-a.run_attempt)[0];
  return latest.status==='completed'&&latest.conclusion==='success';
}

export async function requireReleaseCI({repo,sha,token,fetchImpl=fetch}) {
  assert.match(repo||'',/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/);
  assert.match(sha||'',/^[0-9a-f]{40}$/);
  assert.ok(token,'Missing read-only GitHub token');
  for(const workflow of ['ci.yml','repo-reality.yml']){
    const url=new URL('https://api.github.com/repos/'+repo+'/actions/workflows/'+workflow+'/runs');
    url.search=new URLSearchParams({branch:'main',event:'push',head_sha:sha,per_page:'100'}).toString();
    const response=await fetchImpl(url,{headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}});
    assert.ok(response.ok,'Cannot verify '+workflow+': '+response.status);
    const body=await response.json();
    assert.ok(Number.isSafeInteger(body.total_count)&&body.total_count<=100&&Array.isArray(body.workflow_runs)&&body.workflow_runs.length===body.total_count,'Incomplete CI evidence: '+workflow);
    assert.ok(exactMainSuccess(body.workflow_runs,sha),'Latest exact-main CI not successful: '+workflow);
  }
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  await requireReleaseCI({repo:process.env.GITHUB_REPOSITORY,sha:process.env.GITHUB_SHA,token:process.env.GH_TOKEN});
  console.log('Both required hosted workflows passed at the exact main SHA.');
}
