import example from './generated/example.mjs';
export const sample=JSON.stringify(example,null,2);
const statuses=new Set(['HEALTHY','AT_RISK','UNVERIFIED','BLOCKED','FROZEN','UNKNOWN']);
const record=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const boundedList=v=>Array.isArray(v)&&v.length<=256&&v.every(x=>typeof x==='string'&&x.length<=2048);
const invalid=()=>({status:'INVALID_REPORT',authority:'NONE',evidence:'UNVERIFIED'});
export function reviewReport(raw){
 if(typeof raw!=='string'||raw.length>65536)return invalid();
 try{
  const input=JSON.parse(raw);
  if(!record(input)||!Array.isArray(input.worlds)||!input.worlds.length||input.worlds.length>100||!['order','cyclic','problems'].every(k=>boundedList(input[k])))return invalid();
  const ids=new Set(),worlds=[];
  for(const w of input.worlds){
   if(!record(w)||typeof w.world!=='string'||!(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/).test(w.world)||ids.has(w.world)||!statuses.has(w.status))return invalid();
   if(!['blocked','unverified','unknown','proof','upstream_risk'].every(k=>boundedList(w[k])))return invalid();
   ids.add(w.world);
   worlds.push({id:w.world,reportedStatus:w.status,blockers:w.blocked.length,unverified:w.unverified.length,unknown:w.unknown.length,reportedProof:w.proof.length,upstreamRisks:w.upstream_risk.length});
  }
  return {status:'REPORTED_POSTURE',worlds,cycleCount:input.cyclic.length,problemCount:input.problems.length,authority:'NONE',evidence:'UNVERIFIED'};
 }catch{return invalid();}
}
