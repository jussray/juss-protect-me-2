export const sample:string;
export type WorldSummary={id:string;reportedStatus:string;blockers:number;unverified:number;unknown:number;reportedProof:number;upstreamRisks:number};
export function reviewReport(raw:string):{status:'INVALID_REPORT';authority:'NONE';evidence:'UNVERIFIED'}|{status:'REPORTED_POSTURE';worlds:WorldSummary[];cycleCount:number;problemCount:number;authority:'NONE';evidence:'UNVERIFIED'};
