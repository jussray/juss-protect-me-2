// FutureYouMe 7.1.0 legacy Boolean compatibility (source-only).
// Context is derived by the owning server adapter, never a client body.
// This evaluator reports eligibility only. It is not the typed V7 authority
// adapter, a signature verifier or a durable receipt store.
export const VERSION = "7.1.0"; // candidate
const REQUIRED_BOOLS = ["publicRoute","authenticated","entitled","requiresPayment","policyChange","approvalVerified","evidenceVerified","secretExposed"];
const REQUIRED_STRS = ["tenantId","resourceTenantId","resourceId","action"];
function decide(allowed, reason) {
  return { allowed, reason, receipt: crypto.randomUUID(), version: VERSION, timestamp: new Date().toISOString(), executionAuthorized: false, durable: false };
}
export function evaluate(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) return decide(false, "INVALID_CONTEXT");
  if (input.secretExposed === true) return decide(false, "EXPOSED_SECRET");
  for (const k of REQUIRED_BOOLS) if (typeof input[k] !== "boolean") return decide(false, "INVALID_CONTEXT");
  for (const k of REQUIRED_STRS) if (typeof input[k] !== "string" || !input[k].trim()) return decide(false, "INVALID_CONTEXT");
  if (input.tenantId !== input.resourceTenantId) return decide(false, "TENANT_MISMATCH");
  if ((!input.publicRoute || input.policyChange) && !input.authenticated) return decide(false, "AUTH_REQUIRED");
  if (input.policyChange && (!input.authenticated || !input.approvalVerified)) return decide(false, "APPROVAL_REQUIRED");
  if (input.requiresPayment && (!input.authenticated || !input.entitled)) return decide(false, "ENTITLEMENT_REQUIRED");
  if (!input.evidenceVerified) return decide(false, "INSUFFICIENT_EVIDENCE");
  return decide(true, "AUTHORIZED");
}
export function normalizeTool(input, allowlist) {
  if (typeof input !== "string" || !input.trim()) return { allowed: false, reason: "missing_tool" };
  const tool = input.trim();
  if (!allowlist || typeof allowlist.has !== "function" || !allowlist.has(tool)) return { allowed: false, reason: "unknown_tool" };
  return { allowed: true, tool };
}
const SECRET_PATTERNS = [/\bAKIA[0-9A-Z]{16}\b/, /\bsk-[A-Za-z0-9]{20,}\b/, /\bghp_[A-Za-z0-9]{36}\b/, /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/];
export function containsSecret(value) {
  if (typeof value === "string") return SECRET_PATTERNS.some((r) => r.test(value));
  if (Array.isArray(value)) return value.some(containsSecret);
  if (value && typeof value === "object") return Object.values(value).some(containsSecret);
  return false;
}
// Until a typed server-side verifier and atomic receipt store/readback are
// wired, this compatibility layer must not grant an executable authorization.
export async function authorize(ctx, _system, _deps) {
  const pre = evaluate(ctx);
  if (!pre.allowed && pre.reason !== "APPROVAL_REQUIRED") return { decision: pre };
  const base = evaluate({ ...ctx, approvalVerified: true });
  if (!base.allowed) return { decision: base };
  return { decision: decide(false, "AUTHORIZATION_ADAPTER_NOT_CONFIGURED") };
}
