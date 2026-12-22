// FutureYouMe V11 — shared fail-closed security contract (Juss & Co).
// Every engine calls this; no engine re-implements security decisions.
// All context inputs are derived server-side, never from a client body.
// A decision receipt here is non-authorizing until an adapter persists a
// signed authorization receipt before execution (see authorize()).
export const VERSION = "7.1.0"; // candidate
const REQUIRED_BOOLS = ["publicRoute","authenticated","entitled","requiresPayment","policyChange","approvalVerified","evidenceVerified","secretExposed"];
const REQUIRED_STRS = ["tenantId","resourceTenantId","resourceId","action"];
function decide(allowed, reason) {
  return { allowed, reason, receipt: crypto.randomUUID(), version: VERSION, timestamp: new Date().toISOString() };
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
// Async layer: scoped approval + atomic one-winner nonce + signed receipt
// persisted BEFORE the caller executes. Any throw = block; never
// allow-with-lost-receipt. Deps are injected by the owning system.
export async function authorize(ctx, system, deps) {
  const pre = evaluate(ctx);
  if (!pre.allowed && pre.reason !== "APPROVAL_REQUIRED") return { decision: pre };
  const base = evaluate({ ...ctx, approvalVerified: true });
  if (!base.allowed) return { decision: base };
  if (ctx.policyChange) {
    const approval = await deps.verifyApproval(ctx);
    if (!approval || approval.tenantId !== ctx.tenantId || approval.action !== ctx.action ||
        approval.resourceId !== ctx.resourceId || !Number.isFinite(Date.parse(approval.expiresAt)) || Date.parse(approval.expiresAt) <= Date.now() || typeof approval.nonce !== "string" || !approval.nonce.trim()) {
      return { decision: { ...base, allowed: false, reason: "APPROVAL_REQUIRED" } };
    }
    if (!(await deps.consumeNonce(approval.nonce))) {
      return { decision: { ...base, allowed: false, reason: "APPROVAL_REPLAY" } };
    }
  }
  if (!base.allowed) return { decision: base };
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(ctx))))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  const signed = await deps.sign({
    receiptId: base.receipt, tenantId: ctx.tenantId, system, phase: "authorization",
    decision: "allow", reason: base.reason, policyVersion: VERSION, evidenceDigest: digest,
    resourceId: ctx.resourceId, action: ctx.action, issuedAt: base.timestamp,
  });
  await deps.writeReceipt(signed);
  return { decision: base, authorizationReceiptId: signed.receiptId };
}
