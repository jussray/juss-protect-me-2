import test from "node:test";
import assert from "node:assert/strict";
import { evaluate, normalizeTool, containsSecret, authorize } from "./security/future-you-me.mjs";

const valid = { tenantId:"t-1", resourceTenantId:"t-1", resourceId:"r-1", action:"report.generate",
  publicRoute:false, authenticated:true, entitled:true, requiresPayment:true,
  policyChange:false, approvalVerified:false, evidenceVerified:true, secretExposed:false };

test("v11 positive + malformed + secret-first", () => {
  assert.equal(evaluate(valid).reason, "AUTHORIZED");
  for (const bad of [null,"str",[],42,{}]) assert.equal(evaluate(bad).reason, "INVALID_CONTEXT");
  assert.equal(evaluate({ ...valid, secretExposed:true }).reason, "EXPOSED_SECRET");
  assert.equal(evaluate({ secretExposed:true }).reason, "EXPOSED_SECRET");
});
test("v11 tenant/evidence/payment/policy/auth gates", () => {
  assert.equal(evaluate({ ...valid, resourceTenantId:"t-2" }).reason, "TENANT_MISMATCH");
  assert.equal(evaluate({ ...valid, publicRoute:true, evidenceVerified:false }).reason, "INSUFFICIENT_EVIDENCE");
  assert.equal(evaluate({ ...valid, publicRoute:true, entitled:false }).reason, "ENTITLEMENT_REQUIRED");
  assert.equal(evaluate({ ...valid, policyChange:true }).reason, "APPROVAL_REQUIRED");
  assert.equal(evaluate({ ...valid, policyChange:true, approvalVerified:true }).allowed, true);
  assert.equal(evaluate({ ...valid, authenticated:false, requiresPayment:false }).reason, "AUTH_REQUIRED");
  const r = evaluate(valid); assert.ok(r.receipt); assert.equal(r.version, "7.1.0");
  assert.equal(r.executionAuthorized, false); assert.equal(r.durable, false);
});
test("v11 normalizeTool + containsSecret", () => {
  const allow = new Set(["read"]);
  assert.deepEqual(normalizeTool(" read ", allow), { allowed:true, tool:"read" });
  assert.equal(normalizeTool("", allow).reason, "missing_tool");
  assert.equal(normalizeTool(7, allow).reason, "missing_tool");
  assert.equal(normalizeTool("write", allow).reason, "unknown_tool");
  assert.equal(containsSecret({ a:["ghp_" + "A".repeat(36)] }), true);
  assert.equal(containsSecret({ a:"clean" }), false);
});
test("authorization without verified atomic adapter fails closed", async () => {
  const ctx = { ...valid, policyChange:true, approvalVerified:true };
  const approval = { tenantId:"t-1", action:ctx.action, resourceId:"r-1", nonce:"n-1",
    expiresAt:new Date(Date.now()+60000).toISOString() };
  const deps = { verifyApproval: async () => approval, consumeNonce: async () => false,
    sign: async (p) => ({ ...p, kid:"k1", alg:"ES256", signature:"s" }), writeReceipt: async () => {} };
  let calls = 0;
  const unverified = Object.fromEntries(Object.entries(deps).map(([key, fn]) => [key, async (...args) => { calls++; return fn(...args); }]));
  for (const input of [valid, ctx]) {
    const result = await authorize(input, "test", unverified);
    assert.equal(result.decision.allowed, false);
    assert.equal(result.decision.reason, "AUTHORIZATION_ADAPTER_NOT_CONFIGURED");
    assert.equal(result.decision.executionAuthorized, false);
    assert.equal(result.decision.durable, false);
    assert.equal("authorizationReceiptId" in result, false);
  }
  assert.equal(calls, 0);
});

test("ineligible policy changes never consume approval nonce", async () => {
  let calls = 0;
  const approval = { tenantId: valid.tenantId, action: valid.action, resourceId: valid.resourceId, nonce: "n", expiresAt: new Date(Date.now()+60000).toISOString() };
  const deps = { verifyApproval: async () => approval, consumeNonce: async () => { calls++; return true; }, sign: async p => p, writeReceipt: async () => {} };
  for (const [delta, reason] of [
    [{authenticated:false}, "AUTH_REQUIRED"],
    [{publicRoute:true, authenticated:false}, "AUTH_REQUIRED"],
    [{resourceTenantId:"other"}, "TENANT_MISMATCH"],
    [{entitled:false}, "ENTITLEMENT_REQUIRED"],
    [{evidenceVerified:false}, "INSUFFICIENT_EVIDENCE"]
  ]) {
    const r = await authorize({...valid, policyChange:true, ...delta}, "test", deps);
    assert.equal(r.decision.reason, reason);
    assert.equal(calls, 0);
  }
  const ctx = {...valid, policyChange:true};
  const r = await authorize(ctx, "test", deps);
  assert.equal(r.decision.reason, "AUTHORIZATION_ADAPTER_NOT_CONFIGURED");
  assert.equal(r.decision.allowed, false);
  assert.equal(calls, 0);
});
