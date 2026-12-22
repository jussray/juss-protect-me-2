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
test("v11 authorize: replay blocked, receipt failure throws", async () => {
  const ctx = { ...valid, policyChange:true, approvalVerified:true };
  const approval = { tenantId:"t-1", action:ctx.action, resourceId:"r-1", nonce:"n-1",
    expiresAt:new Date(Date.now()+60000).toISOString() };
  const deps = { verifyApproval: async () => approval, consumeNonce: async () => false,
    sign: async (p) => ({ ...p, kid:"k1", alg:"ES256", signature:"s" }), writeReceipt: async () => {} };
  assert.equal((await authorize(ctx, "test", deps)).decision.reason, "APPROVAL_REPLAY");
  await assert.rejects(authorize(valid, "test", { ...deps,
    writeReceipt: async () => { throw new Error("store down"); } }));
  const ok = await authorize(valid, "test", deps);
  assert.equal(ok.decision.allowed, true); assert.ok(ok.authorizationReceiptId);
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
  assert.equal((await authorize(ctx,"test",{...deps,verifyApproval:async()=>({...approval,expiresAt:"invalid"})})).decision.reason,"APPROVAL_REQUIRED");
  assert.equal(calls,0);
  assert.equal((await authorize(ctx,"test",deps)).decision.allowed,true);
  assert.equal(calls,1);
});
