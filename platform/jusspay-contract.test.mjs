import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import test from 'node:test';
import {
  JUSSPAY_TEST_PLANS,
  JUSSPAY_UNPUBLISHED_PLANS,
  jusspayPlan,
  jusspayPlansForProduct,
  jusspayPriceMatches,
  jusspaySessionMatches,
  validateJusspayActivation,
} from './jusspay-contract.mjs';
import { createPayments } from './payments.mjs';
import { createStore, getUserByEmail } from './store.mjs';

const WHSEC = ['whsec', 'fixture'].join('_');
const API_KEY = ['sk', 'test', 'fixture'].join('_');
const ONE = JUSSPAY_TEST_PLANS.one;
const TWO = JUSSPAY_TEST_PLANS.two;

function priceFixture(plan, patch = {}) {
  return {
    id: plan.price_id, product: plan.stripe_product_id, active: true,
    type: 'recurring', recurring: { interval: 'month', interval_count: 1 },
    unit_amount: plan.amount, currency: plan.currency, livemode: false, ...patch,
  };
}

function sessionFixture(plan, patch = {}) {
  return {
    id: 'cs_fixture', mode: 'subscription', payment_status: 'paid', livemode: false,
    amount_total: plan.amount, currency: plan.currency,
    customer: 'cus_fixture', subscription: 'sub_fixture',
    metadata: { email: 'buyer@example.com', plan: plan.id }, ...patch,
  };
}

const pricesFetch = (plan, patch) => async (url) => {
  assert.ok(String(url).endsWith(`/prices/${plan.price_id}`));
  return { ok: true, status: 200, json: async () => priceFixture(plan, patch) };
};

test('price validation mirrors the JussPay contract', () => {
  assert.equal(jusspayPriceMatches(priceFixture(TWO), TWO), true);
  assert.equal(jusspayPriceMatches(priceFixture(TWO, { unit_amount: 1 }), TWO), false);
  assert.equal(jusspayPriceMatches(priceFixture(TWO, { product: 'prod_other' }), TWO), false);
  assert.equal(jusspayPriceMatches(priceFixture(TWO, { livemode: true }), TWO), false);
  assert.equal(jusspayPriceMatches(priceFixture(TWO, { active: false }), TWO), false);
  assert.equal(jusspayPriceMatches(priceFixture(ONE), TWO), false);
});

test('session validation rejects anything off-contract', () => {
  assert.equal(jusspaySessionMatches(sessionFixture(TWO), TWO), true);
  assert.equal(jusspaySessionMatches(sessionFixture(TWO, { payment_status: 'unpaid' }), TWO), false);
  assert.equal(jusspaySessionMatches(sessionFixture(TWO, { mode: 'payment' }), TWO), false);
  assert.equal(jusspaySessionMatches(sessionFixture(TWO, { livemode: true }), TWO), false);
  assert.equal(jusspaySessionMatches(sessionFixture(TWO, { amount_total: 1 }), TWO), false);
  assert.equal(jusspaySessionMatches(sessionFixture(TWO, { subscription: null }), TWO), false);
  assert.equal(jusspaySessionMatches(sessionFixture(TWO, { metadata: { plan: 'one' } }), TWO), false);
});

test('activation verdict: unknown plan and live mode fail closed', async () => {
  const env = { STRIPE_MODE: 'test', STRIPE_SECRET_KEY: API_KEY };
  assert.deepEqual(
    await validateJusspayActivation({ env, session: sessionFixture(TWO, { metadata: { plan: 'gold' } }), fetchImpl: pricesFetch(TWO) }),
    { ok: false, reason: 'plan_not_in_jusspay_contract' },
  );
  assert.deepEqual(
    await validateJusspayActivation({ env: { ...env, STRIPE_MODE: 'live' }, session: sessionFixture(TWO), fetchImpl: pricesFetch(TWO) }),
    { ok: false, reason: 'jusspay_live_plans_not_published' },
  );
  const ok = await validateJusspayActivation({ env, session: sessionFixture(ONE), fetchImpl: pricesFetch(ONE) });
  assert.equal(ok.ok, true);
  assert.equal(ok.plan.id, 'one');
  assert.equal(jusspayPlan('gold'), null);
});

test('business tiers are in the contract at founder pricing, unpublished', () => {
  const oneBiz = jusspayPlan('one_business');
  const twoBiz = jusspayPlan('two_business');
  assert.equal(oneBiz.amount, 999);
  assert.equal(twoBiz.amount, 2900);
  assert.equal(oneBiz.currency, 'usd');
  assert.equal(twoBiz.currency, 'usd');
  assert.equal(oneBiz.product_id, 'protect-model-one');
  assert.equal(twoBiz.product_id, 'protect-model-two');
  assert.equal(oneBiz.tier, 'business');
  assert.equal(twoBiz.tier, 'business');
  assert.equal(jusspayPlan('one').tier, 'everyday');
  assert.equal(jusspayPlan('two').tier, 'everyday');
  // No Stripe IDs exist for the business tiers yet — never invented.
  assert.equal(oneBiz.price_id, null);
  assert.equal(twoBiz.price_id, null);
  assert.equal(oneBiz.stripe_product_id, null);
  assert.equal(oneBiz.published, false);
  assert.deepEqual(jusspayPlansForProduct('protect-model-one').map((p) => p.id), ['one', 'one_business']);
  assert.deepEqual(jusspayPlansForProduct('protect-model-two').map((p) => p.id), ['two', 'two_business']);
  assert.deepEqual(jusspayPlansForProduct('protect-model-three'), []);
});

test('business tier activation fails closed as unpublished — no price lookup attempted', async () => {
  const env = { STRIPE_MODE: 'test', STRIPE_SECRET_KEY: API_KEY };
  const noFetch = async () => { throw Error('Unpublished plans must not trigger a price lookup'); };
  const biz = JUSSPAY_UNPUBLISHED_PLANS.two_business;
  assert.deepEqual(
    await validateJusspayActivation({ env, session: sessionFixture(biz), fetchImpl: noFetch }),
    { ok: false, reason: 'jusspay_plan_not_published' },
  );
  assert.deepEqual(
    await validateJusspayActivation({ env: { ...env, STRIPE_MODE: 'live' }, session: sessionFixture(biz), fetchImpl: noFetch }),
    { ok: false, reason: 'jusspay_plan_not_published' },
  );
  assert.equal(jusspayPriceMatches(priceFixture(TWO), biz), false);
  assert.equal(jusspayPriceMatches(priceFixture(TWO), JUSSPAY_UNPUBLISHED_PLANS.one_business), false);
});

// ---- canonical JussPay owns billing. Legacy product Stripe paths fail closed. ----

test('product fixtures use canonical JussPay product identifiers', () => {
  assert.equal(ONE.product_id, 'protect-model-one');
  assert.equal(TWO.product_id, 'protect-model-two');
});

test('retired purchase route refuses payment even when configured with live Stripe credentials', async () => {
  let providerCalls = 0;
  const store = createStore({});
  const payments = createPayments({ store, fetchImpl: async () => { providerCalls++; throw Error('Provider must not be called'); } });
  for (const mode of ['test', 'live']) {
    const form = new URLSearchParams({ email: 'buyer@example.com', plan: 'two' });
    const response = await payments.fetch(new Request('https://protect.example/buy', { method: 'POST', body: form }), {
      STRIPE_MODE: mode, STRIPE_SECRET_KEY: 'sk_live_dummy', STRIPE_PRICE_TWO: TWO.price_id,
      STRIPE_WEBHOOK_SECRET: WHSEC,
    });
    assert.equal(response.status, 503);
    assert.match(await response.text(), /JussPay/);
  }
  assert.equal(providerCalls, 0);
  assert.equal(await getUserByEmail(store, 'buyer@example.com'), null);
});

test('retired webhook does not create entitlement or issue gateway key from a signed event', async () => {
  let providerCalls = 0;
  const store = createStore({});
  const payments = createPayments({ store, fetchImpl: async () => { providerCalls++; throw Error('Provider must not be called'); } });
  const plan = TWO;
  const body = JSON.stringify({ id: 'evt_synthetic_test', type: 'checkout.session.completed',
    data: { object: { id: 'cs_test_fake', mode: 'subscription', payment_status: 'paid',
      amount_total: plan.amount, currency: plan.currency, customer: 'cus_fake',
      subscription: 'sub_fake', metadata: { email: 'buyer@example.com', plan: plan.id } } } });
  const t = Math.floor(Date.now()/1000);
  const signature = createHmac('sha256', WHSEC).update(t + '.' + body).digest('hex');
  const response = await payments.fetch(new Request('https://protect.example/webhooks/stripe', {
    method: 'POST', headers: { 'Stripe-Signature': 't=' + t + ',v1=' + signature }, body,
  }), { STRIPE_SECRET_KEY: API_KEY, STRIPE_WEBHOOK_SECRET: WHSEC, STRIPE_MODE: 'test' });
  assert.equal(response.status, 503);
  assert.equal(providerCalls, 0);
  assert.equal(await getUserByEmail(store, 'buyer@example.com'), null);
  assert.equal(await store.get('ledger'), null);
  assert.equal(await store.get('index:users'), null);
});

test('checkout and success return stay closed even with payment secrets configured', async () => {
  const payments = createPayments({ store: createStore({}), fetchImpl: async () => { throw Error('Provider must not be called'); } });
  const env = { STRIPE_SECRET_KEY: 'sk_live_dummy', STRIPE_MODE: 'live', STRIPE_PRICE_TWO: TWO.price_id, SESSION_SECRET: 'dummy' };
  const checkout = await payments.fetch(new Request('https://protect.example/checkout'), env);
  assert.equal(checkout.status, 200);
  assert.match(await checkout.text(), /Enrollment opens at launch/);
  const success = await payments.fetch(new Request('https://protect.example/checkout/success?session_id=cs_fake'), env);
  assert.equal(success.status, 200);
  const html = await success.text();
  assert.match(html, /Account verification required/);
  assert.doesNotMatch(html, /protection is ON/i);
  assert.doesNotMatch(html, /jp2_[A-Za-z0-9]/);
});

test('checkout offers both pricing tiers and carries the chosen plan', async () => {
  const payments = createPayments({ store: createStore({}), fetchImpl: async () => { throw Error('Provider must not be called'); } });
  const base = await payments.fetch(new Request('https://protect.example/checkout'), {});
  assert.equal(base.status, 200);
  const baseHtml = await base.text();
  assert.match(baseHtml, /Everyday — \$19\.00 per month/);
  assert.match(baseHtml, /Business — \$29\.00 per month/);
  assert.match(baseHtml, /value="two"/);
  assert.match(baseHtml, /value="two_business"/);
  assert.match(baseHtml, /tiers do not change the product's features/);
  assert.match(baseHtml, /Enrollment opens at launch/);
  const chosen = await payments.fetch(new Request('https://protect.example/checkout?plan=two_business'), {});
  assert.equal(chosen.status, 200);
  const chosenHtml = await chosen.text();
  assert.match(chosenHtml, /Protect Model Two — Business/);
  assert.match(chosenHtml, /\$29\.00 per month/);
  assert.match(chosenHtml, /plan=two_business/);
  assert.match(chosenHtml, /Enrollment opens at launch/);
  const everyday = await payments.fetch(new Request('https://protect.example/checkout?plan=two'), {});
  assert.equal(everyday.status, 200);
  assert.match(await everyday.text(), /plan=two</);
});

test('checkout rejects plans that are not this product\u2019s tiers', async () => {
  const payments = createPayments({ store: createStore({}), fetchImpl: async () => { throw Error('Provider must not be called'); } });
  for (const bad of ['one', 'one_business', 'gold', '']) {
    const res = await payments.fetch(new Request(`https://protect.example/checkout?plan=${bad}`), {});
    assert.equal(res.status, 400, `plan=${bad || '(empty)'} must be rejected on Model Two`);
  }
});


test('GEO and AEO answers are visible and match homepage structured data', async () => {
  const { readFileSync } = await import('node:fs');
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.ok(html.includes('<meta name="description"'));
  assert.ok(html.includes('<link rel="canonical"'));
  assert.ok(html.includes('<section id="questions"'));
  const match = html.match(/<script type="application\/ld\+json">([^<]+)<\/script>/);
  assert.ok(match, 'structured data available');
  const data = JSON.parse(match[1]);
  const faq = data.find(x => x['@type'] === 'FAQPage');
  const page = data.find(x => x['@type'] === 'WebPage');
  assert.equal(page.url, "https://protect2.jussco.company/");
  assert.equal(faq.mainEntity.length, 3);
  for (const answer of faq.mainEntity) {
    assert.ok(html.includes(answer.name));
    assert.ok(html.includes(answer.acceptedAnswer.text));
  }
  assert.ok(html.includes('Paid membership enrollment is not open yet'));
});

test('dedicated member KV cannot overwrite the other product entitlement', async () => {
  const { readFileSync } = await import('node:fs');
  const { addUser, listUsers, saveUser } = await import('./store.mjs');
  const config = JSON.parse(readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8'));
  const bindings = config.kv_namespaces.filter((binding) => binding.binding === 'USERS_KV');
  assert.equal(bindings.length, 1, 'exactly one member namespace');
  assert.equal(bindings[0].id, '0ca2131926744e449af8959b56ff00d7', 'production member namespace must be model-specific');
  assert.notEqual(bindings[0].id, 'd7c8c098e18b4b78ad9596fc5a9372bf', 'legacy shared namespace must remain unbound');
  assert.notEqual(bindings[0].id, 'e14225163c7c4fd4bb14bcc9e8f5f610', 'other model namespace must remain unbound');

  const mockKV = () => {
    const records = new Map();
    return {
      async get(key) { return records.get(key) ?? null; },
      async put(key, value) { records.set(key, value); },
      async delete(key) { records.delete(key); },
    };
  };
  const one = createStore({ USERS_KV: mockKV() });
  const two = createStore({ USERS_KV: mockKV() });
  const email = 'same-customer@example.invalid';
  await addUser(one, { id: 'one-account', email, plan: 'one', entitlement: 'active' });
  await addUser(two, { id: 'two-account', email, plan: 'two', entitlement: 'inactive' });
  assert.equal((await getUserByEmail(one, email)).plan, 'one');
  assert.equal((await getUserByEmail(two, email)).plan, 'two');
  const person = await getUserByEmail(one, email);
  person.entitlement = 'canceled';
  await saveUser(one, person);
  assert.equal((await getUserByEmail(two, email)).entitlement, 'inactive', 'Model Two entitlement must not change');
  assert.equal((await listUsers(one)).length, 1);
  assert.equal((await listUsers(two)).length, 1);
});


test('central membership status is bearer-authenticated, read-only and site-scoped', async () => {
  const payments = createPayments({store:createStore({})});
  const now=Math.floor(Date.now()/1000);
  let calls=0;
  let upstream=Response.json({entitlements:[{product:'protect_two_business',entitlements:['fixture.member'],until:now+600},{product:'protect_one',entitlements:['fixture.other'],until:now+900}]});
  const env={JUSSPAY_MEMBERSHIP_READ_ENABLED:'true',JUSSPAY:{fetch:async req=>{
    calls++;
    assert.equal(new URL(req.url).pathname,'/entitlements');
    assert.equal(req.method,'GET');
    assert.equal(req.redirect,'manual');
    assert.equal(req.headers.get('authorization'),'Bearer visitor-fixture');
    return upstream.clone();
  }}};
  const request=(headers={},method='GET')=>new Request('https://site.example/account/billing-status?product=protect_one',{method,headers});
  assert.equal((await payments.fetch(request(),env)).status,401);
  for (const value of ['Bearer two words', 'Bearer token,other', 'Bearer token=middle']) {
    assert.equal((await payments.fetch(request({authorization:value}),env)).status,401);
  }
  assert.equal((await payments.fetch(request({authorization:'Bearer visitor-fixture'}),{})).status,503);
  assert.equal((await payments.fetch(request({authorization:'Bearer visitor-fixture'},'POST'),env)).status,405);
  assert.equal(calls,0);
  const res=await payments.fetch(request({authorization:'Bearer visitor-fixture'}),env);
  assert.equal(res.status,200);
  assert.equal(res.headers.get('cache-control'),'no-store');
  assert.deepEqual(await res.json(),{active:true,plans:[{product:'protect_two_business',until:now+600}]});
  upstream=Response.json({entitlements:[{product:'protect_one',entitlements:['fixture.other'],until:now+900},{product:'protect_two',entitlements:['fixture.member'],until:now-1}]});
  assert.deepEqual(await (await payments.fetch(request({authorization:'Bearer visitor-fixture'}),env)).json(),{active:false,plans:[]});
  upstream=new Response(null,{status:302,headers:{location:'https://untrusted.example'}});
  assert.equal((await payments.fetch(request({authorization:'Bearer visitor-fixture'}),env)).status,503);
  upstream=new Response(null,{status:401});
  assert.equal((await payments.fetch(request({authorization:'Bearer visitor-fixture'}),env)).status,401);
  upstream=Response.json({entitlements:'invalid'});
  assert.equal((await payments.fetch(request({authorization:'Bearer visitor-fixture'}),env)).status,503);
});
