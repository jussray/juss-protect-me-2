import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import worker from '../worker.mjs';

test('private indexing header is added without changing public or denied routes', async () => {
  let externalCalls = 0;
  const oldFetch = globalThis.fetch;
  globalThis.fetch = async () => { externalCalls++; throw new Error('Unexpected external request'); };
  const assets = { fetch: async request => new Response(request.method === 'HEAD' ? null : 'public fixture', { headers: {'Cache-Control':'public, max-age=60'} }) };
  const env = { ASSETS: assets, SHIELD_RATE_LIMITER: { limit: async () => ({success:true}) }, GATEWAY_MEMBER_LIMITER: { limit: async () => ({success:true}) } };
  const privatePaths = ['/founder','/founder/other','/account','/account/billing-status','/account/other','/checkout','/checkout/success','/api','/api/status','/api/unregistered','/gateway/check','/gateway/other','/buy','/webhooks/stripe','/webhooks/other','/%61ccount','//ACCOUNT','/API/thing'];
  const publicPaths = ['/','/products','/about','/app','/app.html','/accountability','/apiary','/checkout-guide','/founders','/buying','/gateway-info','/webhooks-guide'];
  try {
    for (const method of ['GET','HEAD']) {
      for (const path of privatePaths) {
        const response = await worker.fetch(new Request('https://example.invalid'+path,{method}),env,{});
        assert.equal(response.headers.get('x-robots-tag'),'noindex, nofollow',method+' '+path);
        assert.equal(response.headers.get('cache-control'),'no-store',method+' '+path);
      }
      for (const path of publicPaths) {
        const response = await worker.fetch(new Request('https://example.invalid'+path,{method}),env,{});
        assert.equal(response.headers.get('x-robots-tag'),null,method+' '+path);
        assert.equal(response.headers.get('cache-control'),'public, max-age=60',method+' '+path);
      }
    }
    assert.equal((await worker.fetch(new Request('https://example.invalid/account/billing-status'),env,{})).status,401);
    assert.equal((await worker.fetch(new Request('https://example.invalid/buy'),env,{})).status,503);
    assert.equal((await worker.fetch(new Request('https://example.invalid/api/unregistered'),env,{})).status,404);
    assert.equal(externalCalls,0);
  } finally { globalThis.fetch=oldFetch; }
});

test('robots exclusions match exact path segments, preserving public lookalikes', () => {
  const robots = readFileSync(new URL('../public/robots.txt', import.meta.url), 'utf8');
  for (const root of ['founder','account','checkout','api','gateway','buy','webhooks']) {
    assert.ok(robots.split('\n').includes('Disallow: /'+root+'$'));
    assert.ok(robots.split('\n').includes('Disallow: /'+root+'/'));
    assert.ok(!robots.split('\n').includes('Disallow: /'+root));
  }
});
