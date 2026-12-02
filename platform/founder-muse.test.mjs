import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker.mjs';
import { createFounderRoom, hashPassword } from './founder-room.mjs';

const HOST = 'https://protect.example';
const PASSWORD = 'fixture-only-not-a-secret';
const SALT = '00112233445566778899aabbccddeeff';
const EMAIL = 'founder@fixture.invalid';

async function fixtureEnv() {
  return {
    FOUNDER_EMAIL: EMAIL,
    FOUNDER_SALT: SALT,
    FOUNDER_PASSWORD_HASH: await hashPassword(PASSWORD, SALT),
    SESSION_SECRET: 'fixture-only-cookie-signing-key',
    SHIELD_RATE_LIMITER: { limit: async () => ({ success: true }) },
  };
}

async function founderCookie(room, env) {
  const login = await room.fetch(new Request(HOST + '/founder/login', {
    method: 'POST',
    body: new URLSearchParams({ email: EMAIL, password: PASSWORD }),
  }), env);
  assert.equal(login.status, 302);
  return login.headers.get('set-cookie').split(';')[0];
}

function request(cookie = '', payload = { prompt: 'Review this public security summary.' }, origin = HOST, headers = {}) {
  return new Request(HOST + '/founder/muse', {
    method: 'POST',
    headers: { origin, 'content-type': 'application/json', cookie, ...headers },
    body: JSON.stringify(payload),
  });
}

test('anonymous founder Muse requests never invoke the provider', async () => {
  let calls = 0;
  const room = createFounderRoom({ museProvider: { invoke: async () => { calls++; return {}; } } });
  const response = await room.fetch(request(), await fixtureEnv());
  assert.equal(response.status, 401);
  assert.equal(calls, 0);
});

test('authenticated cross-origin requests cannot invoke Muse', async () => {
  let calls = 0;
  const room = createFounderRoom({ museProvider: { invoke: async () => { calls++; return {}; } } });
  const env = await fixtureEnv();
  const cookie = await founderCookie(room, env);
  const response = await room.fetch(request(cookie, { prompt: 'hello' }, 'https://different.example'), env);
  assert.equal(response.status, 403);
  assert.equal(calls, 0);
});

test('bad, restricted or oversized requests fail without provider egress', async () => {
  let calls = 0;
  const room = createFounderRoom({ museProvider: { invoke: async () => { calls++; return {}; } } });
  const env = await fixtureEnv();
  const cookie = await founderCookie(room, env);
  const bad = [
    [{ prompt: '' }, 400],
    [{ prompt: 12 }, 400],
    [{ prompt: 'x'.repeat(4100) }, 400],
    [{ prompt: 'hello', sensitivity: 'restricted' }, 403],
    [{ prompt: 'hello', sensitivity: 'unknown' }, 403],
  ];
  for (const [payload, status] of bad) {
    const response = await room.fetch(request(cookie, payload), env);
    assert.equal(response.status, status);
  }
  assert.equal(calls, 0);
});

test('missing provider configuration fails closed for a valid founder', async () => {
  const room = createFounderRoom();
  const env = await fixtureEnv();
  const cookie = await founderCookie(room, env);
  const response = await room.fetch(request(cookie), env);
  assert.equal(response.status, 503);
  assert.equal((await response.json()).error, 'muse_not_configured');
});

test('authenticated, same-origin founder request invokes bounded advisory provider', async () => {
  const inputs = [];
  const room = createFounderRoom({ museProvider: { invoke: async input => {
    inputs.push(input);
    return { state: 'INTEGRATED', text: 'bounded fixture answer', evidenceRef: 'provider:meta:fixture', authority: 'none' };
  } } });
  const env = await fixtureEnv();
  const cookie = await founderCookie(room, env);
  const response = await room.fetch(request(cookie), env);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.deepEqual(inputs, [{ prompt: 'Review this public security summary.', sensitivity: 'standard' }]);
  const answer = await response.json();
  assert.deepEqual(answer, { state: 'INTEGRATED', text: 'bounded fixture answer', evidenceRef: 'provider:meta:fixture', authority: 'none' });
  assert.equal(JSON.stringify(answer).includes(PASSWORD), false);
});

test('Worker routes founder Muse through Shield, not a public unguarded path', async () => {
  const env = await fixtureEnv();
  const anonymous = await worker.fetch(request(), env);
  assert.equal(anonymous.status, 401);
  const missingLimiter = await worker.fetch(request(), { ...env, SHIELD_RATE_LIMITER: undefined });
  assert.equal(missingLimiter.status, 503);
});
