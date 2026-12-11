import assert from 'node:assert/strict';
import test from 'node:test';
import { activeVersion, uploadVersion, validateDomain, validateGitHub, validatePublic, validateVersion } from '../scripts/release-worker.mjs';

const sha = 'b'.repeat(40);
const id = '023e105f-2a42-4f8b-a1c1-73f6a2a30c0f';
const worker = 'juss-protect-me';
const gate = {
  repo: 'jussray/' + worker, ref: 'refs/heads/main', expected: sha, runSha: sha, checkedOut: sha, main: sha,
  ci: { workflow_runs: [{ head_sha: sha, head_branch: 'main', event: 'push', status: 'completed', conclusion: 'success' }] },
  environment: { name: 'production', protection_rules: [{ type: 'required_reviewers', prevent_self_review: true, reviewers: [{}] }] },
};
test('only the two canonical targets map to the expected hosts', () => {
  assert.equal(validateGitHub(gate).host, 'protect.jussco.company');
  assert.equal(validateGitHub({ ...gate, repo: gate.repo + '-2' }).host, 'protect2.jussco.company');
  assert.throws(() => validateGitHub({ ...gate, repo: 'another-owner/' + worker }));
});
test('a moved main, branch dispatch, or skipped CI cannot deploy', () => {
  assert.throws(() => validateGitHub({ ...gate, main: 'a'.repeat(40) }));
  assert.throws(() => validateGitHub({ ...gate, ref: 'refs/heads/example' }));
  const red = structuredClone(gate);
  red.ci.workflow_runs[0].conclusion = 'skipped';
  assert.throws(() => validateGitHub(red));
});
test('missing reviewer and self-approval fail closed', () => {
  assert.throws(() => validateGitHub({ ...gate, environment: { name: 'production' } }));
  const unsafe = structuredClone(gate);
  unsafe.environment.protection_rules[0].prevent_self_review = false;
  assert.throws(() => validateGitHub(unsafe));
});
test('upload receipts reject mismatched names, duplicate versions and malformed IDs', () => {
  const row = { type: 'version-upload', worker_name: worker, version_id: id };
  const enc = JSON.stringify(row);
  assert.equal(uploadVersion(enc, worker), id);
  assert.throws(() => uploadVersion(enc, worker + '-2'));
  assert.throws(() => uploadVersion(enc + '\n' + enc, worker));
  assert.throws(() => uploadVersion(JSON.stringify({ ...row, version_id: 'invalid' }), worker));
});
test('unverified tags and existing canaries cannot be promoted', () => {
  assert.doesNotThrow(() => validateVersion({ id, annotations: { 'workers/tag': sha } }, id, sha));
  assert.throws(() => validateVersion({ id, annotations: {} }, id, sha));
  const deployment = percentage => ({ deployments: [{ versions: [{ version_id: id, percentage }] }] });
  assert.equal(activeVersion(deployment(100)), id);
  assert.throws(() => activeVersion(deployment(90)));
});
test('public status independently verifies service and scope', () => {
  const body = { service: worker, state: 'serving', scope: 'this-worker-only', otherSystemsProtected: false };
  assert.doesNotThrow(() => validatePublic(body, worker));
  assert.throws(() => validatePublic({ ...body, otherSystemsProtected: true }, worker));
  assert.throws(() => validatePublic(body, worker + '-2'));
});

test('account readback must bind the exact production hostname and Worker', () => {
  const domain = { hostname: 'protect.jussco.company', service: worker, environment: 'production', enabled: true };
  assert.doesNotThrow(() => validateDomain([domain], domain.hostname, worker));
  assert.throws(() => validateDomain([{ ...domain, service: worker + '-2' }], domain.hostname, worker));
  assert.throws(() => validateDomain([{ ...domain, enabled: false }], domain.hostname, worker));
  assert.throws(() => validateDomain([], domain.hostname, worker));
});
