import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';

const workflows = new URL('../.github/workflows/', import.meta.url);
const read = name => readFileSync(new URL(name, workflows), 'utf8');
const expected = 'Protect Me Model Two source and browser proof';

test('required PR check is the unique explicit primary CI job name', () => {
  const primary = read('ci.yml');
  const job = primary.match(/^jobs:\n  verify:\n    name: ([^\n]+)$/m);
  assert.equal(job?.[1], expected);
  // GitHub job-level keys are four spaces in the checked-in workflows.
  // The primary check name includes spaces and cannot also be a fallback job ID.
  const same = readdirSync(workflows).filter(name => /\.ya?ml$/.test(name))
    .flatMap(name => [...read(name).matchAll(/^    name: (.+)$/gm)]
      .map(match => ({ file: name, name: match[1].trim().replace(/^(['"])(.*)\1$/, '$2') })))
    .filter(entry => entry.name === expected);
  assert.deepEqual(same, [{ file: 'ci.yml', name: expected }]);
});

test('primary source and browser check runs on PRs without a job-level skip guard', () => {
  const primary = read('ci.yml');
  assert.match(primary, /^  pull_request:\n  workflow_dispatch:$/m);
  assert.doesNotMatch(primary, /^    if:/m);
  assert.match(primary, /^      (?:- run: npm test|  run: npm test)$/m);
  assert.match(primary, /npx playwright install --with-deps chromium/);
});
