import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

test('the public welcome renders adjacent sections without literal escape text', () => {
  const source = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(source, />[ \t\r\n]*\\[nr][ \t\r\n]*</, 'literal newline escape leaks into welcome text');
  assert.match(source, /<\/section>\s*<section class="section" aria-label="Explore protections"/);
});
