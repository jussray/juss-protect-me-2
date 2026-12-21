import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

test('the public welcome renders adjacent sections without literal escape text', () => {
  const source = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(source, />[ \t\r\n]*\\[nr][ \t\r\n]*</, 'literal newline escape leaks into welcome text');
  assert.match(source, /<\/section>\s*<section class="section" aria-label="Explore protections"/);
});

test('welcome joins the existing public journey and does not manufacture authentication', () => {
  const root = new URL('../public/', import.meta.url);
  const welcome = readFileSync(new URL('welcome.html', root), 'utf8');
  const home = readFileSync(new URL('index.html', root), 'utf8');
  const mode = /<body[^>]*data-protect-glass="(one|two)"/.exec(welcome)?.[1];
  assert.ok(mode);
  assert.match(welcome, /href="\/"[^>]*>Enter Model (One|Two)/);
  assert.match(home, /href="\/welcome\.html">Welcome<\/a>/);
  assert.doesNotMatch(welcome, /<form\b|Continue with Google|Continue with OpenAI|Continue with ChatGPT/i);
  assert.match(welcome, /prefers-reduced-motion:reduce/);
  if (mode === 'one') {
    assert.match(home, /href="\/app\.html">Try the Free Checkup/);
    const checkup = readFileSync(new URL('app.html', root), 'utf8');
    assert.match(checkup, /id="reset"/);
  } else {
    assert.match(home, /GATEWAY PREVIEW/);
    assert.match(home, /href="\/products#agent-control"/);
    const info = readFileSync(new URL('products.html', root), 'utf8');
    assert.match(info, /id="agent-control"/);
  }
});
