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

test('public discovery lists only canonical marketing routes and preserves model identity', () => {
  const root = new URL('../public/', import.meta.url);
  const home = readFileSync(new URL('index.html', root), 'utf8');
  const origin = /<link rel="canonical" href="(https:\/\/protect2?\.jussco\.company)\/">/.exec(home)?.[1];
  assert.ok(origin);
  const products = readFileSync(new URL('products.html', root), 'utf8');
  const sitemap = readFileSync(new URL('sitemap.xml', root), 'utf8');
  const llms = readFileSync(new URL('llms.txt', root), 'utf8');
  const listed = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map(match => match[1]);
  const cited = [...llms.matchAll(/\]\((https:\/\/[^)]+)\)/g)].map(match => match[1]);
  assert.deepEqual(listed, cited);
  assert.equal(listed.length, 6);
  for (const url of listed) {
    assert.equal(new URL(url).origin, origin);
    assert.doesNotMatch(new URL(url).pathname, /^\/(?:account|founder|api|checkout|gateway|buy|webhooks)(?:\/|$)/);
  }
  assert.ok(products.includes('href="' + origin + '/products"'));
  assert.ok(products.includes('content="' + origin + '/products"'));
  assert.ok(!products.includes(origin + '/products.html'));
  const graph = JSON.parse(products.match(/<script type="application\/ld\+json">([^<]+)<\/script>/)[1])['@graph'];
  assert.equal(graph.find(node => node['@type'] === 'CollectionPage').url, origin + '/products');
});


test('primary navigation opens existing branded pages rather than scroll-only gates', () => {
  const root = new URL('../public/', import.meta.url);
  const home = readFileSync(new URL('index.html', root), 'utf8');
  const nav = /<nav aria-label="Primary navigation">([^]*?)<\/nav>/.exec(home)?.[1];
  assert.ok(nav);
  const links = [...nav.matchAll(/href="([^"]+)">([^<]+)<\/a>/g)].map(([,path,label])=>[label,path]);
  assert.deepEqual(links, [['Home','/'],['Welcome','/welcome.html'],['Products','/products'],['Our Purpose','/about'],['Support','/support.html']]);
  assert.match(home,/class="brand" href="\/"/);
  for (const [,path] of links) {
    const name = path === '/' ? 'index.html' : path.endsWith('.html') ? path.slice(1) : path.slice(1)+'.html';
    assert.match(readFileSync(new URL(name, root),'utf8'), /<html\b/i);
  }
  assert.match(home, /href="\/how-it-works"/);
  assert.match(home, /href="\/contact\.html"/);
});


test('public home and welcome retain their approved model-specific portrait, theme and headline', () => {
  const root = new URL('../public/', import.meta.url);
  const home = readFileSync(new URL('index.html', root), 'utf8');
  const welcome = readFileSync(new URL('welcome.html', root), 'utf8');
  const mode = /<body[^>]*data-protect-glass="(one|two)"/.exec(welcome)?.[1];
  assert.ok(mode);
  const expected = mode === 'one' ? '418 139 337 367' : '1236 137 285 369';
  const headline = mode === 'one' ? 'Real Protection for Real People' : 'AI Agent Security for What Comes Next';
  const features = mode === 'one' ? ['Device Safety','Identity Protection','Everyday Safety','Privacy First'] : ['AI Agent Control','Trusted Tools','Content Safety','Action Insights'];
  for (const [html,id] of [[home,'hero-title'],[welcome,'welcome-title']]) {
    const portrait = /<div class="pg-ref-portrait"[^>]*><svg viewBox="([^"]+)"[^>]*><image href="([^"]+)"/.exec(html);
    assert.deepEqual(portrait?.slice(1), [expected,'/visual.webp']);
    const title = new RegExp('<h1 id="' + id + '">([^]*?)</h1>').exec(html)?.[1];
    assert.equal(title?.replace(/<[^>]+>/g,' ').replace(/\s+/g,' ').trim(), headline);
    if (mode === 'two') {
      assert.match(html,/--pg-stage:#21103d/);
      assert.doesNotMatch(html,/crest-art svg \{ filter:grayscale/);
      assert.doesNotMatch(html,/pg-welcome-brand svg\s*\{[^}]*filter\s*:\s*(?:grayscale|sepia)/);
    }
  }
  if (mode === 'two') assert.match(welcome,/pg-welcome-brand svg\{filter:none\}/);
  for (const feature of features) assert.ok(home.includes('>' + feature + '</h3>'));
  assert.doesNotMatch(welcome,/<form\b|Join Early Access|Get Early Access/);
});
