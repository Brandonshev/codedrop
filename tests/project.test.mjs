// Small checks that keep the project honest: one version number everywhere, and a page that
// loads nothing from other websites.
//   node --test tests/project.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const read = p => fs.readFileSync(new URL('../' + p, import.meta.url), 'utf8');
const html = read('index.html');
const version = html.match(/const VERSION = '([^']+)'/)[1];

test('the version is the same in the page, package.json and the changelog', () => {
  assert.match(version, /^\d+\.\d+\.\d+$/);
  assert.equal(JSON.parse(read('package.json')).version, version);
  assert.ok(read('CHANGELOG.md').includes(`## [${version}]`), `CHANGELOG.md needs a "## [${version}]" entry`);
  for (const m of html.matchAll(/\?v=([0-9.]+)"/g)) assert.equal(m[1], version, 'the ?v= on script tags must match VERSION');
});

test('the page loads scripts, styles and fonts only from itself', () => {
  const srcs = [...html.matchAll(/<(?:script|link|img|iframe)[^>]+(?:src|href)="([^"]+)"/g)].map(m => m[1]);
  for (const s of srcs) assert.ok(!/^(https?:)?\/\//.test(s), `external resource: ${s}`);
  assert.ok(!/@import|url\(\s*['"]?https?:/.test(html), 'no external CSS or fonts');
});

test('the page never puts user text into the page as HTML', () => {
  const script = html.slice(html.lastIndexOf('<script>'));
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(/.test(script));
});

test('config.js sets a storage server address without a trailing slash', () => {
  const m = read('config.js').match(/window\.CODEDROP_API\s*=\s*'([^']*)'/);
  assert.ok(m, 'config.js must set window.CODEDROP_API');
  assert.match(m[1], /^https:\/\/[^/]+$/);
});
