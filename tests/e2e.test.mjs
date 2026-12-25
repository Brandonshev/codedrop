// End-to-end: the real page (index.html + js/crypto.js) driven in a simulated browser,
// talking to the real storage server started on a spare port with an empty data folder.
//   npm install        (once, for jsdom)
//   node --test tests/e2e.test.mjs
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { createHash, webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { JSDOM } from 'jsdom';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const fx = JSON.parse(fs.readFileSync(path.join(root, 'tests/fixtures/v5.1.0.json'), 'utf8'));
const PAGE = 'https://codedrop.example/app/';
let server, dataDir, API;

const freePort = () => new Promise(res => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
const sleep = ms => new Promise(r => setTimeout(r, ms));

before(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'codedrop-e2e-'));
  // A box exactly as v5.1.0 stored it, placed on disk before the server starts.
  fs.mkdirSync(path.join(dataDir, 'drops'));
  fs.writeFileSync(path.join(dataDir, 'drops', createHash('sha256').update(fx.authKey).digest('hex') + '.json'), JSON.stringify(fx.box));
  const port = await freePort();
  API = `http://127.0.0.1:${port}`;
  server = spawn('python3', [path.join(root, 'server/server.py')], {
    env: { ...process.env, STATE_DIRECTORY: dataDir, CODEDROP_PORT: String(port), CODEDROP_ORIGIN: new URL(PAGE).origin }, stdio: 'inherit' });
  for (let i = 0; i < 100; i++) { try { if ((await fetch(API + '/health')).ok) return; } catch {} await sleep(50); }
  throw new Error('the storage server did not start');
});
after(() => { server.kill(); fs.rmSync(dataDir, { recursive: true, force: true }); });

// One "device": a fresh browser page with empty storage. Each gets its own visitor address,
// because the server limits attempts per address.
let devices = 0;
function device({ api = API } = {}) {
  const ip = `10.7.0.${++devices}`;
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8')
    .replace(/<script src="config\.js[^"]*"><\/script>/, `<script>window.CODEDROP_API = ${JSON.stringify(api)};</script>`)
    .replace(/<script src="js\/crypto\.js[^"]*"><\/script>/, () => `<script>${fs.readFileSync(path.join(root, 'js/crypto.js'), 'utf8')}</script>`);
  assert.ok(!html.includes('src="config.js') && !html.includes('src="js/crypto.js'), 'test page must not load the real config');
  let clipboard = '', pending = 0;
  const dom = new JSDOM(html, {
    runScripts: 'dangerously', url: PAGE, pretendToBeVisual: true,
    beforeParse(w) {
      Object.defineProperty(w, 'crypto', { value: webcrypto, configurable: true });
      w.TextEncoder = TextEncoder; w.TextDecoder = TextDecoder;
      w.fetch = (url, opts = {}) => {
        if (!String(url).startsWith('http://127.0.0.1:')) throw new Error('tests must only talk to the local test server, not ' + url);
        pending++;
        return fetch(url, { ...opts, headers: { ...opts.headers, 'CF-Connecting-IP': ip } }).finally(() => { pending--; });
      };
      Object.defineProperty(w.navigator, 'clipboard', { value: { writeText: async t => { clipboard = t; }, readText: async () => clipboard } });
    }
  });
  const d = dom.window.document, $ = id => d.getElementById(id);
  const until = async (what, f, ms = 30000) => {
    const t = Date.now();
    while (Date.now() - t < ms) { if (f()) return; await sleep(40); }
    throw new Error(`timed out waiting for: ${what}\n  unlock: "${$('unlockStatus').textContent}"\n  box: "${$('status').textContent}"\n  master: "${$('mStatus').textContent}"`);
  };
  const page = {
    $, d, until, clipboard: () => clipboard,
    // Let any request the page still has in flight finish before the window goes away.
    async close() { for (let i = 0; i < 100 && pending; i++) await sleep(20); await sleep(50); dom.window.close(); },
    unlockMsg: () => $('unlockStatus').textContent, msg: () => $('status').textContent, masterMsg: () => $('mStatus').textContent,
    unlock(pw) { $('pw').value = pw; $('unlock').requestSubmit(); },
    create(pw, { again = pw, master = false } = {}) {
      if ($('confirmWrap').hidden) $('newPw').click();
      $('pw').value = pw; $('pw2').value = again; if (master) $('asMaster').checked = true;
      $('unlock').requestSubmit();
    },
    async open(pw) { page.unlock(pw); await until('box to open', () => !$('app').hidden && /^(Loaded|Empty)/.test(page.msg())); },
    async save(text) { $('text').value = text; $('save').click(); await until('save', () => page.msg().startsWith('Saved')); },
    rows: () => [...d.querySelectorAll('#mList .box')]
  };
  return page;
}

test('a first-time visitor sees what it is and what to do', async () => {
  const p = device();
  assert.match(p.$('ver').textContent, /^v\d+\.\d+\.\d+$/);
  assert.equal(p.$('ver2').textContent, p.$('ver').textContent);
  assert.ok(!p.$('intro').hidden && p.$('howto').open, 'the steps are open on a first visit');
  assert.match(p.$('intro').textContent, /New password/);
  assert.match(p.$('intro').textContent, /no "forgot password"/);
  assert.match(p.$('pwHint').textContent, /New here\? Click New password/);
  assert.ok(p.$('app').hidden && p.$('master').hidden);
  await p.close();
});

test('make a box, save text, lock, and get it back', async () => {
  const p = device(), PW = 'my first password';
  p.unlock(PW);
  await p.until('unknown password message', () => p.unlockMsg().startsWith('Nothing is saved under that password'));

  p.create('short');
  await p.until('too short', () => p.unlockMsg() === 'Use at least 8 characters.');
  assert.match(p.$('pwHint').textContent, /cannot be reset or recovered/);
  p.create(PW, { again: PW + 'x' });
  await p.until('mismatch', () => p.unlockMsg() === 'The two passwords do not match.');

  p.create(PW);
  await p.until('new box', () => !p.$('app').hidden);
  assert.match(p.msg(), /Your box is ready/);
  assert.ok(p.$('intro').hidden, 'the introduction gets out of the way once a box is open');
  assert.equal(p.$('pageUrl').textContent, PAGE);

  await p.save('door code 4821\nsecond line');
  p.$('copy').click();
  await p.until('copy', () => p.msg() === 'Copied to clipboard.');
  assert.equal(p.clipboard(), 'door code 4821\nsecond line');
  p.$('copyLink').click();
  await p.until('copy link', () => p.msg().startsWith('Link copied'));
  assert.equal(p.clipboard(), PAGE);

  p.$('lock').click();
  assert.equal(p.$('text').value, '', 'locking clears the text from the page');
  assert.ok(!p.$('intro').hidden && !p.$('howto').open, 'after a first use the steps are folded away');

  p.unlock('my first passwore');
  await p.until('wrong password', () => p.unlockMsg().startsWith('Nothing is saved under that password'));
  await p.open(PW);
  assert.equal(p.$('text').value, 'door code 4821\nsecond line');
  await p.close();
});

test('the same password opens the same box on a second device', async () => {
  const mac = device(), pc = device(), PW = 'shared between devices';
  mac.create(PW);
  await mac.until('new box', () => !mac.$('app').hidden);
  await mac.save('483-921');
  assert.ok(pc.$('howto').open, 'the second device has never been used, so it shows the steps');
  await pc.open(PW);
  assert.equal(pc.$('text').value, '483-921');
  await pc.save('changed on the PC');
  mac.$('refresh').click();
  await mac.until('refresh', () => mac.$('text').value === 'changed on the PC');
  await mac.close(); await pc.close();
});

test('what the server stores is not readable', async () => {
  const p = device(), PW = 'stored-form-password';
  p.create(PW);
  await p.until('new box', () => !p.$('app').hidden);
  await p.save('plain words that must not appear on disk');
  const onDisk = fs.readdirSync(path.join(dataDir, 'drops')).map(f => f + fs.readFileSync(path.join(dataDir, 'drops', f), 'utf8')).join('\n');
  assert.ok(!onDisk.includes('plain words') && !onDisk.includes(PW));
  await p.close();
});

test('a box saved by an older version still opens in the page', async () => {
  const p = device();
  await p.open(fx.password);
  assert.equal(p.$('text').value, fx.text);
  await p.close();
});

test('"Show what I type" reveals the password fields and resets on unlock', async () => {
  const p = device();
  p.$('showPw').click();
  assert.equal(p.$('pw').type, 'text');
  p.$('showPw').click();
  assert.equal(p.$('pw').type, 'password');
  p.$('showPw').click();
  p.create('shown while typing');
  await p.until('new box', () => !p.$('app').hidden);
  p.$('lock').click();
  assert.equal(p.$('pw').type, 'password');
  assert.equal(p.$('showPw').checked, false);
  await p.close();
});

test('changing a box password moves the box', async () => {
  const p = device(), OLD = 'the old password', NEW = 'the new password';
  p.create(OLD);
  await p.until('new box', () => !p.$('app').hidden);
  await p.save('keep me');
  p.$('chgOpen').click();
  p.$('chg1').value = NEW; p.$('chg2').value = NEW; p.$('chg').requestSubmit();
  await p.until('changed', () => p.msg().startsWith('Password changed'));
  p.$('lock').click();
  p.unlock(OLD);
  await p.until('old password dead', () => p.unlockMsg().startsWith('Nothing is saved'));
  await p.open(NEW);
  assert.equal(p.$('text').value, 'keep me');
  await p.close();
});

test('deleting a box needs two clicks and then the password opens nothing', async () => {
  const p = device(), PW = 'delete me please';
  p.create(PW);
  await p.until('new box', () => !p.$('app').hidden);
  p.$('del').click();
  assert.equal(p.$('del').textContent, 'Confirm');
  assert.ok(!p.$('app').hidden, 'one click must not delete');
  p.$('del').click();
  await p.until('deleted', () => p.unlockMsg().startsWith('Deleted'));
  p.unlock(PW);
  await p.until('gone', () => p.unlockMsg().startsWith('Nothing is saved'));
  await p.close();
});

test('the master: set once, warns people making boxes, sees and deletes them', async () => {
  const owner = device(), MASTER = 'the master password';
  owner.$('newPw').click();
  await owner.until('the master option, offered while there is no master', () => !owner.$('masterWrap').hidden);
  assert.ok(owner.$('masterNote').hidden);
  owner.create(MASTER, { master: true });
  await owner.until('master view', () => !owner.$('master').hidden && /box/.test(owner.masterMsg()));
  assert.ok(owner.rows().some(r => r.querySelector('.locked')), 'boxes saved before the master show as locked');
  owner.$('mLock').click();

  // A friend arrives afterwards.
  const friend = device(), PW = 'the friend password';
  await friend.until('page knows there is a master', () => { friend.$('newPw').click(); const on = !friend.$('masterNote').hidden; if (!on) friend.$('back').click(); return on; });
  assert.ok(friend.$('masterWrap').hidden, 'the master cannot be claimed a second time');
  assert.match(friend.$('masterNote').textContent, /can read and delete every box/);
  friend.create(PW);
  await friend.until('new box', () => !friend.$('app').hidden);
  await friend.save('friend text');
  await friend.close();

  owner.create(MASTER);   // the master password cannot also be a box
  await owner.until('refused', () => owner.unlockMsg().startsWith('That password is already in use'));
  owner.$('back').click();
  owner.unlock(MASTER);
  await owner.until('master view', () => !owner.$('master').hidden && /boxes?\./.test(owner.masterMsg()));
  const row = owner.rows().find(r => r.querySelector('.b-showpw'));
  assert.ok(row, 'the box saved after the master is readable');
  assert.ok(!row.textContent.includes(PW) && !row.textContent.includes('friend text'), 'hidden until asked for');
  row.querySelector('.b-showpw').click();
  assert.ok(owner.rows().some(r => r.textContent.includes(PW) && !r.textContent.includes('friend text')), 'password shown on its own');
  owner.rows().find(r => r.querySelector('.b-showtext')).querySelector('.b-showtext').click();
  assert.ok(owner.rows().some(r => r.textContent.includes('friend text')));

  owner.$('mDelAll').click(); owner.$('mDelAll').click();
  await owner.until('all deleted', () => owner.masterMsg().startsWith('Deleted'));
  assert.equal(fs.readdirSync(path.join(dataDir, 'drops')).length, 0);
  assert.ok(fs.existsSync(path.join(dataDir, 'master.json')), 'deleting every box keeps the master');
  await owner.close();
});

test('if the storage server cannot be reached, the page says so in plain words', async () => {
  const p = device({ api: `http://127.0.0.1:${await freePort()}` });
  await p.until('unreachable message', () => p.unlockMsg().startsWith('Could not reach the CodeDrop storage server'));
  await p.close();
});

test('a copy with no server address explains itself instead of failing silently', async () => {
  const p = device({ api: '' });
  assert.match(p.unlockMsg(), /has not been set up yet/);
  assert.ok(p.$('go').disabled && p.$('newPw').disabled);
  await p.close();
});
