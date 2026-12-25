// Encrypting, decrypting and wrong passwords. Runs the same js/crypto.js the page loads.
//   node --test tests/crypto.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import C from '../js/crypto.js';

const fx = JSON.parse(fs.readFileSync(new URL('./fixtures/v5.1.0.json', import.meta.url), 'utf8'));
const PW = 'a test password', TEXT = 'Wi-Fi: hunter2!\nline two \u2014 \u00e9\u00f1 \ud83d\udd11';
const b64len = s => Buffer.from(s, 'base64').length;

test('a box opens again with the same password', async () => {
  const box = await C.encrypt(TEXT, PW);
  assert.equal((await C.decrypt(box, PW)).text, TEXT);
});

test('empty text and long text both survive', async () => {
  assert.equal((await C.decrypt(await C.encrypt('', PW), PW)).text, '');
  const long = 'x'.repeat(100_000);
  assert.equal((await C.decrypt(await C.encrypt(long, PW), PW)).text, long);
});

test('a wrong password is rejected, not given garbage', async () => {
  const box = await C.encrypt(TEXT, PW);
  for (const wrong of ['a test passwore', 'A test password', 'a test password ', '', 'something else entirely']) {
    await assert.rejects(C.decrypt(box, wrong), `"${wrong}" must not open the box`);
  }
});

test('altered data is rejected', async () => {
  const box = await C.encrypt(TEXT, PW);
  const flip = s => { const b = Buffer.from(s, 'base64'); b[0] ^= 1; return b.toString('base64'); };
  await assert.rejects(C.decrypt({ ...box, ct: flip(box.ct) }, PW));
  await assert.rejects(C.decrypt({ ...box, iv: flip(box.iv) }, PW));
  await assert.rejects(C.decrypt({ ...box, salt: flip(box.salt) }, PW));
});

test('the stored format is exactly what older versions wrote', async () => {
  const box = await C.encrypt(TEXT, PW);
  assert.deepEqual(Object.keys(box).sort(), ['at', 'ct', 'iv', 'salt', 'v']);
  assert.equal(box.v, 1);
  assert.equal(b64len(box.salt), 16);
  assert.equal(b64len(box.iv), 12);
  assert.equal(b64len(box.ct), Buffer.byteLength(TEXT) + 16, 'ciphertext is the text plus a 16-byte GCM tag');
  assert.ok(!Number.isNaN(Date.parse(box.at)));
  assert.equal(C.ITERATIONS, 600000);
  assert.equal(C.AUTH_SALT, 'codedrop-auth-v1');
});

test('every save uses a fresh salt and nonce', async () => {
  const a = await C.encrypt(TEXT, PW), b = await C.encrypt(TEXT, PW);
  assert.notEqual(a.salt, b.salt);
  assert.notEqual(a.iv, b.iv);
  assert.notEqual(a.ct, b.ct);
});

test('nothing in a stored box contains the password or the text', async () => {
  const raw = JSON.stringify(await C.encrypt('very secret text', 'very-secret-password'));
  assert.ok(!raw.includes('very secret text') && !raw.includes('very-secret-password'));
});

test('the key sent to the server is stable, 64 hex characters, and differs per password', async () => {
  const k = await C.deriveAuth(PW);
  assert.match(k, /^[0-9a-f]{64}$/);
  assert.equal(await C.deriveAuth(PW), k);
  assert.notEqual(await C.deriveAuth(PW + '!'), k);
  // Standard PBKDF2-HMAC-SHA256, checked against Node's own implementation.
  const { pbkdf2Sync } = await import('node:crypto');
  assert.equal(k, pbkdf2Sync(PW, 'codedrop-auth-v1', 600000, 32, 'sha256').toString('hex'));
});

// ---------- boxes written by older versions must keep opening ----------

test('fixture: a box saved by v5.1.0 still opens', async () => {
  assert.equal((await C.decrypt(fx.box, fx.password)).text, fx.text);
  assert.equal((await C.decrypt(fx.emptyBox, fx.password)).text, '');
  await assert.rejects(C.decrypt(fx.box, fx.password + 'x'));
});

test('fixture: the same password still maps to the same box on the server', async () => {
  assert.equal(await C.deriveAuth(fx.password), fx.authKey);
  assert.equal(await C.deriveAuth(fx.master.password), fx.master.authKey);
});

test('fixture: a v3 list box is shown as plain lines', async () => {
  const { text } = await C.decrypt(fx.v3ListBox, fx.password);
  assert.equal(C.plain(text), fx.v3ListAsPlain);
  assert.equal(C.plain('ordinary text'), 'ordinary text');
  assert.equal(C.plain('{"looks":"like json"}'), '{"looks":"like json"}');
});

test('fixture: a master set up by v5.1.0 still reads its copies', async () => {
  const priv = await C.openMasterPrivate(fx.master.priv, fx.master.password);
  assert.deepEqual(await C.readCopy(priv, fx.boxWithMasterCopy.m), { pw: fx.password, text: fx.text });
  assert.equal(fx.boxWithMasterCopy.mid, fx.master.mid);
  await assert.rejects(C.openMasterPrivate(fx.master.priv, 'not the master password'));
});

// ---------- the master ----------

test('the master can read a copy; a different master cannot', async () => {
  const made = await C.createMaster('master-password-1');
  assert.deepEqual(Object.keys(made).sort(), ['priv', 'pub']);
  assert.equal(made.pub.kty, 'RSA');
  assert.ok(!('d' in made.pub), 'the public half must not carry the private exponent');
  const mid = createHash('sha256').update(made.pub.n).digest('hex').slice(0, 16);
  const master = { mid, key: await C.importMasterPublic(made.pub) };

  const sealed = JSON.parse(await C.seal(master, TEXT, PW));
  assert.deepEqual(Object.keys(sealed).sort(), ['at', 'ct', 'iv', 'm', 'mid', 'salt', 'v']);
  assert.deepEqual(Object.keys(sealed.m).sort(), ['ct', 'iv', 'k']);
  assert.equal(sealed.mid, mid);
  assert.equal((await C.decrypt(sealed, PW)).text, TEXT, 'the box still opens with its own password');

  const priv = await C.openMasterPrivate(made.priv, 'master-password-1');
  assert.deepEqual(await C.readCopy(priv, sealed.m), { pw: PW, text: TEXT });

  await assert.rejects(C.openMasterPrivate(made.priv, 'master-password-2'), 'wrong master password');
  const other = await C.createMaster('another-master');
  const otherPriv = await C.openMasterPrivate(other.priv, 'another-master');
  await assert.rejects(C.readCopy(otherPriv, sealed.m), 'a different master key must not read the copy');
});

test('with no master, a box carries no copy', async () => {
  const sealed = JSON.parse(await C.seal(null, TEXT, PW));
  assert.deepEqual(Object.keys(sealed).sort(), ['at', 'ct', 'iv', 'salt', 'v']);
});
