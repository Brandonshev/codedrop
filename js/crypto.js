/*
 * CodeDrop crypto. Everything that touches a password or plain text lives in this one file.
 *
 * It runs in the browser (loaded by index.html) and in Node (loaded by the tests), and uses
 * only the Web Crypto API that both provide. No libraries.
 *
 * THE STORED FORMAT MUST NOT CHANGE. Boxes saved by every earlier version have to keep
 * opening. tests/fixtures/ holds boxes written by old versions; tests/crypto.test.mjs fails
 * if this file can no longer read them. If you ever need a new format, add it beside the old
 * one (a new "v" number) and keep reading the old one.
 *
 * Format of a box as stored on the server:
 *   { v: 1, salt, iv, ct, at }            every box
 *   { ..., mid, m: { k, iv, ct } }        plus a copy for the master, when a master exists
 *
 *   salt  16 random bytes, base64. PBKDF2 salt for this save.
 *   iv    12 random bytes, base64. AES-GCM nonce for this save.
 *   ct    AES-256-GCM ciphertext of the text (UTF-8), base64. Key = PBKDF2-SHA256(password, salt, 600,000).
 *   at    ISO time of the save. NOT encrypted.
 *   mid   which master public key the copy was made for.
 *   m.k   a one-off AES-256 key, encrypted to the master's RSA-OAEP public key, base64.
 *   m.iv  AES-GCM nonce for the copy. m.ct = AES-GCM of JSON { p: box password, t: text }.
 */
(function (root, factory) {
  const api = factory(root.crypto || globalThis.crypto);
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.CodeDropCrypto = api;
})(typeof self !== 'undefined' ? self : globalThis, function (crypto) {
  'use strict';

  const ITERATIONS = 600000;
  const AUTH_SALT = 'codedrop-auth-v1';   // fixed: turns a password into the key the server looks things up by
  const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };

  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = bytes => { let s = ''; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s); };
  const unb64 = str => Uint8Array.from(atob(str), c => c.charCodeAt(0));
  const pbkdf = pw => crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey', 'deriveBits']);

  // What the server sees instead of the password. It cannot decrypt anything.
  async function deriveAuth(pw) {
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: enc.encode(AUTH_SALT), iterations: ITERATIONS, hash: 'SHA-256' }, await pbkdf(pw), 256);
    return [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, '0')).join('');
  }
  async function deriveKey(pw, salt) {
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
      await pbkdf(pw), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encrypt(text, pw) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await deriveKey(pw, salt), enc.encode(text));
    return { v: 1, salt: b64(salt), iv: b64(iv), ct: b64(ct), at: new Date().toISOString() };
  }
  // Throws if the password is wrong or the data was altered.
  async function decrypt(o, pw) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.iv) }, await deriveKey(pw, unb64(o.salt)), unb64(o.ct));
    return { text: dec.decode(pt), at: o.at };
  }
  // v3 briefly stored a list of named entries in one box. Show those as plain lines so nothing is lost.
  function plain(text) {
    try {
      const o = JSON.parse(text);
      if (o && o.v === 2 && Array.isArray(o.items)) return o.items.map(i => i.name + ': ' + i.value).join('\n');
    } catch {}
    return text;
  }

  // ---------- the master ----------
  // Setting a master password makes an RSA key pair. The public half is stored in the clear.
  // The private half is stored encrypted with the master password, like any box.
  async function createMaster(pw) {
    const pair = await crypto.subtle.generateKey(
      { ...RSA, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['encrypt', 'decrypt']);
    const pub = await crypto.subtle.exportKey('jwk', pair.publicKey);
    const priv = await encrypt(b64(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), pw);
    return { pub, priv };
  }
  const importMasterPublic = jwk => crypto.subtle.importKey('jwk', jwk, RSA, false, ['encrypt']);
  // Throws if the master password is wrong.
  async function openMasterPrivate(priv, pw) {
    const pkcs8 = unb64((await decrypt(priv, pw)).text);
    return crypto.subtle.importKey('pkcs8', pkcs8, RSA, false, ['decrypt']);
  }
  // Each save also encrypts the box's password and text to the master's public key.
  // Only the master password can unlock the matching private key, so only the master can read these copies.
  // master is { mid, key } or null when the server has no master.
  async function masterCopy(master, pw, text) {
    if (!master) return {};
    const aes = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, enc.encode(JSON.stringify({ p: pw, t: text })));
    const k = await crypto.subtle.encrypt(RSA, master.key, await crypto.subtle.exportKey('raw', aes));
    return { mid: master.mid, m: { k: b64(k), iv: b64(iv), ct: b64(ct) } };
  }
  async function readCopy(privateKey, m) {
    const raw = await crypto.subtle.decrypt(RSA, privateKey, unb64(m.k));
    const aes = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    const o = JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m.iv) }, aes, unb64(m.ct))));
    return { pw: o.p, text: plain(o.t) };
  }
  // A box as stored: encrypted with its own password, plus the master's copy when there is a master.
  const seal = async (master, text, pw) => JSON.stringify({ ...(await encrypt(text, pw)), ...(await masterCopy(master, pw, text)) });

  return {
    ITERATIONS, AUTH_SALT,
    deriveAuth, encrypt, decrypt, plain,
    createMaster, importMasterPublic, openMasterPrivate, masterCopy, readCopy, seal
  };
});
