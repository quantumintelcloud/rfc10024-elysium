#!/usr/bin/env node
// test/pq.mjs: unit tests for pq/hybrid.js and pq/seal.js. node test/pq.mjs
import { createHash } from 'node:crypto';
import * as hybrid from '../pq/hybrid.js';
import { sealText, openEnvelope, transcript, padBody, unpadBody, PROFILE } from '../pq/seal.js';

let n = 0, bad = 0;
const ok = (cond, name) => { n++; if (!cond) { bad++; console.log('FAIL', name); } };
const throws = (fn, name, re) => { n++; try { fn(); bad++; console.log('FAIL (no throw)', name); } catch (e) { if (re && !re.test(e.message)) { bad++; console.log('FAIL (wrong error)', name, e.message); } } };
const hex = (u8) => Buffer.from(u8).toString('hex');
const sha = (u8) => createHash('sha256').update(u8).digest('hex');

// ------------------------------------------------------------------------------------------------- hybrid
{
  const seed = new Uint8Array(96).map((_, i) => i);
  const a = hybrid.keygen(seed), b = hybrid.keygen(seed);
  ok(a.share.length === 1216 && a.secretKey.dk.length === 2400 && a.secretKey.x.length === 32, 'key sizes');
  ok(hex(a.share) === hex(b.share), 'keygen is deterministic from a seed');
  // known answer (guards the layout against accidental change)
  ok(sha(a.share) === 'd99e4496af749b54ee4a2d270c8057450624ecc5dc0866295ffc504a26134ad4' || process.env.PRINT_KAT, 'known answer: share digest');
  if (process.env.PRINT_KAT) console.log('share sha256', sha(a.share));
  const p = hybrid.parts(a.share);
  ok(p.kem.length === 1184 && p.ecdh.length === 32, 'client share parts: ML-KEM first, X25519 last');
  const e = hybrid.encapsulate(a.share);
  ok(e.serverShare.length === 1120 && e.sharedSecret.length === 64, 'server share and secret sizes');
  ok(hex(hybrid.decapsulate(e.serverShare, a.secretKey)) === hex(e.sharedSecret), 'encapsulate / decapsulate agree');
  const e2 = hybrid.encapsulate(a.share);
  ok(hex(e2.sharedSecret) !== hex(e.sharedSecret), 'every encapsulation is fresh');
  throws(() => hybrid.encapsulate(a.share.subarray(0, 1215)), 'short client share');
  throws(() => hybrid.decapsulate(e.serverShare.subarray(0, 1119), a.secretKey), 'short server share');
  const badEk = Uint8Array.from(a.share); badEk.fill(0xff, 0, 1152);
  throws(() => hybrid.encapsulate(badEk), 'FIPS 203 encapsulation key check', /encapsulation key/);
  const zeroX = Uint8Array.from(a.share); zeroX.fill(0, 1184);
  throws(() => hybrid.encapsulate(zeroX), 'all-zero X25519 share refused', /X25519/);
  const zs = Uint8Array.from(e.serverShare); zs.fill(0, 1088);
  throws(() => hybrid.decapsulate(zs, a.secretKey), 'all-zero X25519 server share refused', /X25519/);
  // ML-KEM implicit rejection: a flipped ciphertext bit decapsulates to a different secret, not an error
  const flip = Uint8Array.from(e.serverShare); flip[5] ^= 1;
  ok(hex(hybrid.decapsulate(flip, a.secretKey)).slice(0, 64) !== hex(e.sharedSecret).slice(0, 64), 'implicit rejection on a changed ciphertext');
  const c = hybrid.coefficients(a.share);
  ok(c.t.length === 768 && c.t.every((v) => v < 3329) && c.rho.length === 32, 'public vector coefficients are reduced mod q');
}

// --------------------------------------------------------------------------------------------------- seal
{
  const r = hybrid.keygen();
  const ctx = { chainId: 99901, contract: '0x' + '11'.repeat(20), to: '0x' + '22'.repeat(20), from: '0x' + '33'.repeat(20), keyVersion: 1 };
  const text = 'Harvest now, decrypt never. Sealed with X25519MLKEM768 on Elysium.';
  const env = sealText({ clientShare: r.share, text, ctx });
  ok(env[0] === 1 && env.length === 1 + 1120 + 128 + 16, 'envelope layout and padding');
  ok(openEnvelope({ envelope: env, secretKey: r.secretKey, clientShare: r.share, ctx }) === text, 'seal / open round trip');
  for (const [k, v] of [['chainId', 999], ['contract', '0x' + '44'.repeat(20)], ['to', '0x' + '55'.repeat(20)], ['from', '0x' + '66'.repeat(20)], ['keyVersion', 2]]) {
    throws(() => openEnvelope({ envelope: env, secretKey: r.secretKey, clientShare: r.share, ctx: { ...ctx, [k]: v } }), `context binding: ${k}`, /does not open/);
  }
  const other = hybrid.keygen();
  throws(() => openEnvelope({ envelope: env, secretKey: other.secretKey, clientShare: r.share, ctx }), 'another key does not open it');
  throws(() => openEnvelope({ envelope: env, secretKey: r.secretKey, clientShare: other.share, ctx }), 'transcript binds the recipient share');
  for (const at of [3, 1100, 1125, env.length - 1]) {
    const t = Uint8Array.from(env); t[at] ^= 0x40;
    throws(() => openEnvelope({ envelope: t, secretKey: r.secretKey, clientShare: r.share, ctx }), `tamper at byte ${at}`);
  }
  const uni = 'Ελύσιον · 量子 · ñ';
  ok(openEnvelope({ envelope: sealText({ clientShare: r.share, text: uni, ctx }), secretKey: r.secretKey, clientShare: r.share, ctx }) === uni, 'unicode text');
  throws(() => sealText({ clientShare: r.share, text: '', ctx }), 'empty note refused');
  throws(() => sealText({ clientShare: r.share, text: 'x'.repeat(PROFILE.maxText + 1), ctx }), 'long note refused');
  const max = sealText({ clientShare: r.share, text: 'y'.repeat(PROFILE.maxText), ctx });
  ok(max.length <= PROFILE.maxEnvelope && max.length >= PROFILE.minEnvelope, 'largest envelope fits the contract bounds');
  ok(unpadBody(padBody('abc')) === 'abc' && padBody('abc').length === 64, 'padding to 64');
  const pb = padBody('abc'); pb[40] = 1;
  throws(() => unpadBody(pb), 'non-zero padding refused');
  ok(transcript(ctx, r.share, new Uint8Array(1120)).length === 32, 'transcript is a SHA-256 digest');
  throws(() => transcript({ ...ctx, to: 'nope' }, r.share, new Uint8Array(1120)), 'bad address in context');
}

console.log(bad ? `${bad} of ${n} FAILED` : `pq: ${n}/${n} pass`);
process.exit(bad ? 1 : 0);
