// v8 / S1.5 -- RSA primitives for the SDK-layer interventions (Annex C).
//
// Two M2 corrections need to construct an RSA output that no provider will
// emit on request: a ciphertext or signature whose integer has a leading zero
// byte, so that omitting I2OSP's padding yields k-1 bytes. Provider OAEP/PSS
// randomness cannot be steered, so the defective SDK layer computes the
// output itself with a DETERMINISTIC seed or salt sequence (RFC 8017
// EME-OAEP / EMSA-PSS, SHA-256 + MGF1-SHA-256, the frozen profile) and stops
// at the first index whose integer is < 256^(k-1).
//
// These are intervention machinery, not oracles: the v8 tests check every
// output against node:crypto (OpenSSL), an implementation independent of
// this file.

import { createHash } from 'node:crypto';

export const int = (b: Uint8Array): bigint => (b.length === 0 ? 0n : BigInt(`0x${Buffer.from(b).toString('hex')}`));

export function i2osp(x: bigint, len: number): Uint8Array {
  const hex = x.toString(16).padStart(len * 2, '0');
  if (hex.length > len * 2) throw new Error(`I2OSP: integer too large for ${len} bytes`);
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let r = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return r;
}

const sha256 = (...parts: Uint8Array[]): Uint8Array => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};

function mgf1(seed: Uint8Array, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let off = 0;
  for (let c = 0; off < len; c++) {
    const block = sha256(seed, i2osp(BigInt(c), 4));
    out.set(block.subarray(0, Math.min(block.length, len - off)), off);
    off += block.length;
  }
  return out;
}

const xor = (a: Uint8Array, b: Uint8Array): Uint8Array => a.map((x, i) => x ^ b[i]!);

/** Deterministic 32-byte value for index i under a named domain. */
export function deterministicBytes(domain: string, i: number, len = 32): Uint8Array {
  return sha256(new TextEncoder().encode(domain), i2osp(BigInt(i), 4)).subarray(0, len);
}

/** EME-OAEP encoding (RFC 8017 7.1.1 step 2), SHA-256, empty label by default. */
export function emeOaepEncode(message: Uint8Array, k: number, seed: Uint8Array, label = new Uint8Array(0)): Uint8Array {
  const hLen = 32;
  if (message.length > k - 2 * hLen - 2) throw new Error('OAEP: message too long');
  const lHash = sha256(label);
  const ps = new Uint8Array(k - message.length - 2 * hLen - 2);
  const db = new Uint8Array([...lHash, ...ps, 0x01, ...message]);
  const maskedDb = xor(db, mgf1(seed, k - hLen - 1));
  const maskedSeed = xor(seed, mgf1(maskedDb, hLen));
  return new Uint8Array([0x00, ...maskedSeed, ...maskedDb]);
}

/** EMSA-PSS encoding (RFC 8017 9.1.1), SHA-256, emBits = modBits - 1. */
export function emsaPssEncode(message: Uint8Array, modBits: number, salt: Uint8Array): Uint8Array {
  const hLen = 32;
  const emBits = modBits - 1;
  const emLen = Math.ceil(emBits / 8);
  const mHash = sha256(message);
  const h = sha256(new Uint8Array(8), mHash, salt);
  const ps = new Uint8Array(emLen - salt.length - hLen - 2);
  const db = new Uint8Array([...ps, 0x01, ...salt]);
  const maskedDb = xor(db, mgf1(h, emLen - hLen - 1));
  maskedDb[0] = maskedDb[0]! & (0xff >> (8 * emLen - emBits));
  return new Uint8Array([...maskedDb, ...h, 0xbc]);
}
