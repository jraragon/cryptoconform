// v8 S1.5 -- the ten M2 corrections of Annex C (campaign A): representation
// tests against INDEPENDENT references, plus real executions on the three
// backends through the same wrapping the instrument uses.
//
// Independence: every oracle here is node:crypto (OpenSSL) or a DER reader
// written in this file. Nothing is checked against harness/mutations/
// sdk-layer.ts or rsa-primitives.ts, which implement the interventions.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  constants, createDecipheriv, createPublicKey, privateDecrypt, verify,
} from 'node:crypto';
import { loadFrozenMaterialPool } from '../../../harness/phase-c/material/load.js';
import { getFixtureResolver } from '../../../harness/phase-c/fixture-index.js';
import { getMutationImplementation } from '../../../harness/phase-c/mutation-index.js';
import { bindMaterial } from '../../../harness/phase-c/execution-binding.js';
import { realizeRsaKeyHex, realizeMutatedRsaSerMaterial } from '../../../harness/phase-c/wiring-realization.js';
import { materializeDispatch } from '../../../harness/orchestration/dispatch-materialization.js';
import { executeBaseline } from '../../../harness/orchestration/engine.js';
import { makeSerializationAdapter } from '../../../harness/orchestration/serialization-adapter.js';
import {
  SDK_LAYER_INTERVENTIONS, sdkLayerOf, withConsumerIntervention, withProducerIntervention,
} from '../../../harness/mutations/sdk-layer.js';
import { applySdkLayer } from '../../../harness/phase-c/resolve-glue.js';
import { GROUND_TRUTH_TABLE } from '../../../harness/phase-c/ground-truth/table.js';
import { BOUNCY_CASTLE, CHROMIUM_WEBCRYPTO, CRYPTOPP } from '../../../harness/schema/backend-identity.js';
import { closeChromiumForTests } from '../../../harness/orchestration/hkdf-chromium-wiring.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

after(async () => { await closeChromiumForTests(); });

const pool = loadFrozenMaterialPool();
const BACKENDS = [CHROMIUM_WEBCRYPTO, CRYPTOPP, BOUNCY_CASTLE];
const fixture = (m: string) => getFixtureResolver(m, 'default')(m, 'default', pool) as any;
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const bytes = (h: string) => Buffer.from(h, 'hex');

// The frozen RSA key as a node:crypto KeyObject (OpenSSL: the independent reference).
const rsa = bindMaterial('oaep', pool)!.value as any;
const jwk = (o: Record<string, Uint8Array>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Buffer.from(v).toString('base64url')]));
const { createPrivateKey } = await import('node:crypto');
const PRIV = createPrivateKey({ key: { kty: 'RSA', ...jwk({ n: rsa.n, e: rsa.e, d: rsa.d, p: rsa.p, q: rsa.q, dp: rsa.dp, dq: rsa.dq, qi: rsa.qi }) } as any, format: 'jwk' });
const PUB = createPublicKey(PRIV);
const K = rsa.n.length as number;
const keyHex = realizeRsaKeyHex(bindMaterial('oaep', pool)!);

/** Producer adapter on one backend, through the SAME wrapping the instrument uses. */
function producer(op: string, role: string, b: any, mutationId: string) {
  const d = materializeDispatch(op as never, b, role as never);
  const base = d.entry.shape === 'execution-adapter-factory' ? (d.wiring as any)(keyHex)
    : d.entry.shape === 'roundtrip-function' ? makeSerializationAdapter(d) : d.wiring;
  return applySdkLayer(mutationId, { adapter: base } as any).adapter as any;
}
function consumer(op: string, role: string, b: any) {
  const d = materializeDispatch(op as never, b, role as never);
  return d.entry.shape === 'execution-adapter-factory' ? (d.wiring as any)(keyHex) : d.wiring as any;
}

// ------------------------------------------------------------ inventory
test('S1.5: exactly the ten campaign-A classes carry an SDK-layer intervention', () => {
  assert.deepEqual([...SDK_LAYER_INTERVENTIONS.keys()].sort(), [
    'GCM-AAD-IGNORED', 'GCM-CIPHERTEXT-COMPUTATION-DIVERGENCE',
    'OAEP-CIPHERTEXT-COMPUTATION-DIVERGENCE', 'OAEP-CIPHERTEXT-LENGTH-DIVERGENCE',
    'PSS-SIGNATURE-COMPUTATION-DIVERGENCE', 'PSS-SIGNATURE-LENGTH-DIVERGENCE',
    'RSA-SER-CONTAINER-EXPORT-DIVERGENCE', 'RSA-SER-DER-EXPORT-DIVERGENCE',
    'RSA-SER-OID-EXPORT-DIVERGENCE', 'RSA-SER-PARAMETERS-EXPORT-CANONICALIZATION-DIVERGENCE',
  ]);
  // The three campaign-B classes are NOT recovered (spec v0.4: limitation).
  for (const m of ['HKDF-NULL-VS-EMPTY-SALT', 'GCM-AAD-ABSENT-EMPTY-DIVERGENCE', 'GCM-IV-INTERPRETATION-DIVERGENCE']) {
    assert.equal(sdkLayerOf(m), undefined, m);
  }
});

test('S1.5: the nine producer-side classes hand the provider the DECLARED request', () => {
  for (const [m, iv] of SDK_LAYER_INTERVENTIONS) {
    if (iv.side !== 'producer') continue;
    const f = fixture(m);
    assert.equal(getMutationImplementation(m).mutate(f, 'default'), f, m);
  }
});

// ------------------------------------------------------------------ GCM
test('GCM-CIPHERTEXT-COMPUTATION: provider output decrypts to the declared text; the SDK output authenticates but to another text', async () => {
  const m = 'GCM-CIPHERTEXT-COMPUTATION-DIVERGENCE';
  const f = fixture(m);
  const open = (artHex: string) => {
    const a = bytes(artHex);
    const d = createDecipheriv('aes-256-gcm', f.key, a.subarray(1, 13));
    d.setAAD(f.aad); d.setAuthTag(a.subarray(a.length - 16));
    return Buffer.concat([d.update(a.subarray(13, a.length - 16)), d.final()]);
  };
  const outs: string[] = [];
  for (const b of BACKENDS) {
    const e = await executeBaseline('B', `s15-gcm-${b.family}`, f, producer('gcm', 'encrypt', b, m));
    const provider = JSON.parse(e.nativeObservation!.nativeReturnCode as string).providerOutputHex;
    assert.deepEqual(open(provider), Buffer.from(f.plaintext), `${b.family}: provider output is the declared encryption`);
    const p2 = open(e.output!.bytes as string); // authenticates: no throw
    assert.notDeepEqual(p2, Buffer.from(f.plaintext));
    assert.equal(p2[0], f.plaintext[0] ^ 0x01, 'exactly the corrupted byte differs');
    outs.push(e.output!.bytes as string);
  }
  assert.equal(new Set(outs).size, 1, 'campaign A: the same corrupted artifact on every backend');
});

test('GCM-AAD-IGNORED: the reference rejects the declared AAD; the defective consumer accepts; real consumers reject', async () => {
  const m = 'GCM-AAD-IGNORED';
  const f0 = fixture(m);
  const consumerAad = getMutationImplementation(m).mutate(f0, 'default').aad as Uint8Array;
  assert.notDeepEqual(consumerAad, f0.aad);
  assert.equal(GROUND_TRUTH_TABLE.get(`${m}::default`)!.expectedOutcome?.kind, 'reject');
  const prod = await executeBaseline('B', 's15-aad-p', f0, consumer('gcm', 'encrypt', CRYPTOPP));
  const art = bytes(prod.output!.bytes as string);
  // Independent reference: AES-GCM with the consumer's AAD must fail.
  assert.throws(() => {
    const d = createDecipheriv('aes-256-gcm', f0.key, art.subarray(1, 13));
    d.setAAD(consumerAad); d.setAuthTag(art.subarray(art.length - 16));
    Buffer.concat([d.update(art.subarray(13, art.length - 16)), d.final()]);
  });
  const input = { key: f0.key, aad: consumerAad, artifact: new Uint8Array(art) };
  for (const b of BACKENDS) {
    const real = await executeBaseline('B', `s15-aad-c-${b.family}`, input, consumer('gcm', 'decrypt', b));
    assert.equal(real.outcome.kind, 'reject', `${b.family}: a conformant consumer rejects`);
    const bad = await executeBaseline('B', `s15-aad-x-${b.family}`, input, withConsumerIntervention(sdkLayerOf(m)!, consumer('gcm', 'decrypt', b)));
    assert.equal(bad.outcome.kind, 'accept');
    assert.equal(bad.output!.bytes, hex(f0.plaintext), 'the defective consumer ignores the AAD and returns the text');
  }
});

// ----------------------------------------------------------------- OAEP
test('OAEP-CIPHERTEXT-COMPUTATION: the reference cannot recover the declared message from the SDK output', async () => {
  const m = 'OAEP-CIPHERTEXT-COMPUTATION-DIVERGENCE';
  const f = fixture(m);
  const dec = (h: string) => privateDecrypt({ key: PRIV, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, bytes(h));
  for (const b of BACKENDS) {
    const e = await executeBaseline('B', `s15-oaepc-${b.family}`, f, producer('oaep', 'encrypt', b, m));
    const provider = JSON.parse(e.nativeObservation!.nativeReturnCode as string).providerOutputHex;
    assert.deepEqual(dec(provider), Buffer.from(f.plaintext), `${b.family}: provider output decrypts to M`);
    assert.equal((e.output!.bytes as string).length, 2 * K);
    let recovered: Buffer | undefined;
    try { recovered = dec(e.output!.bytes as string); } catch { /* decryption_error */ }
    assert.ok(recovered === undefined || !recovered.equals(Buffer.from(f.plaintext)), `${b.family}`);
    const c = await executeBaseline('B', `s15-oaepc-q-${b.family}`, { ...f, key: { ...f.key, role: 'private' }, ciphertext: bytes(e.output!.bytes as string) }, consumer('oaep', 'decrypt', b));
    assert.ok(c.outcome.kind === 'reject' || c.output?.bytes !== hex(f.plaintext), `${b.family}: the real consumer does not recover M`);
  }
});

test('OAEP-CIPHERTEXT-LENGTH: |c| = k-1, and the same integer decrypts to M under the reference', async () => {
  const m = 'OAEP-CIPHERTEXT-LENGTH-DIVERGENCE';
  const f = fixture(m);
  for (const b of BACKENDS) {
    const e = await executeBaseline('B', `s15-oaepl-${b.family}`, f, producer('oaep', 'encrypt', b, m));
    const c = bytes(e.output!.bytes as string);
    assert.equal(c.length, K - 1, `${b.family}`);
    const padded = Buffer.concat([Buffer.alloc(1), c]);
    assert.deepEqual(privateDecrypt({ key: PRIV, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, padded), Buffer.from(f.plaintext));
    const q = await executeBaseline('B', `s15-oaepl-q-${b.family}`, { ...f, key: { ...f.key, role: 'private' }, ciphertext: new Uint8Array(c) }, consumer('oaep', 'decrypt', b));
    console.log(`OAEP |c|=k-1 consumed by ${b.family}: ${q.outcome.kind}${q.output?.bytes === hex(f.plaintext) ? ' (recovers M)' : ''}`);
  }
});

// ------------------------------------------------------------------ PSS
const pssVerify = (msg: Uint8Array, sig: Buffer) => verify('sha256', msg, { key: PUB, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig);

test('PSS-SIGNATURE-COMPUTATION: the reference verifies the provider signature and rejects the SDK one', async () => {
  const m = 'PSS-SIGNATURE-COMPUTATION-DIVERGENCE';
  const f = fixture(m);
  for (const b of BACKENDS) {
    const e = await executeBaseline('B', `s15-pssc-${b.family}`, f, producer('pss', 'sign', b, m));
    const provider = JSON.parse(e.nativeObservation!.nativeReturnCode as string).providerOutputHex;
    assert.equal(pssVerify(f.message, bytes(provider)), true, `${b.family}`);
    assert.equal(pssVerify(f.message, bytes(e.output!.bytes as string)), false, `${b.family}`);
  }
});

test('PSS-SIGNATURE-LENGTH: |sigma| = k-1, and the same integer verifies under the reference', async () => {
  const m = 'PSS-SIGNATURE-LENGTH-DIVERGENCE';
  const f = fixture(m);
  for (const b of BACKENDS) {
    const e = await executeBaseline('B', `s15-pssl-${b.family}`, f, producer('pss', 'sign', b, m));
    const s = bytes(e.output!.bytes as string);
    assert.equal(s.length, K - 1, `${b.family}`);
    assert.equal(pssVerify(f.message, Buffer.concat([Buffer.alloc(1), s])), true, `${b.family}`);
    const q = await executeBaseline('B', `s15-pssl-q-${b.family}`, { ...f, key: { ...f.key, role: 'public' }, signature: new Uint8Array(s) }, consumer('pss', 'verify', b));
    console.log(`PSS |sigma|=k-1 verified by ${b.family}: ${q.outcome.kind} ${q.output?.bytes ?? ''}`);
  }
});

// -------------------------------------------------- RSA writer (four)
// Independent DER reader: definite lengths only; `strict` additionally
// requires minimal length encodings (X.690 10.1).
function readTlv(b: Buffer, off: number, strict: boolean): { tag: number; start: number; end: number } {
  const tag = b[off]!;
  let len = b[off + 1]!;
  let p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (strict && (b[p] === 0 || n === 0)) throw new Error('non-minimal length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p + i]!;
    p += n;
    if (strict && len < 0x80) throw new Error('non-minimal length');
  }
  if (p + len > b.length) throw new Error('truncated');
  return { tag, start: p, end: p + len };
}
function children(b: Buffer, t: { start: number; end: number }, strict: boolean) {
  const out = [];
  for (let p = t.start; p < t.end;) { const c = readTlv(b, p, strict); out.push(c); p = c.end; }
  return out;
}

async function exportOn(m: string, b: any) {
  const ad = producer('rsa-ser', 'export', b, m);
  const f = realizeMutatedRsaSerMaterial(fixture(m));
  const e = await executeBaseline('B', `s15-ser-${m}-${b.family}`, { artifactRole: 'public', material: f }, ad);
  return { sdk: bytes(e.output!.bytes as string), provider: bytes(JSON.parse(e.nativeObservation!.nativeReturnCode as string).providerOutputHex) };
}
const RSA_OID = '2a864886f70d010101';

test('RSA-SER-DER-EXPORT: a BER reader accepts the SDK output, a strict DER reader rejects it; the provider output is DER', async () => {
  for (const b of BACKENDS) {
    const { sdk, provider } = await exportOn('RSA-SER-DER-EXPORT-DIVERGENCE', b);
    assert.doesNotThrow(() => readTlv(provider, 0, true));
    assert.doesNotThrow(() => readTlv(sdk, 0, false));
    assert.throws(() => readTlv(sdk, 0, true), /non-minimal/);
    const ber = readTlv(sdk, 0, false); const der = readTlv(provider, 0, true);
    assert.deepEqual(sdk.subarray(ber.start, ber.end), provider.subarray(der.start, der.end), 'same content, only the length encoding differs');
  }
});

test('RSA-SER-CONTAINER-EXPORT: valid DER, but RSAPublicKey (PKCS#1), not SubjectPublicKeyInfo', async () => {
  for (const b of BACKENDS) {
    const { sdk } = await exportOn('RSA-SER-CONTAINER-EXPORT-DIVERGENCE', b);
    const top = readTlv(sdk, 0, true);
    assert.deepEqual(children(sdk, top, true).map((c) => c.tag), [0x02, 0x02], 'SEQUENCE { INTEGER n, INTEGER e }');
    assert.throws(() => createPublicKey({ key: sdk, format: 'der', type: 'spki' }));
    const k = createPublicKey({ key: sdk, format: 'der', type: 'pkcs1' }).export({ format: 'jwk' }) as any;
    assert.equal(k.n, Buffer.from(rsa.n).toString('base64url'));
  }
});

test('RSA-SER-OID-EXPORT: the independent reader finds id-RSASSA-PSS, not rsaEncryption', async () => {
  for (const b of BACKENDS) {
    const { sdk, provider } = await exportOn('RSA-SER-OID-EXPORT-DIVERGENCE', b);
    const oidOf = (x: Buffer) => { const alg = children(x, readTlv(x, 0, true), true)[0]!; const o = children(x, alg, true)[0]!; return x.subarray(o.start, o.end).toString('hex'); };
    assert.equal(oidOf(provider), RSA_OID);
    assert.equal(oidOf(sdk), '2a864886f70d01010a');
  }
});

test('RSA-SER-PARAMETERS-EXPORT: the independent reader sees parameters absent instead of explicit NULL', async () => {
  for (const b of BACKENDS) {
    const { sdk, provider } = await exportOn('RSA-SER-PARAMETERS-EXPORT-CANONICALIZATION-DIVERGENCE', b);
    const algOf = (x: Buffer) => children(x, children(x, readTlv(x, 0, true), true)[0]!, true).map((c) => c.tag);
    assert.deepEqual(algOf(provider), [0x06, 0x05]);
    assert.deepEqual(algOf(sdk), [0x06]);
  }
});

/* eslint-enable @typescript-eslint/no-explicit-any */
