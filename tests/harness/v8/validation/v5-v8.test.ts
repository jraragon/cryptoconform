// v8 validation suite -- V5, V7, V8 at POPULATION level (spec v0.4).
//
//   V5  dispatch and layer   the stimulus shape equals the executed direction,
//                            for every Required obligation; same layer on the
//                            three backends (the layer gate itself: dv7-dv8).
//   V7  declared input       every interoperability consumer receives the
//                            declared input, except the defined exceptions.
//   V8  adapters, material   differential admission: every serialization
//                            import stimulus gets the SAME decision and error
//                            class from the TypeScript contract (Accept_C)
//                            and from the Crypto++ and Bouncy Castle SDK
//                            adapters; the frozen EC key is checked by
//                            OpenSSL, independently of the SDK.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createECDH } from 'node:crypto';
import { loadFrozenMaterialPool } from '../../../../harness/phase-c/material/load.js';
import { assembleStructuralPlan } from '../../../../harness/phase-c/plan-assembly.js';
import {
  bindMaterial, bindRequiredObligations, directedTransferObligations, nonInteropObligations,
} from '../../../../harness/phase-c/execution-binding.js';
import { getMutationImplementation } from '../../../../harness/phase-c/mutation-index.js';
import { isArtifactBearing, isConsumerSideRequestStimulus } from '../../../../harness/phase-c/producer-stimulus-identity.js';
import { consumerFixtureFor } from '../../../../harness/phase-c/resolve-glue.js';
import { sdkLayerOf } from '../../../../harness/mutations/sdk-layer.js';
import { importRsaSer } from '../../../../src/contract/rsa-ser.js';
import { importEcSer } from '../../../../src/contract/ec-ser.js';
import { SdkContractError } from '../../../../src/contract/errors.js';
import { rsaSerImportCryptopp, rsaSerImportBouncyCastle } from '../../../../harness/orchestration/rsa-ser-native-wiring.js';
import { ecSerImportCryptopp, ecSerImportBouncyCastle } from '../../../../harness/orchestration/ec-ser-native-wiring.js';
import { realizeEcSerMaterial, realizeRsaSerMaterial } from '../../../../harness/phase-c/wiring-realization.js';
import { closeChromiumForTests } from '../../../../harness/orchestration/hkdf-chromium-wiring.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

after(async () => { await closeChromiumForTests(); });

const pool = loadFrozenMaterialPool();
const structural = assembleStructuralPlan(pool);
const required = bindRequiredObligations(structural, pool);
const baseOf = new Map<string, unknown>();
for (const c of structural.classes as any[]) for (const si of c.stimulusInstances) baseOf.set(`${c.mutationId}::${si.stimulusInstanceId}`, si.baseFixture);
const mutated = (m: string, s: string) => (getMutationImplementation(m) as any).mutate(baseOf.get(`${m}::${s}`), s);

const CONSUMER_ROLE: Record<string, string> = { gcm: 'decrypt', oaep: 'decrypt', pss: 'verify', 'rsa-ser': 'import', 'ec-ser': 'import' };

// --------------------------------------------------------------------- V5
test('V5: for every single-backend Required obligation, an artifact stimulus is executed by the consumer role and a request by the producer role', () => {
  const bad: string[] = [];
  let checked = 0;
  for (const o of nonInteropObligations(required)) {
    if (o.relation === 'R_cap' || o.binding.kind !== 'single-backend') continue;
    const consumer = CONSUMER_ROLE[o.operation];
    if (consumer === undefined) continue; // HKDF: one direction
    const role = (o.binding as any).role;
    const m = mutated(o.mutationId, o.stimulusInstanceId);
    // Consumer-shaped: carries what a producer emits (artifact, signature, or
    // an OAEP ciphertext -- e.g. OAEP-KEY-ROLE-BYPASS decrypts with a public key).
    // Key-role envelopes ({ kind, request }) are unwrapped: the request is what executes.
    const req = (m as any)?.request ?? m;
    const artifact = isArtifactBearing(m) || req?.ciphertext instanceof Uint8Array;
    if (artifact !== (role === consumer)) bad.push(`${o.mutationId}::${o.stimulusInstanceId} ${o.relation}: artifact=${artifact} role=${role}`);
    checked += 1;
  }
  assert.deepEqual(bad, []);
  assert.equal(checked, 421, "every single-backend obligation of a two-direction family");
});

// --------------------------------------------------------------------- V7
test('V7: every interoperability consumer receives the declared input, except the three defined exceptions', () => {
  const exceptions = new Map<string, number>();
  const bad: string[] = [];
  for (const o of directedTransferObligations(required)) {
    const k = `${o.mutationId}::${o.stimulusInstanceId}`;
    const base = baseOf.get(k);
    const m = mutated(o.mutationId, o.stimulusInstanceId);
    const sdkConsumer = sdkLayerOf(o.mutationId)?.side === 'consumer';
    const consumerFixture = sdkConsumer ? m : consumerFixtureFor(base, m);
    let reason: string | undefined;
    if (sdkConsumer) reason = 'consumer-side SDK defect (Annex C: GCM-AAD-IGNORED)';
    else if (isConsumerSideRequestStimulus(o.operation, (getMutationImplementation(o.mutationId) as any).directInterventionTargets, m)) reason = 'consumer-side request (DV-5: PSS-VERIFY)';
    else if (isArtifactBearing(m)) reason = 'artifact stimulus (DV-6: the stimulus IS the consumer input)';
    if (reason === undefined && consumerFixture !== base) bad.push(k);
    if (reason !== undefined) exceptions.set(reason, (exceptions.get(reason) ?? 0) + 1);
  }
  assert.deepEqual(bad, []);
  assert.deepEqual([...exceptions.keys()].sort(), [
    'artifact stimulus (DV-6: the stimulus IS the consumer input)',
    'consumer-side SDK defect (Annex C: GCM-AAD-IGNORED)',
    'consumer-side request (DV-5: PSS-VERIFY)',
  ]);
  console.log([...exceptions].map(([r, n]) => `${r}: ${n} transfers`).join('\n'));
});

// --------------------------------------------------------------------- V8
test('V8: differential admission -- TS contract, Crypto++ SDK and BC SDK agree on decision and class for every import stimulus', async () => {
  const seen = new Set<string>();
  const disagreements: string[] = [];
  let compared = 0;
  for (const o of nonInteropObligations(required)) {
    if ((o.operation !== 'rsa-ser' && o.operation !== 'ec-ser') || (o.binding as any).role !== 'import') continue;
    const k = `${o.mutationId}::${o.stimulusInstanceId}`;
    if (seen.has(k)) continue;
    seen.add(k);
    const m = mutated(o.mutationId, o.stimulusInstanceId);
    const art: Uint8Array = m.artifact;
    const hex = Buffer.from(art).toString('hex');
    const role = (o.binding as any).artifactRole ?? m.requestedRole ?? (baseOf.get(k) as any)?.role ?? 'public';
    for (const r of ['public', 'private'] as const) {
      if (r !== role && o.operation === 'rsa-ser' && role !== undefined) continue;
      let ts: string;
      try { (o.operation === 'rsa-ser' ? importRsaSer : importEcSer)(art, r); ts = 'accept'; } catch (e) {
        ts = e instanceof SdkContractError ? `reject:${e.errorClass}` : `exception:${String(e)}`;
      }
      const bound = bindMaterial(o.operation, pool)!;
      const expected = o.operation === 'rsa-ser' ? realizeRsaSerMaterial(bound, r) : realizeEcSerMaterial(bound, r);
      const cpp: any = o.operation === 'rsa-ser' ? await rsaSerImportCryptopp(r, hex, expected as any) : await ecSerImportCryptopp(r, hex, expected as any);
      const bc: any = o.operation === 'rsa-ser' ? await rsaSerImportBouncyCastle(r, hex, expected as any) : await ecSerImportBouncyCastle(r, hex, expected as any);
      const norm = (x: any) => (x.importOk ? 'accept' : `reject:${x.errorClass}`);
      if (norm(cpp) !== ts || norm(bc) !== ts) disagreements.push(`${k} as ${r}: TS ${ts} / C++ ${norm(cpp)} / BC ${norm(bc)}`);
      compared += 1;
    }
  }
  console.log(`V8 differential admission: ${compared} artifact x role decisions compared on three SDK implementations`);
  assert.deepEqual(disagreements, []);
  assert.equal(compared, 35, 'every import stimulus x its role');
});

test('V8: the frozen EC key is valid by OpenSSL, independently of the SDK (d in [1, n-1], Q = dG)', () => {
  const v = bindMaterial('ec-ser', pool)!.value as any;
  const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
  const d = BigInt(`0x${hex(v.d)}`);
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  assert.ok(d >= 1n && d < n);
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from(v.d));
  const q = ecdh.getPublicKey();
  assert.equal(q[0], 0x04);
  assert.equal(hex(q.subarray(1, 33)), hex(v.x));
  assert.equal(hex(q.subarray(33, 65)), hex(v.y));
});

/* eslint-enable @typescript-eslint/no-explicit-any */
