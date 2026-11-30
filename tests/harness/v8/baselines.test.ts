// v8 -- baselines (spec v0.4, reviewer 3 comment 1): controls.
//
// The KAT is only meaningful if the node:crypto known answer equals what the
// three providers return for the NOMINAL input; otherwise every stimulus
// would "detect" because of a profile difference. These are its positive
// controls, on the real backends, plus the guard on the diagonal transfer.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { loadFrozenMaterialPool } from '../../../harness/phase-c/material/load.js';
import { assembleStructuralPlan } from '../../../harness/phase-c/plan-assembly.js';
import { bindMaterial, bindRequiredObligations } from '../../../harness/phase-c/execution-binding.js';
import { adaptersFor } from '../../../harness/orchestration/scored-driver.js';
import { executeBaseline } from '../../../harness/orchestration/engine.js';
import { katReference, KAT_FAMILIES } from '../../../harness/baselines/baselines.js';
import { runTransfer, TransferError } from '../../../harness/orchestration/interop-transfer.js';
import { CRYPTOPP } from '../../../harness/schema/backend-identity.js';
import { closeChromiumForTests } from '../../../harness/orchestration/hkdf-chromium-wiring.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

after(async () => { await closeChromiumForTests(); });

const pool = loadFrozenMaterialPool();
const structural = assembleStructuralPlan(pool);
const required = bindRequiredObligations(structural, pool);
const baseOf = new Map<string, unknown>();
for (const c of structural.classes as any[]) for (const si of c.stimulusInstances) baseOf.set(`${c.mutationId}::${si.stimulusInstanceId}`, si.baseFixture);

test('KAT positive control: on the NOMINAL input every backend returns exactly the node:crypto known answer', async () => {
  // One representative per (operation, direction, backend) among the KAT families.
  const seen = new Set<string>();
  let checked = 0;
  for (const o of required) {
    if (!KAT_FAMILIES.includes(o.operation) || o.binding.kind !== 'single-backend' || o.relation !== 'R_val') continue;
    const declared = baseOf.get(`${o.mutationId}::${o.stimulusInstanceId}`) as any;
    if (o.operation === 'rsa-ser' && (o.binding as any).role === 'import') continue; // imports: KAT n/a
    const deps = adaptersFor(o, pool) as any;
    const e = await executeBaseline('B', `kat-control-${o.mutationId}`, declared, deps.adapter);
    const key = `${o.operation}/${e.subject.direction}/${(o.scope as any).backend.family}/${declared?.role ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const ref = katReference(o.operation, e.subject.direction, declared, (o.binding as any).material?.value);
    assert.ok(ref !== undefined, key);
    assert.equal(e.outcome.kind === 'accept', ref!.accepted, `${key}: decision`);
    assert.equal(e.output?.bytes, ref!.outputHex, `${key}: bytes`);
    checked += 1;
  }
  // hkdf/derive and gcm/encrypt and gcm/decrypt and rsa-ser/export, on three backends
  assert.ok(checked >= 12, `only ${checked} combinations checked: ${[...seen].join(', ')}`);
});

test('KAT reference: an RSA private key exports to the same PKCS#8 bytes as the three SDK exporters', async () => {
  const o = required.find((x) => x.operation === 'rsa-ser' && x.binding.kind === 'single-backend' && x.relation === 'R_val'
    && (baseOf.get(`${x.mutationId}::${x.stimulusInstanceId}`) as any)?.role === 'private');
  assert.ok(o, 'a private-material export stimulus exists');
  const declared = baseOf.get(`${o!.mutationId}::${o!.stimulusInstanceId}`) as any;
  const ref = katReference('rsa-ser', 'export', declared, undefined)!;
  const e = await executeBaseline('B', 'kat-pkcs8', declared, (adaptersFor(o!, pool) as any).adapter);
  assert.equal(e.output?.bytes, ref.outputHex);
  void bindMaterial;
});

test('Round-trip guard: a self-transfer is refused unless it is the declared round-trip baseline', async () => {
  await assert.rejects(runTransfer({
    operation: 'gcm', from: CRYPTOPP, to: CRYPTOPP,
    produce: async () => { throw new Error('unreachable'); }, consume: async () => { throw new Error('unreachable'); },
  }), TransferError);
});

/* eslint-enable @typescript-eslint/no-explicit-any */
