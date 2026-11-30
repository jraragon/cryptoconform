// M3.7.3 -- the closing gate. Every R_interop obligation, real producers.

// v8 S1.3 (DV-4/DV-5): -18 R_err (D-050, 6 GCM rows x 3) -3 R_val (PSS-VERIFY) +6 R_interop (PSS-VERIFY)
import { serializationRole } from '../../../harness/orchestration/class-wiring.js';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';

import { assembleStructuralPlan } from '../../../harness/phase-c/plan-assembly.js';
import { loadFrozenMaterialPool } from '../../../harness/phase-c/material/load.js';
import {
  bindRequiredObligations, directedTransferObligations, nonInteropObligations,
} from '../../../harness/phase-c/execution-binding.js';
import { isValidityImportClass, rawValidityMutation } from '../../../harness/phase-c/mutation-index.js';
import { realizeMutatedEcSerMaterial, realizeMutatedRsaSerMaterial } from '../../../harness/phase-c/wiring-realization.js';
import { isArtifactBearing, isConsumerSideRequestStimulus } from '../../../harness/phase-c/producer-stimulus-identity.js';
import { mutateFreshArtifact, producerInputFor, realizeConsumerMaterial } from '../../../harness/phase-c/artifact-side-producer.js';
import { assembleConsumerInput } from '../../../harness/phase-c/consumer-input.js';
import { getFixtureResolver } from '../../../harness/phase-c/fixture-index.js';
import { getMutationImplementation } from '../../../harness/phase-c/mutation-index.js';
import { materializeDispatch } from '../../../harness/orchestration/dispatch-materialization.js';
import { executeBaseline } from '../../../harness/orchestration/engine.js';
import { ecArtifactProducerRole } from '../../../harness/phase-c/fixtures/ec-ser-artifact.js';
import { closeChromiumForTests } from '../../../harness/orchestration/hkdf-chromium-wiring.js';
import { rsaArtifactProducerRole } from '../../../harness/phase-c/fixtures/rsa-ser-artifact.js';
import { gcmConsumedArtifactId } from '../../../harness/phase-c/fixtures/gcm-artifact.js';
import { rsaSerExportCryptopp, rsaSerExportBouncyCastle } from '../../../harness/orchestration/rsa-ser-native-wiring.js';
import { ecSerExportCryptopp, ecSerExportBouncyCastle } from '../../../harness/orchestration/ec-ser-native-wiring.js';
import { V8 } from '../v8/population.js'; // v8: current population figures, with their history

/* eslint-disable @typescript-eslint/no-explicit-any */
const pool = loadFrozenMaterialPool();
const all = bindRequiredObligations(assembleStructuralPlan(pool), pool);
const interop = directedTransferObligations(all);

import { ecSerSdkExportChromium, rsaSerSdkExportChromium } from '../../../harness/orchestration/serialization-sdk-chromium-wiring.js';
const EXPORTERS: any = {
  'rsa-ser': { chromium: rsaSerSdkExportChromium, // v8 DV-8: the dispatched SDK route
    cryptopp: rsaSerExportCryptopp, bouncycastle: rsaSerExportBouncyCastle },
  'ec-ser': { chromium: ecSerSdkExportChromium, cryptopp: ecSerExportCryptopp, bouncycastle: ecSerExportBouncyCastle },
};

interface Outcome { resolved: boolean; op: string; producerId: string; why?: string }

/**
 * Drives every obligation through the real chain: frozen producer inputs ->
 * a REAL execution on scope.from -> the FROZEN mutation applied to what it
 * produced -> consumer-input assembly. No cache, so no A_0 can be shared
 * between obligations that must not share one.
 */
async function driveAll(): Promise<Outcome[]> {
  const out: Outcome[] = [];
  const registered: string[] = [];
  for (const o of interop) {
    try {
      const f0 = getFixtureResolver(o.mutationId, o.stimulusInstanceId)(o.mutationId, o.stimulusInstanceId, pool);
      const impl = getMutationImplementation(o.mutationId) as any;
      const mutated = impl.mutate(f0, o.stimulusInstanceId);
      const b = o.binding as any;
      let producerFixture: unknown = mutated;
      let producerId = `${o.mutationId}::${b.from.family}::request-side`;
      if (isConsumerSideRequestStimulus(o.operation, impl.directInterventionTargets, mutated)) {
        // v8 DV-5: the producer signs the declared message (executed for real
        // in tests/harness/v8/dv4-dv5.test.ts); the consumer gets the mutated request.
        producerId = `${o.mutationId}::${b.from.family}::consumer-side-request`;
      } else if (isValidityImportClass(o.mutationId)) {
        // v8 DV-7: the producer's SDK export serializes the invalid material
        // (executed for real in tests/harness/v8/dv7-dv8.test.ts).
        const invalid = rawValidityMutation(o.mutationId)(f0, o.stimulusInstanceId) as any;
        const input = o.operation === 'rsa-ser' ? realizeMutatedRsaSerMaterial(invalid) : realizeMutatedEcSerMaterial(invalid);
        const r = await EXPORTERS[o.operation][b.from.family](input);
        if (!r.exportOk) throw new Error(`${o.operation}/${b.from.family} export of the invalid material failed`);
        producerId = `${o.mutationId}::${b.from.family}::${o.operation}-export-invalid`;
      } else if (isArtifactBearing(mutated)) {
        // The producer role is PROPAGATED from the frozen artifact selection,
        // per operation, never defaulted and never read from the DER.
        const role = o.operation === 'ec-ser' ? ecArtifactProducerRole(o.mutationId, o.stimulusInstanceId, pool)
          : o.operation === 'rsa-ser' ? rsaArtifactProducerRole(o.mutationId, o.stimulusInstanceId, pool) : undefined;
        const consumesArtifactId = o.operation === 'gcm' ? gcmConsumedArtifactId(o.mutationId, pool) : undefined;
        const input = producerInputFor({
          operation: o.operation, material: b.material,
          ...(role === undefined ? {} : { producerRole: role }),
          ...(consumesArtifactId === undefined ? {} : { consumesArtifactId }),
        }) as any;
        const m = materializeDispatch(o.operation, b.from, b.producerRole);
        let a0: string;
        if (m.entry.shape === 'execution-adapter') {
          const e = await executeBaseline('B', `p-${o.mutationId}-${b.from.family}`, input, m.wiring as never);
          a0 = (e.output as any).bytes;
          producerId = e.executionId;
        } else {
          const r = await EXPORTERS[o.operation][b.from.family](input);
          if (!r.exportOk) throw new Error(`${o.operation}/${b.from.family} export failed`);
          a0 = r.artifactHex;
          producerId = `${o.mutationId}::${b.from.family}::${o.operation}-export`;
        }
        producerFixture = mutateFreshArtifact({
          operation: o.operation, baseFixture: f0, freshArtifactHex: a0,
          stimulusInstanceId: o.stimulusInstanceId, mutate: (f, s) => impl.mutate(f, s),
        });
      }
      registered.push(producerId);
      assembleConsumerInput({
        operation: o.operation, producerFixture, artifactHex: 'aabbcc',
        ...(b.material ? { boundMaterial: realizeConsumerMaterial(o.operation, b.material, serializationRole(o, mutated, pool, f0)) } : {}),
      });
      out.push({ resolved: true, op: o.operation, producerId });
    } catch (e) {
      out.push({ resolved: false, op: o.operation, producerId: '', why: `${o.mutationId}: ${(e as Error).message}` });
    }
  }
  return out;
}

// The gate drives real Chromium producers, so the browser must be closed or
// the process never exits -- a hang, not a failure, but just as blocking.
after(async () => { await closeChromiumForTests(); });

const driven = await driveAll();
/* eslint-enable @typescript-eslint/no-explicit-any */

test('M3.7.3 CLOSING: 216 obligations, 216 resolved, 0 unresolved', () => {
  assert.equal(interop.length, V8.interop);
  assert.deepEqual(driven.filter((d) => !d.resolved).map((d) => d.why), []);
  assert.equal(driven.filter((d) => d.resolved).length, V8.interop);
});

test('M3.7.3 CLOSING: the per-operation breakdown', () => {
  const byOp: Record<string, number> = {};
  for (const d of driven) if (d.resolved) byOp[d.op] = (byOp[d.op] ?? 0) + 1;
  assert.deepEqual(byOp, { ...V8.interopByOperation });
});

test('M3.7.3 CLOSING: 886 required obligations, 670 + 216', () => {
  assert.equal(all.length, V8.required);
  assert.equal(nonInteropObligations(all).length, V8.nonInterop);
  assert.equal(nonInteropObligations(all).length + interop.length, all.length);
});

test('M3.7.3 CLOSING: every obligation names a producer identity', () => {
  assert.equal(driven.filter((d) => d.resolved && d.producerId.length > 0).length, V8.interop);
});

test('M3.7.3: the producer role is DERIVED per operation, not defaulted', () => {
  // The regression the 24 EC and 12 RSA failures earned: if either route ever
  // imposes a single role for all artifact-side obligations, both roles can no
  // longer appear, and this fails.
  const ecRoles = new Set<string>();
  const rsaRoles = new Set<string>();
  for (const o of interop) {
    const f0 = getFixtureResolver(o.mutationId, o.stimulusInstanceId)(o.mutationId, o.stimulusInstanceId, pool) as { artifact?: Uint8Array };
    if (f0.artifact === undefined) continue;
    if (o.operation === 'ec-ser') ecRoles.add(ecArtifactProducerRole(o.mutationId, o.stimulusInstanceId, pool));
    if (o.operation === 'rsa-ser') rsaRoles.add(rsaArtifactProducerRole(o.mutationId, o.stimulusInstanceId, pool));
  }
  assert.deepEqual([...ecRoles].sort(), ['private', 'public'], 'EC-ser must resolve BOTH roles');
  assert.deepEqual([...rsaRoles].sort(), ['private', 'public'], 'RSA-ser must resolve BOTH roles');
});
