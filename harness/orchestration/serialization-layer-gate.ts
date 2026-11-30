// v8 / DV-8 -- the serialization layer-homogeneity gate.
//
// Specification v0.4: "a layer-homogeneity test blocks the run if any backend
// executes through another layer". A label alone would not do -- v7 labelled
// every serialization execution 'native', including the two that ran the SDK
// -- so the gate checks both what each dispatched wiring DECLARES and what it
// DOES, on the three backends, before a single obligation executes:
//
//   1. declaration   every rsa-ser / ec-ser export and import wiring reports
//                    layer 'sdk';
//   2. admission     an artifact the contract must refuse (a DV-7 validity
//                    stimulus) is rejected with the contract's own error
//                    class -- native layers report provider text instead
//                    (v7 Chromium: "DataError");
//   3. preservation  the frozen key, exported and re-imported on the same
//                    backend, is accepted with every component preserved.
//
// The gate reads no result of the campaign and decides nothing about it.

import type { FrozenMaterialPool } from '../phase-c/material/pool.js';
import { getFixtureResolver } from '../phase-c/fixture-index.js';
import { getMutationImplementation } from '../phase-c/mutation-index.js';
import { GROUND_TRUTH_TABLE } from '../phase-c/ground-truth/table.js';
import { realizeEcSerMaterial, realizeRsaSerMaterial } from '../phase-c/wiring-realization.js';
import { materializeDispatch } from './dispatch-materialization.js';
import { bindMaterial } from '../phase-c/execution-binding.js';
import { BOUNCY_CASTLE, CHROMIUM_WEBCRYPTO, CRYPTOPP } from '../schema/backend-identity.js';

export class SerializationLayerError extends Error {}

/* eslint-disable @typescript-eslint/no-explicit-any */

const PROBES = {
  'rsa-ser': { mutationId: 'RSA-SER-PRIVATE-RELATIONAL-BYPASS', stimulusInstanceId: 'ed-not-1', role: 'private' as const },
  'ec-ser': { mutationId: 'EC-PUBLIC-OFF-CURVE', stimulusInstanceId: 'default', role: 'public' as const },
};

export interface LayerGateReport {
  readonly checked: readonly { readonly operation: string; readonly backend: string; readonly role: string }[];
}

export async function assertSerializationLayerHomogeneity(pool: FrozenMaterialPool): Promise<LayerGateReport> {
  const checked: { operation: string; backend: string; role: string }[] = [];
  for (const operation of ['rsa-ser', 'ec-ser'] as const) {
    const probe = PROBES[operation];
    const gt = GROUND_TRUTH_TABLE.get(`${probe.mutationId}::${probe.stimulusInstanceId}`);
    if (gt?.errorExpectation?.kind !== 'error-expected') {
      throw new SerializationLayerError(`${probe.mutationId}: the layer probe needs a contract error class.`);
    }
    const expectedClass = gt.errorExpectation.errorClass;
    const f0 = getFixtureResolver(probe.mutationId, probe.stimulusInstanceId)(probe.mutationId, probe.stimulusInstanceId, pool);
    const invalid = (getMutationImplementation(probe.mutationId) as any).mutate(f0, probe.stimulusInstanceId);
    if (!(invalid?.artifact instanceof Uint8Array)) {
      throw new SerializationLayerError(`${probe.mutationId}: the probe stimulus is not an import artifact (DV-7).`);
    }
    const invalidHex = Buffer.from(invalid.artifact).toString('hex');
    const material = bindMaterial(operation, pool);
    if (material === undefined) throw new SerializationLayerError(`${operation}: no frozen material is bound.`);

    for (const backend of [CHROMIUM_WEBCRYPTO, CRYPTOPP, BOUNCY_CASTLE]) {
      const exp = materializeDispatch(operation, backend, 'export' as never);
      const imp = materializeDispatch(operation, backend, 'import' as never);
      const where = `${operation}/${backend.family}`;
      const expected = operation === 'rsa-ser'
        ? realizeRsaSerMaterial(material, probe.role)
        : realizeEcSerMaterial(material, probe.role);

      // 2. admission
      const rej = await (imp.wiring as any)(probe.role, invalidHex, expected);
      if (rej.layer !== 'sdk') throw new SerializationLayerError(`${where} import declares layer '${String(rej.layer)}', not 'sdk'.`);
      if (rej.importOk !== false || rej.errorClass !== expectedClass) {
        throw new SerializationLayerError(
          `${where}: an artifact the contract refuses as ${expectedClass} came back ` +
          `${rej.importOk === false ? `as '${String(rej.errorClass ?? rej.errorMessage)}'` : 'ACCEPTED'} -- not the SDK layer.`,
        );
      }
      // 1 + 3. declaration and preservation over the frozen key, both roles
      for (const role of ['public', 'private'] as const) {
        const key = operation === 'rsa-ser' ? realizeRsaSerMaterial(material, role) : realizeEcSerMaterial(material, role);
        const out = await (exp.wiring as any)(key);
        if (out.layer !== 'sdk') throw new SerializationLayerError(`${where} export declares layer '${String(out.layer)}', not 'sdk'.`);
        if (out.exportOk !== true || typeof out.artifactHex !== 'string') {
          throw new SerializationLayerError(`${where}: the SDK export of the frozen ${role} key failed.`);
        }
        const back = await (imp.wiring as any)(role, out.artifactHex, key);
        if (back.layer !== 'sdk' || back.importOk !== true || back.materialPreserved !== true) {
          throw new SerializationLayerError(`${where}: the frozen ${role} key did not survive an SDK export/import with every component.`);
        }
        checked.push({ operation, backend: backend.family, role });
      }
    }
  }
  return { checked };
}

/* eslint-enable @typescript-eslint/no-explicit-any */
