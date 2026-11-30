// v8.1 / DV-9 -- the serialization consumer imports with the role the stimulus
// intends, never with a defaulted one.
//
// Found in the analysis of the v8 scored run: for artifact stimuli the
// R_interop consumer read fixture.role, which artifact fixtures do not carry,
// and fell back to a bound-material role that was 'private' unconditionally.
// Every SPKI stimulus was therefore imported as a private key (rejected for a
// role mismatch, not for the defect under test), and the flipped requestedRole
// of RSA-SER-ROLE-CONTAINER-BYPASS never reached the importer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadFrozenMaterialPool } from '../../../harness/phase-c/material/load.js';
import { assembleStructuralPlan } from '../../../harness/phase-c/plan-assembly.js';
import { bindRequiredObligations, directedTransferObligations } from '../../../harness/phase-c/execution-binding.js';
import { getFixtureResolver } from '../../../harness/phase-c/fixture-index.js';
import { getMutationImplementation } from '../../../harness/phase-c/mutation-index.js';
import { consumerFixtureFor } from '../../../harness/phase-c/resolve-glue.js';
import { assembleConsumerInput } from '../../../harness/phase-c/consumer-input.js';
import { realizeConsumerMaterial } from '../../../harness/phase-c/artifact-side-producer.js';
import { serializationRole } from '../../../harness/orchestration/class-wiring.js';
import { importRsaSer } from '../../../src/contract/rsa-ser.js';

/* eslint-disable @typescript-eslint/no-explicit-any */
const pool = loadFrozenMaterialPool();
const required = bindRequiredObligations(assembleStructuralPlan(pool), pool);
const transfers = (directedTransferObligations(required) as any[]).filter((o) => o.operation === 'rsa-ser' || o.operation === 'ec-ser');

function consumerRole(o: any): { got: string; intended: string } {
  const base = getFixtureResolver(o.mutationId, o.stimulusInstanceId)(o.mutationId, o.stimulusInstanceId, pool) as any;
  const mutated = (getMutationImplementation(o.mutationId) as any).mutate(base, o.stimulusInstanceId);
  const role = serializationRole(o, mutated, pool, base)!;
  const assembled = assembleConsumerInput({
    operation: o.operation, producerFixture: consumerFixtureFor(base, mutated), artifactHex: 'aa',
    boundMaterial: realizeConsumerMaterial(o.operation, o.binding.material, role),
  });
  return { got: (assembled.input as any).requestedRole, intended: mutated?.requestedRole ?? role };
}

test('DV-9: every serialization R_interop consumer imports with the intended role', () => {
  const bad: string[] = [];
  for (const o of transfers) {
    const { got, intended } = consumerRole(o);
    if (got !== intended) bad.push(`${o.mutationId}::${o.stimulusInstanceId} got ${got}, intended ${intended}`);
  }
  assert.equal(transfers.length, 180, 'RSA-ser 114 + EC-ser 66 directed transfers');
  assert.deepEqual(bad, []);
});

test('DV-9: the two role-container classes reach the importer with the FLIPPED role', () => {
  const pick = (id: string) => consumerRole(transfers.find((o) => o.mutationId === id));
  assert.deepEqual(pick('RSA-SER-ROLE-CONTAINER-BYPASS'), { got: 'public', intended: 'public' });   // PKCS#8 requested as public
  assert.deepEqual(pick('EC-ROLE-CONTAINER-MISMATCH'), { got: 'private', intended: 'private' });    // SPKI requested as private
});

test('DV-9: SPKI artifact stimuli are imported as public keys', () => {
  for (const id of ['EC-PUBLIC-OFF-CURVE', 'EC-CURVE-SUBSTITUTION', 'EC-PUBLIC-POINT-ENCODING', 'EC-PUBLIC-DER-MALFORMED',
    'RSA-SER-OID-IMPORT-PROFILE-BYPASS', 'RSA-SER-PARAMETERS-IMPORT-PROFILE-BYPASS', 'RSA-SER-PUBLIC-VALIDITY-BYPASS']) {
    const o = transfers.find((x) => x.mutationId === id);
    assert.ok(o, id);
    assert.equal(consumerRole(o).got, 'public', id);
  }
});

test('DV-9: the material-role fallback refuses rather than defaulting', () => {
  const o = transfers[0];
  assert.throws(() => realizeConsumerMaterial(o.operation, o.binding.material, undefined));
});

test('DV-9 premise: the contract rejects a PKCS#8 container requested as public, so the v8 accept was the defect', () => {
  const id = 'RSA-SER-ROLE-CONTAINER-BYPASS';
  const base = getFixtureResolver(id, 'default')(id, 'default', pool) as any;
  assert.equal(base.requestedRole, 'private');
  assert.throws(() => importRsaSer(base.artifact, 'public' as any));
  assert.doesNotThrow(() => importRsaSer(base.artifact, 'private' as any));
});
/* eslint-enable @typescript-eslint/no-explicit-any */
