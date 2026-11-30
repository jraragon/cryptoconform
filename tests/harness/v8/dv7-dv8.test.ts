// v8 S1.4 -- DV-7 (validity classes as import stimuli), DV-8 (serialization
// through the SDK route on all three backends, layer gate), and the uniform
// full-material comparison.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { MUTATION_REGISTRY } from '../../../harness/registry/mutations.js';
import {
  getMutationImplementation, isValidityImportClass, rawValidityMutation, RAW_MUTATION_INDEX,
} from '../../../harness/phase-c/mutation-index.js';
import { IMPORT_ADMISSION_VALIDITY_CLAUSES } from '../../../harness/phase-c/validity-stimulus.js';
import { getFixtureResolver } from '../../../harness/phase-c/fixture-index.js';
import { loadFrozenMaterialPool } from '../../../harness/phase-c/material/load.js';
import { GROUND_TRUTH_TABLE } from '../../../harness/phase-c/ground-truth/table.js';
import { importRsaSer } from '../../../src/contract/rsa-ser.js';
import { importEcSer } from '../../../src/contract/ec-ser.js';
import { SdkContractError } from '../../../src/contract/errors.js';
import { assembleStructuralPlan } from '../../../harness/phase-c/plan-assembly.js';
import {
  bindMaterial, bindRequiredObligations, directedTransferObligations, nonInteropObligations,
} from '../../../harness/phase-c/execution-binding.js';
import { DISPATCH_TABLE } from '../../../harness/orchestration/dispatch.js';
import { materializeDispatch } from '../../../harness/orchestration/dispatch-materialization.js';
import { BOUNCY_CASTLE, CHROMIUM_WEBCRYPTO, CRYPTOPP } from '../../../harness/schema/backend-identity.js';
import {
  realizeEcSerMaterial, realizeMutatedEcSerMaterial, realizeMutatedRsaSerMaterial, realizeRsaSerMaterial,
} from '../../../harness/phase-c/wiring-realization.js';
import { rsaMaterialPreserved } from '../../../harness/orchestration/serialization-material.js';
import { rsaSerImportChromium } from '../../../harness/orchestration/rsa-ser-chromium-wiring.js';
import { assertSerializationLayerHomogeneity } from '../../../harness/orchestration/serialization-layer-gate.js';
import { V8 } from './population.js';
import { closeChromiumForTests } from '../../../harness/orchestration/hkdf-chromium-wiring.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

after(async () => { await closeChromiumForTests(); });

const pool = loadFrozenMaterialPool();
const BACKENDS = [CHROMIUM_WEBCRYPTO, CRYPTOPP, BOUNCY_CASTLE];

const VALIDITY_PAIRS: [string, string][] = MUTATION_REGISTRY
  .filter((e) => isValidityImportClass(e.mutationId))
  .flatMap((e) => e.stimulusInstances.map((s) => [e.mutationId, s.stimulusInstanceId] as [string, string]));

// ------------------------------------------------------------------- DV-7
test('DV-7: the admission clause set is exactly the contract\'s invalid_key / invalid_membership checks', () => {
  const found = new Set<string>();
  for (const f of ['src/contract/rsa-ser.ts', 'src/contract/ec-ser.ts']) {
    const src = readFileSync(new URL(`../../../${f}`, import.meta.url), 'utf8');
    for (const m of src.matchAll(/checkClause\(\s*'([^']+)',[^;]*?'(invalid_key|invalid_membership)'/gs)) found.add(m[1]!);
  }
  assert.deepEqual([...found].sort(), [...IMPORT_ADMISSION_VALIDITY_CLAUSES].sort());
});

test('DV-7: selection by Gamma_0 gives exactly the six validity classes (10 stimuli)', () => {
  assert.deepEqual([...new Set(VALIDITY_PAIRS.map(([m]) => m))].sort(), [
    'EC-PRIVATE-PAIR-MISMATCH', 'EC-PRIVATE-SCALAR-RANGE', 'EC-PUBLIC-OFF-CURVE',
    'RSA-SER-PRIVATE-DOMAIN-BYPASS', 'RSA-SER-PRIVATE-RELATIONAL-BYPASS', 'RSA-SER-PUBLIC-VALIDITY-BYPASS',
  ]);
  assert.equal(VALIDITY_PAIRS.length, 10);
});

test('DV-7: the frozen intervention is unchanged; only a non-validating encoding follows it', () => {
  for (const [m, s] of VALIDITY_PAIRS) {
    const raw = RAW_MUTATION_INDEX.get(m)!;
    const composed = getMutationImplementation(m);
    assert.notEqual(composed, raw);
    assert.deepEqual(composed.directInterventionTargets, raw.directInterventionTargets);
    const f0 = getFixtureResolver(m, s)(m, s, pool);
    const invalid = raw.mutate(f0 as never, s) as any;
    assert.equal(invalid.artifact, undefined, `${m}: the raw intervention still yields material`);
    assert.ok((composed.mutate(f0 as never, s) as any).artifact instanceof Uint8Array, `${m}: the stimulus is an artifact`);
  }
});

test('DV-7 materialization validity: the contract refuses every stimulus with the pre-registered clause and class', () => {
  for (const [m, s] of VALIDITY_PAIRS) {
    const f0 = getFixtureResolver(m, s)(m, s, pool) as any;
    const art = (getMutationImplementation(m).mutate(f0, s) as any).artifact as Uint8Array;
    const role = (rawValidityMutation(m)(f0, s) as any).role;
    const gt = GROUND_TRUTH_TABLE.get(`${m}::${s}`)!;
    assert.equal(gt.errorExpectation?.kind, 'error-expected');
    let err: unknown;
    try { (m.startsWith('RSA') ? importRsaSer : importEcSer)(art, role); } catch (e) { err = e; }
    assert.ok(err instanceof SdkContractError, `${m}::${s}: contract accepted an invalid artifact`);
    assert.equal((err as SdkContractError).errorClass, (gt.errorExpectation as any).errorClass, `${m}::${s}`);
    assert.deepEqual((err as SdkContractError).clauseIds, [...gt.expectedValidation!.clauseIds].map((c) => (c.includes('.') ? c : `rsa-ser.${c}`)), `${m}::${s}`);
  }
});

test('DV-7: the six classes are executed by IMPORT, never by export', () => {
  const all = bindRequiredObligations(assembleStructuralPlan(pool), pool);
  const mine = nonInteropObligations(all).filter((o) => isValidityImportClass(o.mutationId) && o.relation !== 'R_cap');
  assert.ok(mine.length > 0);
  for (const o of mine) assert.equal((o.binding as any).role, 'import', `${o.mutationId}::${o.relation}`);
});

// --------------------------------------------- real backends, SDK route
test('DV-7 + DV-8 real: every backend\'s SDK import rejects all 10 stimuli with the pre-registered class', async () => {
  const material = bindMaterial;
  for (const [m, s] of VALIDITY_PAIRS) {
    const op = m.startsWith('RSA') ? 'rsa-ser' : 'ec-ser';
    const f0 = getFixtureResolver(m, s)(m, s, pool) as any;
    const hex = Buffer.from((getMutationImplementation(m).mutate(f0, s) as any).artifact).toString('hex');
    const role = (rawValidityMutation(m)(f0, s) as any).role;
    const bound = material(op, pool)!;
    const expected = op === 'rsa-ser' ? realizeRsaSerMaterial(bound, role) : realizeEcSerMaterial(bound, role);
    const cls = (GROUND_TRUTH_TABLE.get(`${m}::${s}`)!.errorExpectation as any).errorClass;
    for (const b of BACKENDS) {
      const r = await (materializeDispatch(op, b, 'import' as never).wiring as any)(role, hex, expected);
      assert.equal(r.layer, 'sdk', `${m}::${s} ${b.family}`);
      assert.equal(r.importOk, false, `${m}::${s} ${b.family}`);
      assert.equal(r.errorClass, cls, `${m}::${s} ${b.family}`);
    }
  }
});

test('DV-7 interop real: each producer\'s SDK export serializes the invalid material; every consumer rejects it', async () => {
  for (const [m, s] of VALIDITY_PAIRS) {
    const op = m.startsWith('RSA') ? 'rsa-ser' : 'ec-ser';
    const f0 = getFixtureResolver(m, s)(m, s, pool) as any;
    const invalid = rawValidityMutation(m)(f0, s) as any;
    const input = op === 'rsa-ser' ? realizeMutatedRsaSerMaterial(invalid) : realizeMutatedEcSerMaterial(invalid);
    const bound = bindMaterial(op, pool)!;
    const expected = op === 'rsa-ser' ? realizeRsaSerMaterial(bound, invalid.role) : realizeEcSerMaterial(bound, invalid.role);
    for (const p of BACKENDS) {
      const out = await (materializeDispatch(op, p, 'export' as never).wiring as any)(input);
      assert.equal(out.exportOk, true, `${m}::${s} producer ${p.family}`);
      for (const q of BACKENDS) {
        if (q === p) continue;
        const r = await (materializeDispatch(op, q, 'import' as never).wiring as any)(invalid.role, out.artifactHex, expected);
        assert.equal(r.importOk, false, `${m}::${s} ${p.family}->${q.family}`);
      }
    }
  }
});

// ------------------------------------------------------------------- DV-8
test('DV-8: no serialization dispatch entry points at a native WebCrypto wiring', () => {
  const ser = DISPATCH_TABLE.filter((e: any) => e.operation === 'rsa-ser' || e.operation === 'ec-ser');
  assert.equal(ser.length, 12);
  for (const e of ser as any[]) {
    assert.ok(!['rsa-ser-chromium-wiring', 'ec-ser-chromium-wiring'].includes(e.module), `${e.symbol}`);
  }
});

test('DV-8: the M3-reopen-v5 Chromium R_err exception is gone -- every serialization R_err scope executes', () => {
  const plan = assembleStructuralPlan(pool);
  for (const c of plan.classes as any[]) {
    if (c.operation !== 'rsa-ser' && c.operation !== 'ec-ser') continue;
    for (const si of c.stimulusInstances) {
      for (const x of si.executability) {
        if (x.relation !== 'R_err') continue;
        assert.notEqual(x.state.kind, 'structurally-not-executable', `${c.mutationId}::${si.stimulusInstanceId}`);
      }
    }
  }
});

test('DV-8 gate: passes on the three backends, for both roles of both operations', async () => {
  const r = await assertSerializationLayerHomogeneity(pool);
  assert.equal(r.checked.length, 12);
});

test('DV-8 gate premise: the native Chromium layer would fail it (provider text, no SDK class)', async () => {
  const [m, s] = ['RSA-SER-PRIVATE-RELATIONAL-BYPASS', 'ed-not-1'];
  const f0 = getFixtureResolver(m, s)(m, s, pool) as any;
  const hex = Buffer.from((getMutationImplementation(m).mutate(f0, s) as any).artifact).toString('hex');
  const r: any = await rsaSerImportChromium('private', hex, realizeRsaSerMaterial(bindMaterial('rsa-ser', pool)!, 'private'));
  assert.equal(r.importOk, false);
  assert.equal(r.errorClass, undefined);
  assert.equal(r.layer, undefined);
});

// ------------------------------------------------- full material comparison
test('S1.4: a private key whose CRT components changed is NOT preserved (v7 BC/Chromium comparisons said it was)', () => {
  const k = realizeRsaSerMaterial(bindMaterial('rsa-ser', pool)!, 'private') as any;
  const rec = {
    n: k.nHex, e: k.eHex, d: k.dHex, p: k.pHex, q: k.qHex, dP: k.dpHex, dQ: k.dqHex, qInv: k.qiHex,
  };
  assert.equal(rsaMaterialPreserved('private', k, rec), true);
  for (const f of ['dP', 'dQ', 'qInv', 'q'] as const) {
    const bad = { ...rec, [f]: (BigInt(`0x${rec[f]}`) + 1n).toString(16) };
    assert.equal(rsaMaterialPreserved('private', k, bad), false, f);
  }
  // Leading zeros are a rendering, not a difference.
  assert.equal(rsaMaterialPreserved('private', k, { ...rec, e: `00${rec.e}` }), true);
});

// -------------------------------------------------------------- population
test('S1.4 population: the figures recorded in population.ts', () => {
  const all = bindRequiredObligations(assembleStructuralPlan(pool), pool);
  assert.equal(all.length, V8.required);
  assert.equal(nonInteropObligations(all).length, V8.nonInterop);
  assert.equal(directedTransferObligations(all).length, V8.interop);
  assert.equal(V8.required, 1004);
});

/* eslint-enable @typescript-eslint/no-explicit-any */
