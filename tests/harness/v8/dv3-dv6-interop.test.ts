// v8 -- DV-3 and DV-6 tests (specification v0.4, validation V2, V4, V7).
//
// Expected verdicts are fixed by hand from the audit (Annex A1 of spec v0.3),
// not computed by the evaluator under test.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { projectInteropExpectation, projectInteropObservation, InteropOracleError } from '../../../harness/phase-c/interop-oracle.js';
import { evaluateInterop, InteropExpectationError } from '../../../harness/evaluators/r-interop.js';
import { consumerFixtureFor } from '../../../harness/phase-c/resolve-glue.js';
import { evaluateRelation } from '../../../harness/phase-c/relation-wiring.js';
import { getFixtureResolver } from '../../../harness/phase-c/fixture-index.js';
import { getMutationImplementation } from '../../../harness/phase-c/mutation-index.js';
import { loadFrozenMaterialPool } from '../../../harness/phase-c/material/load.js';

const V7 = JSON.parse(readFileSync(new URL('../../../evidence/cryptoconform-scored-run-v1.json', import.meta.url), 'utf8')).evidenceBundle;
const EXEC = new Map<string, any>(V7.executions.map((e: any) => [e.executionId, e]));
const POOL = loadFrozenMaterialPool();
const base = (m: string, s: string) => getFixtureResolver(m, s)(m, s, POOL as never);
const mutated = (m: string, s: string) => getMutationImplementation(m).mutate(base(m, s) as never, s);

// ------------------------------------------------------------------ DV-3
test('DV-3: the evaluator throws on an unknown expectation kind instead of scoring divergent', () => {
  assert.throws(() => evaluateInterop({
    applicable: true, producerValid: true, producerExecutionStatus: 'completed', consumerExecutionStatus: 'completed',
    sameBaselineOrStimulus: true, expectedOutcome: { kind: 'normal' } as never,
    observedOutcome: { kind: 'recovered-plaintext', value: 'aa' },
  }), InteropExpectationError);
});

test('DV-3: per-family expectation is built from the declared fixture', () => {
  const p = new Uint8Array([1, 2, 3]);
  assert.deepEqual(projectInteropExpectation('gcm', false, { plaintext: p }).expected, { kind: 'authenticated-decrypt', expected: '010203' });
  assert.deepEqual(projectInteropExpectation('oaep', false, { plaintext: p }).expected, { kind: 'recover-bytes', expected: '010203' });
  assert.deepEqual(projectInteropExpectation('pss', false, { message: p }).expected, { kind: 'verify', expected: true });
  assert.deepEqual(projectInteropExpectation('rsa-ser', false, {}).expected, { kind: 'import-material', expected: 'preserved' });
  assert.deepEqual(projectInteropExpectation('gcm', true, { plaintext: p }).expected, { kind: 'reject' });
  assert.throws(() => projectInteropExpectation('gcm', false, {}), InteropOracleError);
});

test('DV-3: observation projection -- missing value is insufficient, malformed value is an instrument error', () => {
  assert.equal(projectInteropObservation('gcm', { outcome: { kind: 'accept' } }), undefined);
  assert.equal(projectInteropObservation('rsa-ser', { outcome: { kind: 'accept' }, output: { kind: 'canonical-serialization', bytes: 'aa' } }), undefined);
  assert.throws(() => projectInteropObservation('pss', { outcome: { kind: 'accept' }, output: { bytes: 'maybe' } }), InteropOracleError);
  assert.throws(() => projectInteropObservation('ec-ser', { outcome: { kind: 'accept' }, output: { kind: 'import-material-check', bytes: '??' } }), InteropOracleError);
  assert.deepEqual(projectInteropObservation('oaep', { outcome: { kind: 'reject', detail: 'decryption_error' } }), { kind: 'rejection', value: null });
});

// Positive and negative controls (V1/V2) on hand-built transfers.
const transfer = { producerExecution: { executionId: 'p', executionStatus: 'completed' }, consumerExecution: { executionId: 'c', executionStatus: 'completed' }, artifact: { transferHash: 'h' }, consumedHash: 'h' };
const verdict = (expected: any, observed: any) => evaluateRelation('R_interop', { transfer, expectedOutcome: expected, observedOutcome: observed });

test('DV-3 controls: matching values are conformant, mismatching values divergent, for every family', () => {
  assert.equal(verdict({ kind: 'authenticated-decrypt', expected: 'aa' }, { kind: 'authenticated-plaintext', value: 'aa' }), 'conformant');
  assert.equal(verdict({ kind: 'authenticated-decrypt', expected: 'aa' }, { kind: 'authenticated-plaintext', value: 'bb' }), 'divergent');
  assert.equal(verdict({ kind: 'recover-bytes', expected: 'aa' }, { kind: 'recovered-plaintext', value: 'aa' }), 'conformant');
  assert.equal(verdict({ kind: 'verify', expected: true }, { kind: 'verification-result', value: false }), 'divergent');
  assert.equal(verdict({ kind: 'import-material', expected: 'preserved' }, { kind: 'imported-key-material', value: 'preserved' }), 'conformant');
  assert.equal(verdict({ kind: 'import-material', expected: 'preserved' }, { kind: 'imported-key-material', value: 'diverged' }), 'divergent');
  assert.equal(verdict({ kind: 'reject' }, { kind: 'rejection', value: null }), 'conformant');
  assert.equal(verdict({ kind: 'authenticated-decrypt', expected: 'aa' }, undefined), 'insufficient-evidence');
});

// ------------------------------------------------------------------ DV-6
test('DV-6: request-side stimuli -> the consumer is assembled from the DECLARED fixture', () => {
  for (const m of ['GCM-PLAINTEXT-NORMALIZATION', 'OAEP-MESSAGE-NORMALIZATION', 'PSS-SIGN-MESSAGE-NORMALIZATION', 'GCM-AAD-IGNORED']) {
    const b = base(m, 'default');
    assert.equal(consumerFixtureFor(b, mutated(m, 'default')), b, m);
  }
});

test('DV-6: artifact-side stimuli -> the consumer keeps the adversarial (mutated) artifact', () => {
  for (const [m, s] of [['GCM-AUTHENTICATION-BYPASS', 'TAG-TAMPER'], ['RSA-SER-CONTAINER-IMPORT-BYPASS', 'default'], ['EC-PRIVATE-PUBKEY-ABSENT', 'default']] as const) {
    const mf = mutated(m, s);
    assert.equal(consumerFixtureFor(base(m, s), mf), mf, m);
  }
});

// ----------------------------------------------------- DV-3/DV-6 regression
// Hand-fixed expectations from the audit: re-evaluating the v7 consumer outputs
// against the caller's DECLARED plaintext (not against a kind mismatch).
const EXPECTED_ON_V7_CONSUMER_OUTPUT: Record<string, 'conformant' | 'divergent'> = {
  'GCM-PLAINTEXT-NORMALIZATION': 'divergent',          // recovered the altered plaintext
  'GCM-CIPHERTEXT-COMPUTATION-DIVERGENCE': 'divergent', // recovered the substituted plaintext (M2 in v7)
  'GCM-AAD-IGNORED': 'conformant',                     // plaintext unchanged; AAD handled in DV-6 run
  'GCM-IV-INTERPRETATION-DIVERGENCE': 'conformant',     // IV travels in the artifact
  'OAEP-MESSAGE-NORMALIZATION': 'divergent',
  'OAEP-CIPHERTEXT-COMPUTATION-DIVERGENCE': 'divergent',
  'OAEP-CIPHERTEXT-LENGTH-DIVERGENCE': 'divergent',
};

test('DV-3 regression: v7 accepted normal-expectation transfers are scored by value, not by kind mismatch', () => {
  let n = 0;
  for (const o of V7.observations) {
    const m = o.context.mutationId;
    if (o.relation !== 'R_interop' || !(m in EXPECTED_ON_V7_CONSUMER_OUTPUT)) continue;
    const consumer = EXEC.get(o.participants[1]);
    if (consumer.outcome.kind !== 'accept') continue;
    const op = consumer.operation;
    const exp = projectInteropExpectation(op, false, base(m, o.context.stimulusInstanceId)).expected;
    const obs = projectInteropObservation(op, consumer);
    assert.equal(verdict(exp, obs), EXPECTED_ON_V7_CONSUMER_OUTPUT[m], `${m} ${consumer.subject.backend.family}`);
    n += 1;
  }
  assert.equal(n, 42, '7 classes x 6 directions');
});
