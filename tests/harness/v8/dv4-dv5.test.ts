// v8 S1.3 -- DV-4 (GCM ground-truth rows, D-050) and DV-5 (PSS verify class).
//
// DV-4: GCM-AUTHENTICATION-BYPASS (4 stimuli) and GCM-ARTIFACT-C-T-SWAP
// expected `accept` in R_val while expecting an authentication failure; the
// three backends correctly reject, so v7 scored R_val divergent. R_err is
// withdrawn from the D-050 boundary classes (including
// GCM-ARTIFACT-STRUCTURE-CORRUPTION, which D-050 names explicitly).
//
// DV-5: PSS-VERIFY-MESSAGE-NORMALIZATION was dispatched to the SIGN adapter
// with a public key, so it was never evaluated. Per the Design Freeze (line
// 1216) R_val is N/A and R_interop is the expected relation: the producer
// signs the DECLARED message, the consumer-side intervention alters it before
// verify, Verify_q(M', Sign_p(M)) must not be scored as the declared outcome.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { GROUND_TRUTH_TABLE } from '../../../harness/phase-c/ground-truth/table.js';
import { GROUND_TRUTH_RULES } from '../../../harness/phase-c/ground-truth/types.js';
import { structurallyNonComparableRelations } from '../../../harness/phase-c/structural-comparability.js';
import { loadFrozenMaterialPool } from '../../../harness/phase-c/material/load.js';
import { assembleStructuralPlan } from '../../../harness/phase-c/plan-assembly.js';
import {
  bindRequiredObligations, directedTransferObligations, nonInteropObligations,
} from '../../../harness/phase-c/execution-binding.js';
import { getFixtureResolver } from '../../../harness/phase-c/fixture-index.js';
import { getMutationImplementation } from '../../../harness/phase-c/mutation-index.js';
import { isConsumerSideRequestStimulus } from '../../../harness/phase-c/producer-stimulus-identity.js';
import { declaredProducerInputForConsumerRequest } from '../../../harness/phase-c/artifact-side-producer.js';
import { assembleConsumerInput } from '../../../harness/phase-c/consumer-input.js';
import { consumerFixtureFor } from '../../../harness/phase-c/resolve-glue.js';
import { materializeDispatch } from '../../../harness/orchestration/dispatch-materialization.js';
import { executeBaseline } from '../../../harness/orchestration/engine.js';
import { realizeRsaKeyHex } from '../../../harness/phase-c/wiring-realization.js';
import { closeChromiumForTests } from '../../../harness/orchestration/hkdf-chromium-wiring.js';
import { projectInteropExpectation, projectInteropObservation } from '../../../harness/phase-c/interop-oracle.js';
import { sdkLayerOf } from '../../../harness/mutations/sdk-layer.js';
import { evaluateInterop } from '../../../harness/evaluators/r-interop.js';
import { V8 } from './population.js'; // v8: current population figures, with their history

/* eslint-disable @typescript-eslint/no-explicit-any */

const D050_ROWS = [
  'GCM-AUTHENTICATION-BYPASS::TAG-TAMPER',
  'GCM-AUTHENTICATION-BYPASS::AAD-TAMPER',
  'GCM-AUTHENTICATION-BYPASS::IV-TAMPER',
  'GCM-AUTHENTICATION-BYPASS::CIPHERTEXT-TAMPER',
  'GCM-ARTIFACT-C-T-SWAP::default',
  'GCM-ARTIFACT-STRUCTURE-CORRUPTION::default',
].sort();

const PSS_VERIFY = 'PSS-VERIFY-MESSAGE-NORMALIZATION';

// --- DV-4 ------------------------------------------------------------------

test('DV-4 coherence: no row expects validation accept together with a rejecting outcome', () => {
  const bad: string[] = [];
  for (const [k, r] of GROUND_TRUTH_TABLE) {
    // v8 S1.5: GCM-AAD-IGNORED is a consumer-side SDK class. Its R_val is the
    // PRODUCER's request (valid: accept) and its outcome the CONSUMER's
    // decision on a mismatched AAD (reject): two executions, no contradiction.
    if (sdkLayerOf(k.split('::')[0]!)?.side === 'consumer') continue;
    if (r.expectedValidation?.decision.kind === 'accept' && r.expectedOutcome?.kind === 'reject') bad.push(k);
    if (r.expectedValidation?.decision.kind === 'accept' && r.errorExpectation?.kind === 'error-expected') bad.push(k);
  }
  assert.deepEqual(bad, []);
});

test('DV-4 coherence: every validation reject carries an error class, or is a D-050 row', () => {
  const bad: string[] = [];
  for (const [k, r] of GROUND_TRUTH_TABLE) {
    if (r.expectedValidation?.decision.kind !== 'reject') continue;
    const ee = r.errorExpectation;
    const ok = ee?.kind === 'error-expected' || (ee?.kind === 'no-error-expected' && ee.ruleId === 'GT-ERR-D050');
    if (!ok) bad.push(k);
  }
  assert.deepEqual(bad, []);
});

test('DV-4: GT-ERR-D050 is cited by exactly the six D-050 rows, and is a stated rule', () => {
  const cited = [...GROUND_TRUTH_TABLE]
    .filter(([, r]) => r.errorExpectation?.kind === 'no-error-expected' && r.errorExpectation.ruleId === 'GT-ERR-D050')
    .map(([k]) => k).sort();
  assert.deepEqual(cited, D050_ROWS);
  assert.ok(GROUND_TRUTH_RULES['GT-ERR-D050'].rationale.includes('D-050'));
});

test('DV-4: the five authentication rows expect reject under gcm.authentication', () => {
  for (const k of D050_ROWS.filter((x) => !x.includes('STRUCTURE'))) {
    const r = GROUND_TRUTH_TABLE.get(k)!;
    assert.equal(r.expectedValidation?.decision.kind, 'reject', k);
    assert.deepEqual(r.expectedValidation?.clauseIds, ['gcm.authentication'], k);
    assert.equal(r.expectedOutcome?.kind, 'reject', k);
  }
});

test('DV-4: R_err is structurally non-comparable on the D-050 rows, with the D-050 premise', () => {
  for (const k of D050_ROWS) {
    const [m, s] = k.split('::') as [string, string];
    const v = structurallyNonComparableRelations(m, s).get('R_err');
    assert.equal(v?.value, 'structurally-non-comparable', k);
    assert.match(v?.premise ?? '', /D-050/, k);
  }
});

test('DV-4: GCM-ERROR-MISCLASSIFICATION keeps R_err (the class that owns error classification)', () => {
  const v = structurallyNonComparableRelations('GCM-ERROR-MISCLASSIFICATION', 'default').get('R_err');
  assert.notEqual(v?.premise ?? '', undefined);
  assert.doesNotMatch(v?.premise ?? '', /D-050/);
});

// --- DV-5 ------------------------------------------------------------------

test('DV-5: R_val is N/A (no expected validation) and R_interop is comparable', () => {
  assert.equal(GROUND_TRUTH_TABLE.get(`${PSS_VERIFY}::default`)!.expectedValidation, undefined);
  const nc = structurallyNonComparableRelations(PSS_VERIFY, 'default');
  assert.equal(nc.get('R_val')?.value, 'structurally-non-comparable');
  assert.equal(nc.has('R_interop'), false);
});

test('DV-5: the consumer-side request shape selects exactly PSS-VERIFY-MESSAGE-NORMALIZATION', () => {
  const pool = loadFrozenMaterialPool();
  const plan = assembleStructuralPlan(pool);
  const hits = new Set<string>();
  for (const c of plan.classes as any[]) {
    for (const si of c.stimulusInstances as any[]) {
      try {
        const f0 = getFixtureResolver(c.mutationId, si.stimulusInstanceId)(c.mutationId, si.stimulusInstanceId, pool);
        const impl = getMutationImplementation(c.mutationId) as any;
        const fm = impl.mutate(f0, si.stimulusInstanceId);
        const op = c.operation ?? c.entry?.operation;
        if (op && isConsumerSideRequestStimulus(op, impl.directInterventionTargets, fm)) hits.add(c.mutationId);
      } catch { /* not materialisable: not this shape */ }
    }
  }
  assert.deepEqual([...hits], [PSS_VERIFY]);
});

// --- Obligation population: exactly the intended delta ---------------------

const pool = loadFrozenMaterialPool();
const all = bindRequiredObligations(assembleStructuralPlan(pool), pool);

test('population: required = non-interop + directed transfers (figures in tests/harness/v8/population.ts)', () => {
  assert.equal(all.length, V8.required);
  assert.equal(nonInteropObligations(all).length, V8.nonInterop);
  assert.equal(directedTransferObligations(all).length, V8.interop);
});

test('S1.3 population: no D-050 row has an R_err obligation; PSS-VERIFY has 6 R_interop and no sign-side one', () => {
  const keys = new Set(D050_ROWS);
  assert.equal(all.filter((o) => o.relation === 'R_err' && keys.has(`${o.mutationId}::${o.stimulusInstanceId}`)).length, 0);
  const pv = all.filter((o) => o.mutationId === PSS_VERIFY);
  assert.equal(pv.filter((o) => o.relation === 'R_interop').length, 6);
  assert.equal(pv.filter((o) => (o.binding as any).role === 'sign').length, 0);
});

// --- Real providers: the six directed transfers ----------------------------

after(async () => { await closeChromiumForTests(); });

// Both executions completed on the same declared stimulus; only the value is
// scored, exactly as evaluateRelation does once the transfer record exists.
function score(expectedOutcome: any, observedOutcome: any): string {
  return evaluateInterop({
    applicable: true, producerValid: true, producerExecutionStatus: 'completed',
    consumerExecutionStatus: 'completed', sameBaselineOrStimulus: true, expectedOutcome, observedOutcome,
  } as never);
}

test('DV-5 real execution: declared message verifies on every pair; the mutated message is scored divergent', async () => {
  const transfers = directedTransferObligations(all).filter((o) => o.mutationId === PSS_VERIFY);
  assert.equal(transfers.length, 6);
  const f0 = getFixtureResolver(PSS_VERIFY, 'default')(PSS_VERIFY, 'default', pool);
  const impl = getMutationImplementation(PSS_VERIFY) as any;
  const mutated = impl.mutate(f0, 'default');
  const verdicts: string[] = [];
  for (const o of transfers) {
    const b = o.binding as any;
    const key = realizeRsaKeyHex(b.material);
    const p = { wiring: (materializeDispatch('pss', b.from, b.producerRole).wiring as any)(key) };
    const q = { wiring: (materializeDispatch('pss', b.to, b.consumerRole).wiring as any)(key) };
    const produced = await executeBaseline('B', `p-${b.from.family}-${b.to.family}`,
      declaredProducerInputForConsumerRequest('pss', f0) as never, p.wiring as never);
    const sigHex = (produced.output as any).bytes as string;
    assert.ok(typeof sigHex === 'string' && sigHex.length === 768, `${b.from.family}: 3072-bit signature`);

    // Control: the declared consumer request verifies Sign_p(M).
    const ctrl = assembleConsumerInput({ operation: 'pss', producerFixture: f0, artifactHex: sigHex });
    const ce = await executeBaseline('B', `c-${b.from.family}-${b.to.family}`, ctrl.input as never, q.wiring as never);
    const exp = projectInteropExpectation('pss', false, f0).expected;
    assert.equal(score(exp, projectInteropObservation('pss', ce)), 'conformant',
      `${b.from.family}->${b.to.family} control`);

    // Stimulus: the consumer-side intervention reaches the consumer.
    const stim = assembleConsumerInput({ operation: 'pss', producerFixture: consumerFixtureFor(f0, mutated), artifactHex: sigHex });
    const se = await executeBaseline('B', `s-${b.from.family}-${b.to.family}`, stim.input as never, q.wiring as never);
    verdicts.push(score(exp, projectInteropObservation('pss', se)));
  }
  assert.deepEqual(verdicts, Array(6).fill('divergent'));
});

/* eslint-enable @typescript-eslint/no-explicit-any */
