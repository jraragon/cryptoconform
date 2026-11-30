// v8 -- DV-1 and DV-2 regression tests (specification v0.4, validation V4).
//
// Expected results are fixed by hand or taken from the frozen ground truth;
// none is computed by the evaluators under test. The regression cases use
// REAL executions from the v7 scored run (paper4-m4-v7-run-001), which are
// exactly the executions the v7 instrument mis-scored.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { classifySdkError, SDK_ERROR_CLASSES } from '../../../harness/phase-c/sdk-error-class.js';
import { projectValidationObservation, ResolveGlueError } from '../../../harness/phase-c/resolve-glue.js';
import { evaluateRelation } from '../../../harness/phase-c/relation-wiring.js';
import { resolveGroundTruth } from '../../../harness/phase-c/ground-truth/resolve.js';

const V7 = JSON.parse(readFileSync(new URL('../../../evidence/cryptoconform-scored-run-v1.json', import.meta.url), 'utf8')).evidenceBundle;
const EXEC = new Map<string, any>(V7.executions.map((e: any) => [e.executionId, e]));

// ---------------------------------------------------------------- DV-1 unit
test('DV-1: bare contract class -> contract-class', () => {
  assert.deepEqual(classifySdkError('invalid_parameter'), { kind: 'contract-class', errorClass: 'invalid_parameter' });
});

test('DV-1: native-CLI SDK format "<class>: <message>" -> contract-class', () => {
  assert.deepEqual(
    classifySdkError('invalid_parameter: key length 24 bytes, portable profile requires exactly 32 (256 bits)'),
    { kind: 'contract-class', errorClass: 'invalid_parameter' },
  );
});

test('DV-1: SdkContractError format with agreeing bracket -> contract-class', () => {
  assert.deepEqual(
    classifySdkError('invalid_key: [invalid_key] sign requires a private key; got role="public" (clauses: pss.key)'),
    { kind: 'contract-class', errorClass: 'invalid_key' },
  );
});

test('DV-1: well-formed class outside the contract (native leak) -> foreign-class, NOT insufficient', () => {
  assert.deepEqual(classifySdkError('DataError'), { kind: 'foreign-class', token: 'DataError' });
  assert.deepEqual(classifySdkError('OperationError: decrypt failed'), { kind: 'foreign-class', token: 'OperationError' });
});

test('DV-1: no detail -> acquisition-error', () => {
  assert.deepEqual(classifySdkError(undefined), { kind: 'acquisition-error' });
  assert.deepEqual(classifySdkError('   '), { kind: 'acquisition-error' });
});

test('DV-1: unparseable prefix or disagreeing bracket -> instrument-error', () => {
  assert.equal(classifySdkError('{"weird": 1}').kind, 'instrument-error');
  assert.equal(classifySdkError('invalid_parameter: [invalid_key] mismatch').kind, 'instrument-error');
});

test('DV-1: the harness class set equals SdkErrorClass in src/contract/errors.ts', () => {
  const src = readFileSync(new URL('../../../src/contract/errors.ts', import.meta.url), 'utf8');
  const union = /export type SdkErrorClass =([\s\S]*?);/.exec(src);
  assert.ok(union, 'SdkErrorClass union not found');
  const members = [...union[1]!.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]).sort();
  assert.deepEqual([...SDK_ERROR_CLASSES].sort(), members);
});

// ---------------------------------------------------------- DV-1 regression
test('DV-1 regression: every v7 R_err failure is conformant once the class is classified', () => {
  const fails = V7.observations.filter((o: any) => o.relation === 'R_err' && o.status === 'fail');
  assert.equal(fails.length, 65, 'v7 recorded 65 failing R_err observations');
  const classes = new Set<string>();
  let withdrawn = 0;
  const withdrawnClasses = new Set<string>();
  for (const o of fails) {
    const e = EXEC.get(o.participants[0]);
    const gt = resolveGroundTruth(o.context.mutationId, o.context.stimulusInstanceId).row;
    // v8 DV-4 (S1.3): R_err withdrawn from the D-050 rows; no v8 obligation exists for them.
    if (gt.errorExpectation?.kind === 'no-error-expected' && gt.errorExpectation.ruleId === 'GT-ERR-D050') {
      withdrawn += 1;
      withdrawnClasses.add(o.context.mutationId);
      continue;
    }
    assert.equal(gt.errorExpectation?.kind, 'error-expected');
    const c = classifySdkError(e.outcome.detail);
    assert.equal(c.kind, 'contract-class', `${o.context.mutationId}: ${e.outcome.detail}`);
    const state = evaluateRelation('R_err', {
      execution: e, rejectionOccurred: e.outcome.kind === 'reject',
      expectedErrorClass: (gt.errorExpectation as any).errorClass,
      observedErrorClass: (c as any).errorClass,
    });
    assert.equal(state, 'conformant', `${o.context.mutationId}::${o.context.stimulusInstanceId}`);
    classes.add(o.context.mutationId);
  }
  console.log(`DV-1 regression: ${fails.length - withdrawn} conformant, ${withdrawn} withdrawn by D-050 (DV-4)`);
  assert.equal(withdrawn, 18, 'the six D-050 rows x 3 backends');
  assert.deepEqual([...withdrawnClasses].sort(), ['GCM-ARTIFACT-C-T-SWAP', 'GCM-ARTIFACT-STRUCTURE-CORRUPTION', 'GCM-AUTHENTICATION-BYPASS']);
  assert.equal(new Set([...classes, ...withdrawnClasses]).size, 18, 'the 18 classes mis-scored by v7');
  assert.equal(classes.size, 15, '47 observations, now conformant');
});

// ------------------------------------------------------------------- DV-2
test('DV-2: verified projection is strict -- only "true"/"false" are accepted', () => {
  const accept = (bytes: unknown) => ({ outcome: { kind: 'accept' }, output: { bytes } });
  assert.deepEqual(projectValidationObservation({ kind: 'verified' }, accept('true')), { kind: 'verified', value: true });
  assert.deepEqual(projectValidationObservation({ kind: 'verified' }, accept('false')), { kind: 'verified', value: false });
  for (const bad of ['TRUE', '1', '', undefined, 'yes']) {
    assert.throws(() => projectValidationObservation({ kind: 'verified' }, accept(bad)), ResolveGlueError);
  }
  assert.deepEqual(projectValidationObservation({ kind: 'verified' }, { outcome: { kind: 'reject' } }), { kind: 'reject' });
  assert.deepEqual(projectValidationObservation({ kind: 'accept' }, accept('whatever')), { kind: 'accept' });
});

test('DV-2 regression: the v7 PSS verification classes are conformant on all three backends', () => {
  for (const [mutationId, expectedValue] of [['PSS-VERIFICATION-FALSE-ACCEPT', false], ['PSS-VERIFICATION-FALSE-REJECT', true]] as const) {
    const obs = V7.observations.filter((o: any) => o.context.mutationId === mutationId && o.relation === 'R_val');
    assert.equal(obs.length, 3);
    for (const o of obs) {
      assert.equal(o.status, 'fail', 'v7 recorded a failure');
      const e = EXEC.get(o.participants[0]);
      const expected = { kind: 'verified', value: expectedValue } as const;
      assert.equal(evaluateRelation('R_val', { expected, execution: e, observed: projectValidationObservation(expected, e) }), 'conformant');
    }
  }
});
