// v8 validation suite -- V1, V2, V3 (Specification v0.4, sec. Validation).
//
//   V1  positive controls  a synthetic execution CONFORMING to each Required
//                          obligation's own expectation is scored conformant:
//                          zero divergent, over the whole population.
//   V2  negative controls  one known divergence per expectation type is
//                          always scored divergent.
//   V3  malformed outputs  acquisition or instrument error -- never pass or
//                          fail.
//
// Level: the expectation each obligation carries (ground truth, declared
// input, frozen claim), projected by the instrument's own projections and
// scored by its own evaluators. No provider runs: V4 (regression on real v7
// executions) and V9 (end-to-end dry-run) cover real outputs; RepOK and
// Material over real artifacts are covered by the serialization observer
// tests and recomputed independently by V10.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadFrozenMaterialPool } from '../../../../harness/phase-c/material/load.js';
import { assembleStructuralPlan } from '../../../../harness/phase-c/plan-assembly.js';
import { bindRequiredObligations, type BoundObligation } from '../../../../harness/phase-c/execution-binding.js';
import { resolveGroundTruth } from '../../../../harness/phase-c/ground-truth/resolve.js';
import { evaluateRelation } from '../../../../harness/phase-c/relation-wiring.js';
import { projectValidationObservation } from '../../../../harness/phase-c/resolve-glue.js';
import { classifySdkError } from '../../../../harness/phase-c/sdk-error-class.js';
import { projectInteropExpectation, projectInteropObservation } from '../../../../harness/phase-c/interop-oracle.js';
import { contrastClaim, declaredState } from '../../../../harness/capability/capability-acquisition.js';
import { adaptersFor } from '../../../../harness/orchestration/scored-driver.js';
import { CRYPTOPP, BOUNCY_CASTLE } from '../../../../harness/schema/backend-identity.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

const pool = loadFrozenMaterialPool();
const structural = assembleStructuralPlan(pool);
const required = bindRequiredObligations(structural, pool);
const baseOf = new Map<string, unknown>();
for (const c of structural.classes as any[]) for (const si of c.stimulusInstances) baseOf.set(`${c.mutationId}::${si.stimulusInstanceId}`, si.baseFixture);

let seq = 0;
function ev(p: { status?: string; outcome?: string; detail?: string; bytes?: string; kind?: string; backend?: any; op?: string }): any {
  seq += 1;
  return {
    executionId: `v-${seq}`, operation: p.op ?? 'gcm', context: { scope: 'B' },
    subject: { backend: p.backend ?? CRYPTOPP, direction: 'decrypt', path: 'sdk' },
    input: { kind: 'synthetic' },
    ...(p.bytes === undefined ? {} : { output: { kind: p.kind ?? 'synthetic', bytes: p.bytes } }),
    outcome: { kind: p.outcome ?? 'accept', ...(p.detail === undefined ? {} : { detail: p.detail }) },
    clauseIdsEvaluated: [], executionStatus: p.status ?? 'completed', provenance: { timestampIso: '2026-11-30T00:00:00Z' },
  };
}
const transfer = (producer: any, consumer: any) => ({ artifact: { transferHash: 'h' }, consumedHash: 'h', producerExecution: producer, consumerExecution: consumer });
type Verdict = 'conformant' | 'divergent' | 'insufficient' | 'instrument-error';
const verdict = (f: () => any): Verdict => {
  try {
    const s = f();
    return s === 'conformant' || s === 'divergent' ? s : 'insufficient';
  } catch {
    return 'instrument-error';
  }
};

// ---------------------------------------------------- per-relation scenarios
/** One obligation -> [V1 conformant, V2 divergent, V3 malformed...] verdicts. */
function scenarios(o: BoundObligation): { v1: Verdict; v2: Verdict; v3: Verdict[]; type: string } {
  const gt = resolveGroundTruth(o.mutationId, o.stimulusInstanceId).row;
  switch (o.relation) {
    case 'R_val': {
      const expected = gt.expectedValidation!.decision as any;
      const run = (e: any) => verdict(() => evaluateRelation('R_val', { expected, execution: e, observed: projectValidationObservation(expected, e) }));
      const ok = expected.kind === 'reject' ? ev({ outcome: 'reject' })
        : expected.kind === 'verified' ? ev({ bytes: String(expected.value) }) : ev({});
      const bad = expected.kind === 'reject' ? ev({})
        : expected.kind === 'verified' ? ev({ bytes: String(!expected.value) }) : ev({ outcome: 'reject' });
      const malformed = [ev({ status: 'failed', outcome: 'error' })];
      if (expected.kind === 'verified') malformed.push(ev({ bytes: 'maybe' }));
      return { type: `R_val/${expected.kind}`, v1: run(ok), v2: run(bad), v3: malformed.map(run) };
    }
    case 'R_err': {
      const cls = (gt.errorExpectation as any).errorClass as string;
      const run = (e: any) => verdict(() => {
        const c = e.outcome.kind === 'reject' ? classifySdkError(e.outcome.detail) : undefined;
        if (c?.kind === 'instrument-error') throw new Error(c.reason);
        const observedErrorClass = c?.kind === 'contract-class' ? c.errorClass : c?.kind === 'foreign-class' ? c.token : undefined;
        return evaluateRelation('R_err', {
          execution: e, rejectionOccurred: e.outcome.kind === 'reject', expectedErrorClass: cls,
          ...(observedErrorClass === undefined ? {} : { observedErrorClass }),
        });
      });
      const other = cls === 'invalid_parameter' ? 'invalid_key' : 'invalid_parameter';
      return {
        type: 'R_err/error-class', v1: run(ev({ outcome: 'reject', detail: `${cls}: synthetic` })),
        v2: run(ev({ outcome: 'reject', detail: `${other}: synthetic` })),
        v3: [run(ev({ outcome: 'reject', detail: '' })), run(ev({ outcome: 'reject', detail: '!!garbage' })),
          run(ev({ outcome: 'reject', detail: `${cls}: [${other}]` })), run(ev({ status: 'failed', outcome: 'error' }))],
      };
    }
    case 'R_byte': {
      const run = (l: any, r: any) => verdict(() => evaluateRelation('R_byte', { left: l, right: r, outputKind: 'artifact' }));
      return {
        type: 'R_byte/equality', v1: run(ev({ bytes: 'aa' }), ev({ bytes: 'aa', backend: BOUNCY_CASTLE })),
        v2: run(ev({ bytes: 'aa' }), ev({ bytes: 'ab', backend: BOUNCY_CASTLE })),
        v3: [run(ev({}), ev({ bytes: 'aa', backend: BOUNCY_CASTLE })), run(ev({ bytes: 'aa' }), ev({ bytes: 'aa' }))],
      };
    }
    case 'R_ser': {
      const basis = gt.checksRequired!.basis;
      const run = (e: any, rep?: boolean, mat?: boolean) => verdict(() => evaluateRelation('R_ser', {
        basis, execution: e, ...(rep === undefined ? {} : { repOK: rep }), ...(mat === undefined ? {} : { materialOK: mat }),
      }));
      const repNeeded = basis !== 'material-preservation';
      return {
        type: `R_ser/${basis}`, v1: run(ev({}), true, true), v2: repNeeded ? run(ev({}), false, true) : run(ev({}), true, false),
        v3: [run(ev({ status: 'failed', outcome: 'error' }), true, true), repNeeded ? run(ev({}), undefined, true) : run(ev({}), true, undefined)],
      };
    }
    case 'R_interop': {
      const op = o.operation as any;
      const reject = gt.expectedOutcome?.kind === 'reject';
      const { expected } = projectInteropExpectation(op, reject, baseOf.get(`${o.mutationId}::${o.stimulusInstanceId}`));
      const run = (consumer: any, producer = ev({ bytes: '00' })) => verdict(() => evaluateRelation('R_interop', {
        transfer: transfer(producer, consumer), expectedOutcome: expected, observedOutcome: projectInteropObservation(op, consumer),
      }));
      const e = expected as any;
      const ok = e.kind === 'reject' ? ev({ outcome: 'reject' })
        : e.kind === 'verify' ? ev({ bytes: 'true' })
          : e.kind === 'import-material' ? ev({ bytes: 'preserved', kind: 'import-material-check' })
            : ev({ bytes: e.expected });
      const bad = e.kind === 'reject' ? ev({ bytes: e.kind === 'reject' && op === 'pss' ? 'true' : op.endsWith('-ser') ? 'preserved' : '00', kind: op.endsWith('-ser') ? 'import-material-check' : 'x' })
        : e.kind === 'verify' ? ev({ bytes: 'false' })
          : e.kind === 'import-material' ? ev({ bytes: 'diverged', kind: 'import-material-check' })
            : ev({ bytes: `${e.expected}00` });
      const malformed = [run(ev({})), run(ok, ev({ status: 'failed', outcome: 'error' }))];
      if (op === 'pss') malformed.push(run(ev({ bytes: 'maybe' })));
      return { type: `R_interop/${op}/${e.kind}`, v1: run(ok), v2: run(bad), v3: malformed };
    }
    case 'R_cap': {
      const { claim, declarationEvidenceIds } = (adaptersFor(o, pool) as any).capability;
      const declared = declaredState(claim)!;
      const run = (state: string) => verdict(() => contrastClaim({
        claim, declarationEvidenceIds,
        scored: { executionId: `cap-${seq += 1}`, backend: claim.backend, observed: { kind: 'provider-support', state } as any, probeKind: claim.probeKind },
      }) === 'pass' ? 'conformant' : 'divergent');
      const flip = declared.state === 'supported' ? 'unsupported' : 'supported';
      // A probe acquired as another kind is an acquisition error, never a verdict.
      const wrongKind = verdict(() => contrastClaim({
        claim, declarationEvidenceIds,
        scored: { executionId: `cap-${seq += 1}`, backend: claim.backend, observed: { kind: 'provider-support', state: declared.state } as any, probeKind: 'not-the-claim-kind' as any },
      }));
      return { type: `R_cap/${declared.state}`, v1: run(declared.state), v2: run(flip), v3: [wrongKind] };
    }
    default:
      throw new Error(`unexpected relation ${o.relation}`);
  }
}

const results = required.map((o) => ({ o, ...scenarios(o) }));

test('V1 positive controls: every Required obligation, given a conforming execution, is scored conformant (zero divergent)', () => {
  const bad = results.filter((r) => r.v1 !== 'conformant').map((r) => `${r.o.mutationId}::${r.o.stimulusInstanceId} ${r.o.relation} -> ${r.v1}`);
  assert.deepEqual(bad, []);
  assert.equal(results.length, required.length);
});

test('V2 negative controls: a known divergence is scored divergent, for every expectation type', () => {
  const bad = results.filter((r) => r.v2 !== 'divergent').map((r) => `${r.type} ${r.o.mutationId} -> ${r.v2}`);
  assert.deepEqual(bad, []);
  const types = [...new Set(results.map((r) => r.type))].sort();
  // Every expectation type the population uses is exercised.
  assert.ok(types.length >= 15, types.join(', '));
});

test('V3 malformed outputs: never pass or fail -- insufficient evidence or an instrument error', () => {
  const bad: string[] = [];
  for (const r of results) {
    for (const v of r.v3) if (v === 'conformant' || v === 'divergent') bad.push(`${r.type} ${r.o.mutationId} -> ${v}`);
  }
  assert.deepEqual(bad, []);
});

test('V1-V3 report: expectation types covered', () => {
  const byType = new Map<string, number>();
  for (const r of results) byType.set(r.type, (byType.get(r.type) ?? 0) + 1);
  console.log([...byType].sort().map(([t, n]) => `${t}: ${n}`).join('\n'));
});

/* eslint-enable @typescript-eslint/no-explicit-any */
