// v8 -- the two baselines of Specification v0.4 (reviewer 3, comment 1).
//
//   KAT        For the deterministic families (HKDF, AES-GCM with fixed IV,
//              RSA serialization export), each backend executes EXACTLY the
//              stimulus the typed relations execute (same adapters, same
//              SDK-layer intervention), and its output is compared with the
//              known answer for the DECLARED input, computed by node:crypto
//              (OpenSSL) -- an implementation independent of the SDK and of
//              the three providers.
//   ROUND-TRIP The diagonal p -> p of every interoperability stimulus, through
//              the same resolve machinery and oracle as R_interop.
//
// Both are fixed before the run, run on the populations the typed relations
// use (spec v0.4, precision of the scientific direction: equivalent
// populations), and are reported beside the typed relations with no
// hypothesis of superiority. They read no result of the typed run.

import { createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, hkdfSync } from 'node:crypto';
import type { FrozenMaterialPool } from '../phase-c/material/pool.js';
import type { ExecutionEvidence } from '../evidence/execution-evidence.js';
import type { BoundObligation } from '../phase-c/execution-binding.js';
import { assembleStructuralPlan } from '../phase-c/plan-assembly.js';
import { bindObservation, bindRequiredObligations, directedTransferObligations } from '../phase-c/execution-binding.js';
import { getMutationImplementation } from '../phase-c/mutation-index.js';
import { applySdkLayer, makeResolve } from '../phase-c/resolve-glue.js';
import { adaptersFor } from '../orchestration/scored-driver.js';
import { executeBaseline, executeMutation } from '../orchestration/engine.js';
import { sdkLayerOf } from '../mutations/sdk-layer.js';
import { BOUNCY_CASTLE, CHROMIUM_WEBCRYPTO, CRYPTOPP } from '../schema/backend-identity.js';

export class BaselineError extends Error {}

/* eslint-disable @typescript-eslint/no-explicit-any */

export const BASELINE_POLICY_VERSION = 'v8-baselines/1';
const BACKENDS = [CHROMIUM_WEBCRYPTO, CRYPTOPP, BOUNCY_CASTLE];
export const KAT_FAMILIES: readonly string[] = ['hkdf', 'gcm', 'rsa-ser'];

export type BaselineVerdict = 'detects' | 'silent' | 'indeterminate' | 'n/a';

export interface BaselineRecord {
  readonly baseline: 'kat' | 'round-trip';
  readonly mutationId: string;
  readonly stimulusInstanceId: string;
  readonly operation: string;
  readonly backend: string;
  readonly verdict: BaselineVerdict;
  readonly direction?: string;
  readonly reason?: string;
  readonly executionIds: readonly string[];
  /** KAT: the declared input (bytes and integers as hex), for independent recomputation. */
  readonly declared?: unknown;
  /** KAT: the known answer for the declared input, and what the backend returned. */
  readonly reference?: { readonly accepted: boolean; readonly outputHex?: string };
  readonly observed?: { readonly accepted: boolean; readonly outputHex?: string };
  /** Round-trip: the R_interop-shaped observation on the diagonal. */
  readonly observationStatus?: string;
  readonly expectedRef?: string;
}

export interface BaselineRun {
  readonly policyVersion: string;
  readonly records: readonly BaselineRecord[];
  readonly executions: readonly ExecutionEvidence[];
}

// ------------------------------------------------------------ references
const big = (v: unknown): bigint => (typeof v === 'bigint' ? v : BigInt(`0x${Buffer.from(v as Uint8Array).toString('hex')}`));
const b64 = (v: bigint): string => {
  let h = v.toString(16); if (h.length % 2) h = `0${h}`;
  return Buffer.from(h, 'hex').toString('base64url');
};
const hexOf = (b: Uint8Array | Buffer): string => Buffer.from(b).toString('hex');

/**
 * The known answer for the DECLARED input, by node:crypto. Undefined where the
 * family has no deterministic output for that direction (KAT n/a).
 */
export function katReference(
  operation: string, direction: string, declared: any, material: any,
): { accepted: boolean; outputHex?: string } | undefined {
  if (operation === 'hkdf' && direction === 'derive') {
    const req = declared.request ?? declared;
    const hash = String(declared.effectiveHash ?? 'SHA-256').toLowerCase().replace('-', '');
    const okm = hkdfSync(hash, req.ikm, req.salt ?? new Uint8Array(0), req.info ?? new Uint8Array(0), req.length);
    return { accepted: true, outputHex: hexOf(new Uint8Array(okm)) };
  }
  if (operation === 'gcm' && direction === 'encrypt') {
    const c = createCipheriv('aes-256-gcm', declared.key, declared.iv);
    if (declared.aad !== undefined && declared.aad.length > 0) c.setAAD(declared.aad);
    const ct = Buffer.concat([c.update(declared.plaintext), c.final()]);
    return { accepted: true, outputHex: hexOf(Buffer.concat([Buffer.from([0x01]), Buffer.from(declared.iv), ct, c.getAuthTag()])) };
  }
  if (operation === 'gcm' && direction === 'decrypt') {
    // Same rule the class wiring applies: fixture fields first, frozen material fills the rest.
    const key = declared.key ?? material?.key;
    const aad = declared.aad ?? material?.aad;
    const a = Buffer.from(declared.artifact);
    try {
      if (a[0] !== 0x01 || a.length < 29) throw new Error('not a portable artifact');
      const d = createDecipheriv('aes-256-gcm', key, a.subarray(1, 13));
      if (aad !== undefined && aad.length > 0) d.setAAD(aad);
      d.setAuthTag(a.subarray(a.length - 16));
      return { accepted: true, outputHex: hexOf(Buffer.concat([d.update(a.subarray(13, a.length - 16)), d.final()])) };
    } catch {
      return { accepted: false };
    }
  }
  if (operation === 'rsa-ser' && direction === 'export') {
    const m = declared.material ?? declared;
    if (m.role === 'public') {
      const k = createPublicKey({ key: { kty: 'RSA', n: b64(big(m.n)), e: b64(big(m.e)) } as any, format: 'jwk' });
      return { accepted: true, outputHex: hexOf(k.export({ type: 'spki', format: 'der' })) };
    }
    const k = createPrivateKey({
      key: {
        kty: 'RSA', n: b64(big(m.n)), e: b64(big(m.e)), d: b64(big(m.d)), p: b64(big(m.p)), q: b64(big(m.q)),
        dp: b64(big(m.dP)), dq: b64(big(m.dQ)), qi: b64(big(m.qInv)),
      } as any,
      format: 'jwk',
    });
    return { accepted: true, outputHex: hexOf(k.export({ type: 'pkcs8', format: 'der' })) };
  }
  return undefined;
}

/** Bytes and integers as lowercase hex, recursively: a JSON-safe declared input. */
export function jsonSafe(v: unknown): unknown {
  if (v instanceof Uint8Array) return { hex: Buffer.from(v).toString('hex') };
  if (typeof v === 'bigint') return { int: v.toString(16) };
  if (Array.isArray(v)) return v.map(jsonSafe);
  if (v !== null && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, jsonSafe(x)]));
  return v;
}

// ------------------------------------------------------------ context
function makeCtx(o: BoundObligation, baseFixture: unknown, sink: ExecutionEvidence[]): any {
  const mutation = getMutationImplementation(o.mutationId) as any;
  return {
    mutationId: o.mutationId,
    stimulusInstanceId: o.stimulusInstanceId,
    baseFixture,
    mutation,
    getBaseline: () => Promise.reject(new BaselineError('Baselines request no typed-relation baseline.')),
    runMutation: async (adapter: any) => {
      const e = await executeMutation(mutation, o.stimulusInstanceId, baseFixture, adapter);
      sink.push(e); return e;
    },
    runOnInput: async (adapter: any, input: any, label: string) => {
      const e = await executeBaseline('B', `${label}-${o.mutationId}-${o.stimulusInstanceId}`, input, adapter);
      sink.push(e); return e;
    },
    runDeclarationProbe: () => Promise.reject(new BaselineError('Baselines request no declaration probe.')),
  };
}

const famOf = (b: any): string => b.family;

// ------------------------------------------------------------ runner
export async function runBaselines(pool: FrozenMaterialPool): Promise<BaselineRun> {
  const structural = assembleStructuralPlan(pool);
  const required = bindRequiredObligations(structural, pool);
  const baseFixtureOf = new Map<string, unknown>();
  for (const c of structural.classes as any[]) {
    for (const si of c.stimulusInstances) baseFixtureOf.set(`${c.mutationId}::${si.stimulusInstanceId}`, si.baseFixture);
  }
  const records: BaselineRecord[] = [];
  const executions: ExecutionEvidence[] = [];

  // ---- KAT: one execution per (class, stimulus, backend) of a deterministic family
  const katPicks = new Map<string, BoundObligation>();
  for (const o of required) {
    if (!KAT_FAMILIES.includes(o.operation)) continue;
    if (o.binding.kind !== 'single-backend' || o.relation === 'R_cap') continue;
    const k = `${o.mutationId}::${o.stimulusInstanceId}::${famOf((o.scope as any).backend)}`;
    // Prefer R_val (every stimulus has one); any single-backend scope runs the same stimulus.
    if (!katPicks.has(k) || o.relation === 'R_val') katPicks.set(k, o);
  }
  for (const [k, o] of [...katPicks].sort(([a], [b]) => a.localeCompare(b))) {
    const backend = k.split('::')[2]!;
    const base = { baseline: 'kat' as const, mutationId: o.mutationId, stimulusInstanceId: o.stimulusInstanceId, operation: o.operation, backend };
    if (sdkLayerOf(o.mutationId)?.side === 'consumer') {
      records.push({ ...base, verdict: 'n/a', reason: 'consumer-side SDK defect: the KAT observes the producer output', executionIds: [] });
      continue;
    }
    const declared = baseFixtureOf.get(`${o.mutationId}::${o.stimulusInstanceId}`);
    const sink: ExecutionEvidence[] = [];
    const deps = applySdkLayer(o.mutationId, adaptersFor(o, pool) as any);
    const e = await makeCtx(o, declared, sink).runMutation(deps.adapter);
    executions.push(...sink);
    const reference = katReference(o.operation, e.subject.direction, declared, (o.binding as any).material?.value);
    if (reference === undefined) {
      records.push({ ...base, verdict: 'n/a', reason: `no deterministic known answer for ${o.operation}/${e.subject.direction}`, executionIds: [e.executionId] });
      continue;
    }
    const accepted = e.outcome.kind === 'accept';
    const outputHex = typeof e.output?.bytes === 'string' ? e.output.bytes : undefined;
    const differs = accepted !== reference.accepted || (accepted && outputHex !== reference.outputHex);
    records.push({
      ...base, verdict: differs ? 'detects' : 'silent', executionIds: [e.executionId], reference,
      declared: jsonSafe(declared), direction: e.subject.direction,
      observed: { accepted, ...(outputHex === undefined ? {} : { outputHex }) },
    });
  }

  // ---- ROUND-TRIP: the diagonal p -> p of every interoperability stimulus
  const stimuli = new Map<string, BoundObligation>();
  for (const o of directedTransferObligations(required)) {
    const k = `${o.mutationId}::${o.stimulusInstanceId}`;
    if (!stimuli.has(k)) stimuli.set(k, o);
  }
  for (const [k, o] of [...stimuli].sort(([a], [b]) => a.localeCompare(b))) {
    for (const p of BACKENDS) {
      const scope = { kind: 'backend-pair', from: p, to: p } as any;
      const diag: BoundObligation = { ...o, scope, binding: bindObservation({ operation: o.operation, relation: 'R_interop', scope, pool }) };
      const sink: ExecutionEvidence[] = [];
      const deps = adaptersFor(diag, pool) as any;
      const obs = await makeResolve('R_interop', scope, { ...deps, transfer: { ...deps.transfer, purpose: 'round-trip-baseline' } })(
        makeCtx(diag, baseFixtureOf.get(k), sink));
      executions.push(...sink);
      records.push({
        baseline: 'round-trip', mutationId: o.mutationId, stimulusInstanceId: o.stimulusInstanceId,
        operation: o.operation, backend: famOf(p),
        verdict: obs.status === 'fail' ? 'detects' : obs.status === 'pass' ? 'silent' : 'indeterminate',
        executionIds: obs.participants, observationStatus: typeof obs.status === 'string' ? obs.status : JSON.stringify(obs.status),
        ...((obs as any).expectedRef === undefined ? {} : { expectedRef: (obs as any).expectedRef }),
      });
    }
  }
  return { policyVersion: BASELINE_POLICY_VERSION, records, executions };
}

/* eslint-enable @typescript-eslint/no-explicit-any */
