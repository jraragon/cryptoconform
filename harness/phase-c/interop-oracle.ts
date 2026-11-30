// v8 / DV-3 + DV-6 -- the R_interop oracle, per family, against the DECLARED
// input (Design Freeze v0.6):
//
//   general   Inverse_q(Operation_p(x)) = x                       (sec. 2, l.137)
//   AES-GCM   cross-decrypt with the declared key/AAD recovers the declared
//             plaintext; a tampered AAD must be rejected            (l.365)
//   RSA-OAEP  Dec_q(Enc_p(M, L), L) = M                          (l.571, 729)
//   RSA-PSS   Verify_q(M_declared, Sign_p(M)) = true              (l.925, 1215)
//   RSA/EC    imported material = declared material (D-057 value preservation)
//
// v7 passed {kind:'normal'} and observed {kind:'accepted'|'rejection'}; neither
// kind exists in r-interop.ts, so every normal-expectation observation was
// scored divergent. This module is pure and imports nothing from src/contract
// (the phase-c gate), so the independent re-scorer can mirror it from the spec.

import type { InteropExpectedOutcome, InteropOutcomeProjection } from '../evaluators/r-interop.js';
import type { OperationId } from '../schema/capability.js';

export class InteropOracleError extends Error {}

const hex = (v: unknown, what: string): string => {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex');
  throw new InteropOracleError(`${what}: the declared fixture carries no byte value.`);
};

/**
 * The expectation for one transfer, built from the declared (base) fixture and
 * the frozen reject/normal decision. expectedRef records the reference so the
 * verdict can be re-checked from the bundle alone.
 */
export function projectInteropExpectation(
  operation: OperationId,
  rejectExpected: boolean,
  declaredFixture: unknown,
): { readonly expected: InteropExpectedOutcome; readonly expectedRef: string } {
  if (rejectExpected) return { expected: { kind: 'reject' }, expectedRef: 'reject' };
  const f = declaredFixture as Record<string, unknown> | undefined;
  switch (operation) {
    case 'gcm': {
      const p = hex(f?.['plaintext'], 'gcm');
      return { expected: { kind: 'authenticated-decrypt', expected: p }, expectedRef: `authenticated-decrypt:${p}` };
    }
    case 'oaep': {
      const p = hex(f?.['plaintext'], 'oaep');
      return { expected: { kind: 'recover-bytes', expected: p }, expectedRef: `recover-bytes:${p}` };
    }
    case 'pss':
      return { expected: { kind: 'verify', expected: true }, expectedRef: 'verify:true' };
    case 'rsa-ser':
    case 'ec-ser':
      // The import wiring compares the imported key with the material it is
      // handed, and the glue now hands it the DECLARED material.
      return { expected: { kind: 'import-material', expected: 'preserved' }, expectedRef: 'import-material:declared' };
    default:
      throw new InteropOracleError(`Operation '${operation}' has no interoperability oracle.`);
  }
}

/**
 * What the consumer actually did, in the evaluator's own vocabulary. A missing
 * value yields `undefined` (insufficient evidence), never a divergence; a value
 * of the wrong shape is an instrument error.
 */
export function projectInteropObservation(
  operation: OperationId,
  consumer: { readonly outcome: { readonly kind: string; readonly detail?: string }; readonly output?: { readonly kind?: string; readonly bytes?: unknown } },
): InteropOutcomeProjection | undefined {
  if (consumer.outcome.kind !== 'accept') return { kind: 'rejection', value: null };
  const bytes = consumer.output?.bytes;
  if (bytes === undefined) return undefined;
  switch (operation) {
    case 'gcm':
      return { kind: 'authenticated-plaintext', value: bytes };
    case 'oaep':
      return { kind: 'recovered-plaintext', value: bytes };
    case 'pss':
      if (bytes !== 'true' && bytes !== 'false') {
        throw new InteropOracleError(`PSS verification reported a non-boolean result (${String(bytes)}).`);
      }
      return { kind: 'verification-result', value: bytes === 'true' };
    case 'rsa-ser':
    case 'ec-ser':
      if (consumer.output?.kind !== 'import-material-check') return undefined;
      if (bytes !== 'preserved' && bytes !== 'diverged') {
        throw new InteropOracleError(`Import material check reported '${String(bytes)}'.`);
      }
      return { kind: 'imported-key-material', value: bytes };
    default:
      throw new InteropOracleError(`Operation '${operation}' has no interoperability projection.`);
  }
}
