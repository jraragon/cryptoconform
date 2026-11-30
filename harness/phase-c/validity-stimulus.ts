// v8 / DV-7 -- validity classes as import stimuli.
//
// Six classes (RSA PUBLIC-VALIDITY, PRIVATE-DOMAIN, PRIVATE-RELATIONAL; EC
// OFF-CURVE, SCALAR-RANGE, PAIR-MISMATCH) are defined by the Design Freeze as
// ADMISSION AT IMPORT (C_math), but v7 materialized them as key material and
// executed them by export or programmatic construction. The Design Freeze
// (line 1389) asks not to confuse the two surfaces, and the v7 observations
// therefore did not correspond to the phenomenon.
//
// v8 keeps the frozen intervention unchanged -- it still writes the same
// material component -- and adds one declared materialization step after it:
//
//     stimulus = Encode_noValidate(Mutate(material))      -> { artifact }
//
// The encoder is the contract's own canonical DER writer (encodeSpki /
// encodePrivateKeyInfo / encodePkcs8), which performs no admission check, so
// the invalid material reaches the artifact intact. Because the stimulus now
// carries an artifact, every downstream decision (direction, role, binding,
// comparability) reads it as import-side by SHAPE, exactly as for the other
// artifact classes; no class name participates.
//
// Selection is by frozen Gamma_0: a material-shaped serialization class whose
// Gamma_0 names an import-admission validity clause. That clause set is the
// one the executable contract raises as invalid_key / invalid_membership at
// import (asserted against the contract source in the v8 tests).

import { encodePrivateKeyInfo, encodeSpki as encodeRsaSpki } from '../../src/contract/rsa-ser.js';
import type { RsaKeyMaterial } from '../../src/contract/rsa-ser.js';
import { encodePkcs8, encodeSpki as encodeEcSpki } from '../../src/contract/ec-ser.js';
import type { EcKeyMaterial } from '../../src/contract/ec-ser.js';
import type { OperationId } from '../schema/capability.js';

export class ValidityStimulusError extends Error {}

/**
 * The import-admission validity clauses (C_math) of the executable contract:
 * exactly the checkClause sites in src/contract/{rsa,ec}-ser.ts whose error
 * class is invalid_key or invalid_membership.
 */
export const IMPORT_ADMISSION_VALIDITY_CLAUSES: ReadonlySet<string> = new Set([
  'rsa-ser.public-validity',
  'rsa-ser.private-domain',
  'rsa-ser.private-relations',
  'ec-ser.curveMembership',
  'ec-ser.private.scalar',
  'ec-ser.pairConsistency',
]);

const ARTIFACT_SHAPE_TARGETS = new Set(['artifact', 'requestedRole']);

/** RSA-ser Gamma_0 entries are recorded without the operation prefix. */
function qualify(operation: OperationId, clause: string): string {
  return clause.includes('.') ? clause : `${operation}.${clause}`;
}

/**
 * True iff this class is a material-shaped serialization class whose frozen
 * Gamma_0 names an import-admission validity clause.
 */
export function isImportValidityClass(entry: {
  readonly operation: OperationId;
  readonly mechanism: string;
  readonly gamma0: readonly string[];
}, directInterventionTargets: readonly string[]): boolean {
  if (entry.operation !== 'rsa-ser' && entry.operation !== 'ec-ser') return false;
  if (entry.mechanism !== 'artifact-transform') return false;
  if (directInterventionTargets.some((t) => ARTIFACT_SHAPE_TARGETS.has(t))) return false;
  return entry.gamma0.some((c) => IMPORT_ADMISSION_VALIDITY_CLAUSES.has(qualify(entry.operation, c)));
}

/** The import-side stimulus: the container holding the invalid material. */
export interface ValidityImportStimulus {
  readonly artifact: Uint8Array;
}

/**
 * Encodes the (mutated, invalid) material with the contract's own canonical
 * writer. No admission check runs here: that is the point.
 */
export function encodeValidityStimulus(operation: OperationId, material: unknown): ValidityImportStimulus {
  const m = material as { role?: unknown };
  if (m === null || typeof m !== 'object' || (m.role !== 'public' && m.role !== 'private')) {
    throw new ValidityStimulusError(`${operation}: the mutated validity fixture is not key material with a role.`);
  }
  switch (operation) {
    case 'rsa-ser': {
      const r = material as RsaKeyMaterial;
      return { artifact: r.role === 'public' ? encodeRsaSpki(r) : encodePrivateKeyInfo(r) };
    }
    case 'ec-ser': {
      const e = material as EcKeyMaterial;
      return { artifact: e.role === 'public' ? encodeEcSpki(e) : encodePkcs8(e) };
    }
    default:
      throw new ValidityStimulusError(`Operation '${operation}' has no validity import stimulus.`);
  }
}
