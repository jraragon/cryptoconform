// v8 / S1.4 -- one material comparison for every serialization import.
//
// v7 compared the recovered material in three different places and three
// different ways: the Crypto++ CLI checked n, e, d, p, q; the Bouncy Castle
// CLI n, e, d, p; Chromium n, e. A private key whose CRT components were lost
// could therefore be "preserved" on one backend and not on another, purely
// because of the comparison. Every import now reports the recovered
// components and this module decides, identically for the three backends:
//
//     RSA public   n, e
//     RSA private  n, e, d, p, q, dP, dQ, qInv
//     EC  public   Q = (x, y)
//     EC  private  d, Q = (x, y)
//
// Values are compared as integers, so leading-zero conventions of each
// backend's hex rendering cannot create or hide a difference.

import type { RsaKeyHexMaterial } from './rsa-ser-chromium-wiring.js';
import type { EcKeyHexMaterial } from './ec-ser-chromium-wiring.js';

export class SerializationMaterialError extends Error {}

const RSA_FIELDS = {
  public: [['n', 'nHex'], ['e', 'eHex']],
  private: [['n', 'nHex'], ['e', 'eHex'], ['d', 'dHex'], ['p', 'pHex'], ['q', 'qHex'],
    ['dP', 'dpHex'], ['dQ', 'dqHex'], ['qInv', 'qiHex']],
} as const;

function asInt(hex: unknown, what: string): bigint {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new SerializationMaterialError(`${what} is not a hexadecimal integer (${String(hex)}).`);
  }
  return BigInt(`0x${hex}`);
}

/** The components that must survive, for this role, and nothing else. */
export function rsaMaterialPreserved(
  role: 'public' | 'private',
  expected: RsaKeyHexMaterial,
  recovered: Readonly<Record<string, unknown>>,
): boolean {
  for (const [rk, ek] of RSA_FIELDS[role]) {
    const e = (expected as unknown as Record<string, unknown>)[ek];
    if (e === undefined) throw new SerializationMaterialError(`Expected RSA ${role} material lacks '${ek}'.`);
    if (asInt(recovered[rk], `recovered RSA '${rk}'`) !== asInt(e, `expected RSA '${ek}'`)) return false;
  }
  return true;
}

export function ecMaterialPreserved(
  role: 'public' | 'private',
  expected: EcKeyHexMaterial,
  recovered: { readonly xHex?: unknown; readonly yHex?: unknown; readonly dHex?: unknown },
): boolean {
  if (asInt(recovered.xHex, 'recovered EC x') !== asInt(expected.xHex, 'expected EC x')) return false;
  if (asInt(recovered.yHex, 'recovered EC y') !== asInt(expected.yHex, 'expected EC y')) return false;
  if (role === 'private') {
    if (expected.dHex === undefined) throw new SerializationMaterialError('Expected EC private material lacks d.');
    if (asInt(recovered.dHex, 'recovered EC d') !== asInt(expected.dHex, 'expected EC d')) return false;
  }
  return true;
}
