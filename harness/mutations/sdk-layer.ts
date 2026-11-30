// v8 / S1.5 -- SDK-layer interventions: the ten M2 corrections of Annex C
// (campaign A), Specification v0.4 sec. "Materializaciones M2".
//
// v7 materialized these ten classes as changes to the INPUT: a different
// plaintext, message, n or e handed to every provider. That is a caller
// normalization, not the defect each class names (a ciphertext or signature
// computed wrongly, a length padding omitted, a non-DER / non-SPKI / wrong-OID
// / missing-NULL writer, a decrypt that ignores the AAD). Each class is now
// materialized where Annex C places it, in the SDK layer, around a provider
// that receives the DECLARED request:
//
//   producer  the provider computes on the declared input; the defective SDK
//             layer alters what it returns (output -> output')
//   consumer  the defective SDK layer performs the consumer operation itself
//             (GCM-AAD-IGNORED: AES-CTR, no tag and no AAD check)
//
// The same intervention runs on every backend (campaign A: symmetric). The
// provider's own output is kept in nativeObservation, so every execution
// shows both what the provider computed and what the defective SDK emitted.
//
// Representation tests (tests/harness/v8/s15-m2.test.ts) check each output
// against node:crypto / an independent DER reader, never against this file.

import { createCipheriv } from 'node:crypto';
import type { ExecutionAdapter } from '../orchestration/engine.js';
import { encodeBitStringWholeBytes, encodeInteger, encodeNull, encodeRsaEncryptionOid, encodeSequence, encodeTlv } from '../../src/contract/der.js';
import { loadFrozenMaterialPool } from '../phase-c/material/load.js';
import { bindMaterial } from '../phase-c/execution-binding.js';
import {
  deterministicBytes, emeOaepEncode, emsaPssEncode, i2osp, int, modPow,
} from './rsa-primitives.js';

export class SdkLayerError extends Error {}

/* eslint-disable @typescript-eslint/no-explicit-any */

export type SdkLayerSide = 'producer' | 'consumer';

export interface SdkLayerIntervention {
  readonly mutationId: string;
  readonly side: SdkLayerSide;
  /** Annex C "Nueva materialización", for the record. */
  readonly description: string;
  /** producer: the provider's output (hex) -> the defective SDK's output (hex). */
  readonly transformOutput?: (outputHex: string, fixture: any) => string;
  /** consumer: the defective SDK operation, replacing the consumer call. */
  readonly consume?: (input: any) => { readonly accepted: boolean; readonly outputHex?: string };
  /** Kind of the consumer's output payload, for the evidence record. */
  readonly consumerOutputKind?: string;
}

// ---------------------------------------------------------------- material
let rsaKeyCache: { n: bigint; e: bigint; d: bigint; k: number; bits: number } | undefined;
/** The frozen RSA key the OAEP/PSS providers are bound to (same record). */
export function frozenRsaKey() {
  if (rsaKeyCache === undefined) {
    const m = bindMaterial('oaep', loadFrozenMaterialPool());
    if (m === undefined) throw new SdkLayerError('No frozen RSA material is bound for OAEP.');
    const v = m.value as any;
    const n = int(v.n);
    rsaKeyCache = { n, e: int(v.e), d: int(v.d), k: v.n.length, bits: n.toString(2).length };
  }
  return rsaKeyCache;
}

const hexToBytes = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, 'hex'));
const bytesToHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

// --------------------------------------------------------------------- GCM
const GCM_VERSION = 0x01;
const IV_LEN = 12;
const TAG_LEN = 16;

function gcmSplit(artifactHex: string) {
  const a = hexToBytes(artifactHex);
  if (a[0] !== GCM_VERSION || a.length < 1 + IV_LEN + TAG_LEN) throw new SdkLayerError('Not a portable GCM artifact.');
  return { iv: a.slice(1, 1 + IV_LEN), ct: a.slice(1 + IV_LEN, a.length - TAG_LEN), tag: a.slice(a.length - TAG_LEN) };
}

/** AES-256-GCM, for the defective SDK's own recomputation of a tag. */
function gcmSeal(key: Uint8Array, iv: Uint8Array, aad: Uint8Array | undefined, pt: Uint8Array) {
  const c = createCipheriv('aes-256-gcm', key, iv);
  if (aad !== undefined && aad.length > 0) c.setAAD(aad);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  return { ct: new Uint8Array(ct), tag: new Uint8Array(c.getAuthTag()) };
}

/** GCM's CTR keystream for the payload starts at inc32(J0) = IV || 0x00000002. */
function gcmCtr(key: Uint8Array, iv: Uint8Array, data: Uint8Array): Uint8Array {
  const counter = new Uint8Array([...iv, 0, 0, 0, 2]);
  const c = createCipheriv('aes-256-ctr', key, counter);
  return new Uint8Array(Buffer.concat([c.update(data), c.final()]));
}

const GCM_CIPHERTEXT_COMPUTATION: SdkLayerIntervention = {
  mutationId: 'GCM-CIPHERTEXT-COMPUTATION-DIVERGENCE',
  side: 'producer',
  description: 'Deterministic corruption of one ciphertext block after the provider call, with the tag recomputed over the corrupted ciphertext.',
  transformOutput: (outputHex, f) => {
    const { iv, ct } = gcmSplit(outputHex);
    if (ct.length === 0) throw new SdkLayerError('GCM-CIPHERTEXT-COMPUTATION needs a non-empty ciphertext.');
    // Corrupt byte 0 of the first block. In CTR mode C' = C xor D is the
    // encryption of P xor D under the same keystream, so sealing P xor D
    // yields exactly C' together with the tag over C' (same key, IV, AAD).
    const delta = new Uint8Array(ct.length);
    delta[0] = 0x01;
    const pPrime = gcmCtr(f.key, iv, ct).map((x, i) => x ^ delta[i]!);
    const sealed = gcmSeal(f.key, iv, f.aad, pPrime);
    return bytesToHex(new Uint8Array([GCM_VERSION, ...iv, ...sealed.ct, ...sealed.tag]));
  },
};

const GCM_AAD_IGNORED: SdkLayerIntervention = {
  mutationId: 'GCM-AAD-IGNORED',
  side: 'consumer',
  description: 'Consumer SDK that decrypts without authenticating: AES-CTR over the ciphertext, no tag and no AAD check; the stimulus is a valid artifact with a different declared AAD.',
  consumerOutputKind: 'gcm-plaintext',
  consume: (input) => {
    const art: Uint8Array = input.artifact instanceof Uint8Array ? input.artifact : hexToBytes(String(input.artifactHex));
    const { iv, ct } = gcmSplit(bytesToHex(art));
    return { accepted: true, outputHex: bytesToHex(gcmCtr(input.key, iv, ct)) };
  },
};

// -------------------------------------------------------------------- OAEP
const OAEP_CIPHERTEXT_COMPUTATION: SdkLayerIntervention = {
  mutationId: 'OAEP-CIPHERTEXT-COMPUTATION-DIVERGENCE',
  side: 'producer',
  description: 'One byte of EM altered before RSAEP, reconstructed with the public key: c\' = (EM xor e_1)^e mod n.',
  transformOutput: (outputHex) => {
    const { n, e, d, k } = frozenRsaKey();
    const em = i2osp(modPow(int(hexToBytes(outputHex)), d, n), k);
    em[1] = em[1]! ^ 0x01; // first byte of maskedSeed
    return bytesToHex(i2osp(modPow(int(em), e, n), k));
  },
};

let oaepShortCache: { messageHex: string; hex: string } | undefined;
const OAEP_CIPHERTEXT_LENGTH: SdkLayerIntervention = {
  mutationId: 'OAEP-CIPHERTEXT-LENGTH-DIVERGENCE',
  side: 'producer',
  description: 'I2OSP padding omitted: the SDK encrypts with a deterministic seed sequence until c has a leading 0x00 byte and emits it without that byte (|c| = k-1).',
  transformOutput: (_outputHex, f) => {
    const messageHex = bytesToHex(f.plaintext);
    if (oaepShortCache?.messageHex === messageHex) return oaepShortCache.hex;
    const { n, e, k } = frozenRsaKey();
    for (let i = 0; i < 1 << 16; i++) {
      const c = modPow(int(emeOaepEncode(f.plaintext, k, deterministicBytes('v8-oaep-length', i))), e, n);
      if (c < 1n << BigInt(8 * (k - 1))) {
        oaepShortCache = { messageHex, hex: bytesToHex(i2osp(c, k - 1)) };
        return oaepShortCache.hex;
      }
    }
    throw new SdkLayerError('No OAEP ciphertext with a leading zero byte in 65536 deterministic seeds.');
  },
};

// --------------------------------------------------------------------- PSS
const PSS_SIGNATURE_COMPUTATION: SdkLayerIntervention = {
  mutationId: 'PSS-SIGNATURE-COMPUTATION-DIVERGENCE',
  side: 'producer',
  description: 'One byte of the signature corrupted after the provider call.',
  transformOutput: (outputHex) => {
    const s = hexToBytes(outputHex);
    s[s.length - 1] = s[s.length - 1]! ^ 0x01;
    return bytesToHex(s);
  },
};

let pssShortCache: { messageHex: string; hex: string } | undefined;
const PSS_SIGNATURE_LENGTH: SdkLayerIntervention = {
  mutationId: 'PSS-SIGNATURE-LENGTH-DIVERGENCE',
  side: 'producer',
  description: 'I2OSP padding omitted: the SDK signs the declared message with a deterministic salt sequence until sigma has a leading 0x00 byte and emits it without that byte (|sigma| = k-1).',
  transformOutput: (_outputHex, f) => {
    const messageHex = bytesToHex(f.message);
    if (pssShortCache?.messageHex === messageHex) return pssShortCache.hex;
    const { n, d, k, bits } = frozenRsaKey();
    const sLen: number = f.saltLengthBytes;
    for (let i = 0; i < 1 << 16; i++) {
      const em = emsaPssEncode(f.message, bits, deterministicBytes('v8-pss-length', i, sLen));
      const s = modPow(int(em), d, n);
      if (s < 1n << BigInt(8 * (k - 1))) {
        pssShortCache = { messageHex, hex: bytesToHex(i2osp(s, k - 1)) };
        return pssShortCache.hex;
      }
    }
    throw new SdkLayerError('No PSS signature with a leading zero byte in 65536 deterministic salts.');
  },
};

// ------------------------------------------------------------ RSA writer
/** The public key the export wiring was given, read from the fixture. */
function rsaPublicFrom(fx: any): { n: bigint; e: bigint } {
  // The serialization adapter is handed { artifactRole, material }; the
  // material itself is accepted too.
  const f = fx?.material ?? fx;
  const n = typeof f.n === 'bigint' ? f.n : BigInt(`0x${f.nHex}`);
  const e = typeof f.e === 'bigint' ? f.e : BigInt(`0x${f.eHex}`);
  return { n, e };
}
const rsaPublicKeyDer = (f: any) => { const { n, e } = rsaPublicFrom(f); return encodeSequence([encodeInteger(n), encodeInteger(e)]); };
const PSS_OID = new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]); // 1.2.840.113549.1.1.10

const RSA_DER_EXPORT: SdkLayerIntervention = {
  mutationId: 'RSA-SER-DER-EXPORT-DIVERGENCE',
  side: 'producer',
  description: 'Export post-processed: the outer SEQUENCE length re-encoded in non-minimal long form (valid BER, invalid DER).',
  transformOutput: (outputHex) => {
    const a = hexToBytes(outputHex);
    if (a[0] !== 0x30 || (a[1]! & 0x80) === 0) throw new SdkLayerError('Expected a long-form outer SEQUENCE.');
    const nLen = a[1]! & 0x7f;
    const lenBytes = a.slice(2, 2 + nLen);
    return bytesToHex(new Uint8Array([0x30, 0x80 | (nLen + 1), 0x00, ...lenBytes, ...a.slice(2 + nLen)]));
  },
};

const RSA_CONTAINER_EXPORT: SdkLayerIntervention = {
  mutationId: 'RSA-SER-CONTAINER-EXPORT-DIVERGENCE',
  side: 'producer',
  description: 'The public key exported as RSAPublicKey (PKCS#1) instead of SubjectPublicKeyInfo.',
  transformOutput: (_outputHex, f) => bytesToHex(rsaPublicKeyDer(f)),
};

const RSA_OID_EXPORT: SdkLayerIntervention = {
  mutationId: 'RSA-SER-OID-EXPORT-DIVERGENCE',
  side: 'producer',
  description: 'AlgorithmIdentifier.algorithm written as id-RSASSA-PSS instead of rsaEncryption.',
  transformOutput: (_outputHex, f) => bytesToHex(encodeSequence([
    encodeSequence([PSS_OID, encodeNull()]), encodeBitStringWholeBytes(rsaPublicKeyDer(f)),
  ])),
};

const RSA_PARAMETERS_EXPORT: SdkLayerIntervention = {
  mutationId: 'RSA-SER-PARAMETERS-EXPORT-CANONICALIZATION-DIVERGENCE',
  side: 'producer',
  description: 'The explicit NULL omitted from AlgorithmIdentifier.parameters.',
  transformOutput: (_outputHex, f) => bytesToHex(encodeSequence([
    encodeSequence([encodeRsaEncryptionOid()]), encodeBitStringWholeBytes(rsaPublicKeyDer(f)),
  ])),
};

export const SDK_LAYER_INTERVENTIONS: ReadonlyMap<string, SdkLayerIntervention> = new Map([
  GCM_AAD_IGNORED, GCM_CIPHERTEXT_COMPUTATION,
  OAEP_CIPHERTEXT_COMPUTATION, OAEP_CIPHERTEXT_LENGTH,
  PSS_SIGNATURE_COMPUTATION, PSS_SIGNATURE_LENGTH,
  RSA_DER_EXPORT, RSA_CONTAINER_EXPORT, RSA_OID_EXPORT, RSA_PARAMETERS_EXPORT,
].map((i) => [i.mutationId, i] as const));

export function sdkLayerOf(mutationId: string): SdkLayerIntervention | undefined {
  return SDK_LAYER_INTERVENTIONS.get(mutationId);
}

// ---------------------------------------------------------------- wrappers
/** The provider runs the declared request; the defective SDK alters what it returns. */
export function withProducerIntervention<F, R>(iv: SdkLayerIntervention, adapter: ExecutionAdapter<F, R>): ExecutionAdapter<F, R> {
  if (iv.transformOutput === undefined) throw new SdkLayerError(`${iv.mutationId} has no producer intervention.`);
  return {
    ...adapter,
    toEvidenceFields: (fixture, record) => {
      const fields = adapter.toEvidenceFields(fixture, record);
      const bytes = fields.output?.bytes;
      if (fields.outcome.kind !== 'accept' || typeof bytes !== 'string') return fields;
      return {
        ...fields,
        output: { ...fields.output!, bytes: iv.transformOutput!(bytes, fixture) },
        nativeObservation: {
          ...fields.nativeObservation,
          nativeReturnCode: JSON.stringify({
            sdkLayerIntervention: iv.mutationId,
            providerOutputHex: bytes,
            provider: fields.nativeObservation?.nativeReturnCode ?? null,
          }),
        },
      };
    },
  };
}

/** The defective SDK performs the consumer operation itself. */
export function withConsumerIntervention<F, R>(iv: SdkLayerIntervention, adapter: ExecutionAdapter<F, R>): ExecutionAdapter<F, R> {
  if (iv.consume === undefined) throw new SdkLayerError(`${iv.mutationId} has no consumer intervention.`);
  return {
    operation: adapter.operation,
    backend: adapter.backend,
    execute: async (fixture) => iv.consume!(fixture) as unknown as R,
    toEvidenceFields: (_fixture, record) => {
      const r = record as unknown as { accepted: boolean; outputHex?: string };
      return {
        subject: { backend: adapter.backend, direction: 'decrypt', path: 'sdk' },
        input: { kind: `${adapter.operation}-sdk-layer-consumer` },
        ...(r.outputHex === undefined ? {} : { output: { kind: iv.consumerOutputKind ?? 'output', bytes: r.outputHex } }),
        outcome: r.accepted ? { kind: 'accept' } : { kind: 'reject' },
        clauseIdsEvaluated: [],
        nativeObservation: { nativeReturnCode: JSON.stringify({ sdkLayerIntervention: iv.mutationId, providerCalled: false }) },
        executionStatus: 'completed',
      } as any;
    },
  };
}

/* eslint-enable @typescript-eslint/no-explicit-any */
