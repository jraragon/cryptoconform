// v8 / DV-8 -- serialization on the Chromium backend through the SDK route.
//
// v7 executed serialization on Chromium through native WebCrypto
// (importKey/exportKey: no SDK admission at all), and on Crypto++ and Bouncy
// Castle through CLIs that link the SDK adapters (Accept_C, C_math). The twelve
// "cross-provider disagreement" cells of v7 therefore compared different
// layers, and were neither provider heterogeneity nor SDK divergence.
//
// What the SDK route is, read from the code rather than assumed:
//
//   Crypto++  ExportRsaSerCryptoPP / ExportEcSerCryptoPP   SDK DER writer, no provider call
//             ImportRsaSerCryptoPP / ImportEcSerCryptoPP   SDK DER walker + Accept_C, no provider call
//   BC        exportRsaSer / exportEcSer                   SDK DER writer, no provider call
//             importRsaSer / importEcSer                   SDK DER walker + Accept_C, no provider call
//
// The symmetric Chromium route is therefore the TypeScript SDK serialization
// itself: exportRsaSer/exportEcSer and importRsaSer/importEcSer
// (src/contract). Adding a WebCrypto importKey after admission would give
// Chromium a provider step that the other two backends do not have -- the
// very heterogeneity DV-8 removes. Native WebCrypto behaviour stays available
// in rsa-ser-chromium-wiring.ts / ec-ser-chromium-wiring.ts as a secondary,
// descriptive measure only; it is no longer dispatched.
//
// Material preservation is decided by serialization-material.ts, the same
// module the native wirings use.

import { exportRsaSer, importRsaSer } from '../../src/contract/rsa-ser.js';
import type { RsaKeyMaterial } from '../../src/contract/rsa-ser.js';
import { exportEcSer, importEcSer } from '../../src/contract/ec-ser.js';
import type { EcKeyMaterial } from '../../src/contract/ec-ser.js';
import { SdkContractError } from '../../src/contract/errors.js';
import { CHROMIUM_WEBCRYPTO } from '../schema/backend-identity.js';
import type { RsaKeyHexMaterial } from './rsa-ser-chromium-wiring.js';
import type { EcKeyHexMaterial } from './ec-ser-chromium-wiring.js';
import { ecMaterialPreserved, rsaMaterialPreserved } from './serialization-material.js';

const int = (hex: string | undefined): bigint => BigInt(`0x${hex === undefined || hex === '' ? '0' : hex}`);
const hex = (v: bigint): string => v.toString(16);
const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

function rsaFromHex(m: RsaKeyHexMaterial): RsaKeyMaterial {
  return m.role === 'public'
    ? { role: 'public', n: int(m.nHex), e: int(m.eHex) }
    : {
        role: 'private', n: int(m.nHex), e: int(m.eHex), d: int(m.dHex), p: int(m.pHex), q: int(m.qHex),
        dP: int(m.dpHex), dQ: int(m.dqHex), qInv: int(m.qiHex),
      };
}

function ecFromHex(m: EcKeyHexMaterial): EcKeyMaterial {
  const q = { x: int(m.xHex), y: int(m.yHex) };
  return m.role === 'public' ? { role: 'public', q } : { role: 'private', d: int(m.dHex), q } as EcKeyMaterial;
}

/** An SDK contract rejection, in the "<class>: <message>" form classifySdkError reads. */
function rejection(err: unknown): { importOk: false; errorClass: string; detail: string } {
  if (err instanceof SdkContractError) {
    return { importOk: false, errorClass: err.errorClass, detail: `${err.errorClass}: ${err.message}` };
  }
  // Not a contract class: an exception escaping the SDK. Recorded verbatim so
  // R_err classifies it (foreign-class or instrument-error), never mapped.
  throw err;
}

export async function rsaSerSdkExportChromium(material: RsaKeyHexMaterial) {
  const artifact = exportRsaSer(rsaFromHex(material));
  return { backend: CHROMIUM_WEBCRYPTO, layer: 'sdk' as const, exportOk: true, artifactHex: toHex(artifact) };
}

export async function rsaSerSdkImportChromium(role: 'public' | 'private', artifactHex: string, expected: RsaKeyHexMaterial) {
  let m: RsaKeyMaterial;
  try {
    m = importRsaSer(Buffer.from(artifactHex, 'hex'), role);
  } catch (err) {
    return { backend: CHROMIUM_WEBCRYPTO, layer: 'sdk' as const, ...rejection(err) };
  }
  const recovered: Record<string, string> = m.role === 'public'
    ? { n: hex(m.n), e: hex(m.e) }
    : { n: hex(m.n), e: hex(m.e), d: hex(m.d), p: hex(m.p), q: hex(m.q), dP: hex(m.dP), dQ: hex(m.dQ), qInv: hex(m.qInv) };
  return {
    backend: CHROMIUM_WEBCRYPTO, layer: 'sdk' as const, importOk: true,
    materialPreserved: rsaMaterialPreserved(role, expected, recovered),
  };
}

export async function ecSerSdkExportChromium(material: EcKeyHexMaterial) {
  const artifact = exportEcSer(ecFromHex(material));
  return { backend: CHROMIUM_WEBCRYPTO, layer: 'sdk' as const, exportOk: true, artifactHex: toHex(artifact) };
}

export async function ecSerSdkImportChromium(role: 'public' | 'private', artifactHex: string, expected?: EcKeyHexMaterial) {
  let r: ReturnType<typeof importEcSer>;
  try {
    r = importEcSer(Buffer.from(artifactHex, 'hex'), role);
  } catch (err) {
    return { backend: CHROMIUM_WEBCRYPTO, layer: 'sdk' as const, ...rejection(err) };
  }
  const m = r.material;
  if (m.q === 'infinity') {
    // Accept_C never admits the point at infinity; reaching here is an SDK fault.
    throw new Error('importEcSer admitted the point at infinity.');
  }
  const recovered = {
    xHex: hex(m.q.x), yHex: hex(m.q.y), ...(m.role === 'private' ? { dHex: hex(m.d) } : {}),
  };
  return {
    backend: CHROMIUM_WEBCRYPTO, layer: 'sdk' as const, importOk: true, normalized: r.normalized,
    recoveredXHex: recovered.xHex, recoveredYHex: recovered.yHex,
    ...(m.role === 'private' ? { recoveredDHex: recovered.dHex } : {}),
    ...(expected === undefined ? {} : { materialPreserved: ecMaterialPreserved(role, expected, recovered) }),
  };
}
