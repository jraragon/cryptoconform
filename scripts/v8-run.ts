// v8 -- the M4 run wrapper, IN the instrument tree.
//
// v7 used an external wrapper (m4-scored-run-v7.ts, M4 Execution Record sec. 4)
// that was never part of the frozen artifact. v8 keeps the same steps, here,
// so the run is reproducible from the instrument commit alone:
//
//   1. environment identity  (OS, kernel, Node, Java, BC jar, Chromium,
//                             native CLI hashes) -> environmentDigest
//   2. runScoredExecution    ('validation' for the dry-run, 'scored' for the
//                             run); the serialization layer gate runs first
//   3. scored only           verify the attestation against the block commits
//   4. evidence bundle       merged from the six blocks; assertBundleConsistency;
//                             closure: every Required key committed exactly once
//   5. baselines             KAT + round-trip (harness/baselines), own digest
//   6. persistence           temporary file, then atomic rename; SHA-256 printed
//   7. finally               shared Chromium closed
//
// Usage (from the repository root):
//   npx tsx scripts/v8-run.ts --mode dry-run --run-id paper4-v8-dryrun-001 --out <dir>
//   npx tsx scripts/v8-run.ts --mode scored  --run-id paper4-v8-run-001 \
//        --instrument-sha256 <SHA-256 of the frozen v8 TAR> --out <dir>
//
// No top-level await: the v7 wrapper's first launch failed on exactly that.

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { arch, release } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadFrozenMaterialPool } from '../harness/phase-c/material/load.js';
import { runScoredExecution } from '../harness/orchestration/scored-driver.js';
import { assertCommitsMatchAttestation, verifyScoredAttestation } from '../harness/orchestration/scored-attestation.js';
import { assertBundleConsistency, canonicalize } from '../harness/aggregation/evidence-export.js';
import { closeSharedChromium, getSharedChromiumPage } from '../harness/orchestration/chromium-page.js';
import { runBaselines } from '../harness/baselines/baselines.js';
import { requireBcJar } from '../harness/orchestration/native-cli-env.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

const sha256 = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

function fail(msg: string): never {
  throw new Error(`v8-run: ${msg}`);
}

async function environmentIdentity(): Promise<Record<string, unknown>> {
  const osRelease = existsSync('/etc/os-release')
    ? (readFileSync('/etc/os-release', 'utf8').match(/^PRETTY_NAME="?([^"\n]*)"?/m)?.[1] ?? 'unknown') : 'unknown';
  let java = 'unknown';
  try {
    java = execFileSync('java', ['-version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).split('\n')[0] ?? '';
  } catch (e: any) {
    java = String(e?.stderr ?? '').split('\n').find((l: string) => l.includes('version')) ?? 'unknown';
  }
  const page = await getSharedChromiumPage();
  const chromium = page.context().browser()?.version() ?? 'unknown';
  const buildDir = path.join(ROOT, 'harness/orchestration/native-build');
  const nativeBuild: Record<string, string> = {};
  for (const f of readdirSync(buildDir).sort()) {
    const p = path.join(buildDir, f);
    if (statSync(p).isFile()) nativeBuild[f] = sha256(readFileSync(p));
  }
  const bcClasses = path.join(buildDir, 'bc-classes');
  if (existsSync(bcClasses)) {
    const h = createHash('sha256');
    const walk = (d: string) => {
      for (const f of readdirSync(d).sort()) {
        const p = path.join(d, f);
        if (statSync(p).isDirectory()) walk(p); else h.update(path.relative(bcClasses, p)).update(readFileSync(p));
      }
    };
    walk(bcClasses);
    nativeBuild['bc-classes/'] = h.digest('hex');
  }
  return {
    os: osRelease, kernel: release(), arch: arch(), node: process.version, java,
    bcprovSha256: sha256(readFileSync(requireBcJar())), chromium, nativeBuild,
  };
}

async function run(): Promise<void> {
  const mode = arg('mode');
  const runId = arg('run-id') ?? fail('--run-id is required');
  const outDir = arg('out') ?? fail('--out is required');
  if (mode !== 'dry-run' && mode !== 'scored') fail('--mode must be dry-run or scored');
  const instrumentSha256 = arg('instrument-sha256');
  if (mode === 'scored' && !/^[0-9a-f]{64}$/.test(instrumentSha256 ?? '')) {
    fail('a scored run needs --instrument-sha256 <SHA-256 of the frozen v8 TAR>');
  }
  if (!existsSync(outDir)) fail(`output directory ${outDir} does not exist`);
  const finalPath = path.join(outDir, `${runId}.json`);
  if (existsSync(finalPath)) fail(`${finalPath} already exists; a run is never overwritten`);

  const env = await environmentIdentity();
  const environmentDigest = sha256(canonicalize(env));
  console.log(`environmentDigest ${environmentDigest}`);

  const pool = loadFrozenMaterialPool();
  const t0 = Date.now();
  const r = await runScoredExecution({
    mode: mode === 'scored' ? 'scored' : 'validation',
    pool, runId,
    instrumentCommit: instrumentSha256 ?? 'dry-run',
    environmentDigest,
  });

  const commits = r.blocks.map((b) => b.commit);
  if (mode === 'scored') {
    if (r.attestation === undefined) fail('the scored run returned no attestation');
    verifyScoredAttestation(r.attestation, JSON.stringify(commits));
    assertCommitsMatchAttestation(r.attestation as any, commits as any);
  }

  // Closure: every Required key committed, exactly once.
  if (new Set(r.requiredKeys).size !== r.requiredKeys.length) fail('duplicate Required keys');
  if (new Set(r.committedKeys).size !== r.committedKeys.length) fail('duplicate committed keys');
  if (r.committedKeys.length !== r.requiredKeys.length || r.committedKeys.some((k) => !r.requiredKeys.includes(k))) {
    fail(`committed ${r.committedKeys.length} of ${r.requiredKeys.length} Required keys`);
  }

  const evidenceBundle = {
    bundleVersion: '2.0' as const,
    executions: r.blocks.flatMap((b) => b.result.executions),
    observations: r.blocks.flatMap((b) => b.result.observations),
    instanceResults: r.blocks.flatMap((b) => b.result.instances),
    mutationResults: r.blocks.flatMap((b) => b.result.mutations),
    scientificResults: r.blocks.flatMap((b) => b.result.scientificResults),
    omittedClasses: r.blocks.flatMap((b) => b.result.omittedClasses),
  };
  assertBundleConsistency(evidenceBundle as any);
  if (evidenceBundle.observations.length !== r.requiredKeys.length) {
    fail(`${evidenceBundle.observations.length} observations for ${r.requiredKeys.length} Required obligations`);
  }
  const typedSecs = Math.round((Date.now() - t0) / 1000);

  const t1 = Date.now();
  const baselines = await runBaselines(pool);
  const baselinesDigest = sha256(canonicalize(baselines));

  const envelope = {
    schema: 'paper4-m4-scored-run-v2',
    runKind: mode,
    runId,
    instrumentSha256: instrumentSha256 ?? null,
    environment: env,
    environmentDigest,
    attestation: r.attestation ?? null,
    attestedContent: commits,
    evidenceBundle,
    baselines,
    baselinesDigest,
    executionSummary: {
      blocks: r.blocks.map((b) => ({ blockId: b.blockId, operation: b.operation, obligations: b.obligations, classes: b.classes, commit: b.commit })),
      requiredKeys: r.requiredKeys.length,
      committedKeys: r.committedKeys.length,
      serializationRouted: r.serializationRouted.length,
      baselineRecords: baselines.records.length,
      typedSeconds: typedSecs,
      baselineSeconds: Math.round((Date.now() - t1) / 1000),
    },
  };
  const serialized = JSON.stringify(envelope);
  const tmp = `${finalPath}.tmp`;
  writeFileSync(tmp, serialized);
  renameSync(tmp, finalPath);
  console.log(`${mode} ${runId}: ${r.committedKeys.length}/${r.requiredKeys.length} obligations, ${baselines.records.length} baseline records`);
  console.log(`written ${finalPath}`);
  console.log(`SHA-256 ${sha256(serialized)}`);
}

run()
  .catch((e) => { console.error(e instanceof Error ? e.stack : e); process.exitCode = 1; })
  .finally(() => closeSharedChromium());

/* eslint-enable @typescript-eslint/no-explicit-any */
