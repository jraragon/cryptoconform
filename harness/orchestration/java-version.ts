// Java runtime identity for the run's environment record.
//
// `java -version` writes to STDERR, not stdout. Reading stdout recorded an
// empty string in every v8 bundle before S2.4 (the dry-run included); the
// verdicts are unaffected, only the provenance field was blank.
import { spawnSync } from 'node:child_process';

export function javaVersion(): string {
  const r = spawnSync('java', ['-version'], { encoding: 'utf8' });
  if (r.error) return 'unknown';
  const text = `${r.stderr ?? ''}\n${r.stdout ?? ''}`;
  return text.split('\n').map((l) => l.trim()).find((l) => /version/.test(l)) ?? 'unknown';
}
