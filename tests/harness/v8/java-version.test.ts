import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { javaVersion } from '../../../harness/orchestration/java-version.js';

test('environment record: the Java version is read from stderr, never blank', () => {
  const v = javaVersion();
  assert.notEqual(v, '');
  const present = !spawnSync('java', ['-version']).error;
  if (present) assert.match(v, /version "\d+/);
  else assert.equal(v, 'unknown');
});
