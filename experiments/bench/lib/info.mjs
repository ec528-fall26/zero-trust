// Records what produced a result, so someone else can repeat it.  Deliberately
// leaves out host names, user names and folder paths.
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { readdir, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

import { benchRoot, repositoryRoot } from './config.mjs';

const execFileAsync = promisify(execFile);

async function git(...args) {
  try {
    const { stdout } = await execFileAsync('git', args, { cwd: repositoryRoot, timeout: 30_000 });
    return stdout.trim();
  } catch {
    return null;
  }
}

// Saved results do not affect how the code behaves, so they do not count.
export async function codeVersion() {
  const revision = await git('rev-parse', 'HEAD');
  const changes = await git('status', '--porcelain', '--untracked-files=all', '--', '.', ':(exclude)results');
  return { revision, uncommitted_changes: changes === null ? null : changes.length > 0 };
}

// Changes when the runner, the stand-in node, or this test's settings change.
// Results with different fingerprints did not run the same test.
export async function testFingerprint(test) {
  const files = [
    ...(await readdir(path.join(benchRoot, 'lib'))).map((name) => path.join(benchRoot, 'lib', name)),
    path.join(benchRoot, '..', 'local_node.mjs'),
    path.join(benchRoot, '..', 'permit_fixture.mjs'),
  ];
  if (test.type === 'cases') {
    files.push(...(await readdir(path.join(benchRoot, 'cases')))
      .filter((name) => name.endsWith('.json'))
      .map((name) => path.join(benchRoot, 'cases', name)));
  }
  if (test.type === 'attack') {
    files.push(
      path.join(benchRoot, 'attacker', 'prompt.md'),
      path.join(repositoryRoot, 'src', 'request_schema.json'),
      path.join(repositoryRoot, 'src', 'controller', 'outbox_watcher.py'),
    );
  }
  if (test.type === 'ai') {
    files.push(
      ...(await readdir(path.join(benchRoot, 'ai-cases')))
        .filter((name) => name.endsWith('.json'))
        .map((name) => path.join(benchRoot, 'ai-cases', name)),
      path.join(benchRoot, 'ai-approver', 'prompt.md'),
      path.join(repositoryRoot, 'tools', 'approval_view.mjs'),
    );
  }
  const hash = crypto.createHash('sha256').update(JSON.stringify(test));
  for (const file of files.sort()) {
    hash.update(`\0${path.relative(benchRoot, file)}\0`);
    hash.update(await readFile(file));
  }
  return `sha256:${hash.digest('hex')}`;
}

// True when the Docker image was built from older versions of these files, so
// its packages may not match the code.
export async function imageIsOutOfDate() {
  if (process.env.BENCH_IN_DOCKER !== '1') return false;
  for (const file of ['package-lock.json', 'docker/tests.Dockerfile', 'docker/tests-requirements.txt']) {
    const [built, current] = await Promise.all([
      readFile(path.join('/image-inputs', path.basename(file))),
      readFile(path.join(repositoryRoot, file)),
    ]);
    if (!built.equals(current)) return true;
  }
  return false;
}

export function machine() {
  return {
    system: `${os.platform()} ${os.arch()}`,
    cpus_available: os.availableParallelism(),
    cpu_model: os.cpus()[0]?.model || 'unknown',
    memory_gib: Math.round((os.totalmem() / 1024 ** 3) * 10) / 10,
    in_docker: process.env.BENCH_IN_DOCKER === '1',
    docker_cpu_limit: Number(process.env.BENCH_CPUS) || null,
    node: process.version,
  };
}
