import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { parseArgs } from 'node:util';

const frontend = path.resolve(import.meta.dirname, '..');

// A host that keeps build files available across deployments says so through an adapter.
// Next.js then leaves the deployment ID out of their addresses, so a browser can reuse
// every file that did not change. Next.js drops the setting again for some build tools.
const HOST_ADAPTER = `module.exports = {
  name: 'host-with-shared-build-files',
  modifyConfig: (config) => ({
    ...config,
    supportsImmutableAssets: config.supportsImmutableAssets ?? true,
  }),
};`;

test('the production build keeps file addresses the same across deployments', async (t) => {
  const directory = mkdtempSync(path.join(tmpdir(), 'build-adapter-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const adapter = path.join(directory, 'adapter.cjs');
  writeFileSync(adapter, HOST_ADAPTER);

  // Next.js reads these when its configuration module loads.
  process.env.NEXT_ADAPTER_PATH = adapter;
  process.env.NEXT_DEPLOYMENT_ID = 'dpl_example';
  const require = createRequire(import.meta.url);
  const { parseBundlerArgs } = require('next/dist/lib/bundler');
  const { default: loadConfig } = require('next/dist/server/config');
  const { PHASE_PRODUCTION_BUILD } = require('next/constants');

  const { scripts } = JSON.parse(readFileSync(path.join(frontend, 'package.json'), 'utf8'));
  const [command, subcommand, ...args] = scripts.build.split(' ');
  assert.deepEqual([command, subcommand], ['next', 'build']);
  const { values } = parseArgs({ args, strict: false });

  const config = await loadConfig(PHASE_PRODUCTION_BUILD, frontend, {
    bundler: parseBundlerArgs(values),
  });

  assert.equal(config.deploymentId, 'dpl_example');
  assert.equal(config.supportsImmutableAssets, true);
});
