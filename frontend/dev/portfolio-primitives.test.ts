import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { extname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { getSafeExternalUrl } from '../src/components/report/report-links';

type PortfolioPrimitivesContract = {
  epistemic_surface_contracts: {
    SentrySearch: string[];
  };
  public_fetch_policy: {
    url_cases: Array<{
      url: string;
      allowed_shape: boolean;
    }>;
  };
};

const contract: PortfolioPrimitivesContract = JSON.parse(
  readFileSync(new URL('../../contracts/portfolio-primitives-v1.json', import.meta.url), 'utf8'),
);

function collectSourceFiles(directory: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const fullPath = join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectSourceFiles(fullPath));
    } else if (['.ts', '.tsx', '.js', '.jsx'].includes(extname(entry.name))) {
      files.push(fullPath);
    }
  }
  return files;
}

test('declares and guards every SentrySearch epistemic surface contract', () => {
  const srcRoot = fileURLToPath(new URL('../src', import.meta.url));
  const declaredContracts = new Set<string>();

  for (const filePath of collectSourceFiles(srcRoot)) {
    const source = readFileSync(filePath, 'utf8');
    for (const match of source.matchAll(/data-contract="([^"]+)"/g)) {
      declaredContracts.add(match[1]);
    }
  }

  const reportDetailGuard = readFileSync(
    new URL('./check-report-detail-surface.mjs', import.meta.url),
    'utf8',
  );

  for (const contractId of contract.epistemic_surface_contracts.SentrySearch) {
    assert.ok(
      declaredContracts.has(contractId),
      `Expected frontend/src/ to declare data-contract="${contractId}"`,
    );

    const escaped = contractId.replaceAll('.', '\\.');
    assert.ok(
      reportDetailGuard.includes(`data-contract="${escaped}"`)
        || reportDetailGuard.includes(`data-contract="${contractId}"`),
      `Expected frontend/dev/check-report-detail-surface.mjs to guard data-contract="${contractId}"`,
    );
  }
});

test('getSafeExternalUrl enforces public fetch URL scheme and credential boundaries', () => {
  for (const { url, allowed_shape: allowedShape } of contract.public_fetch_policy.url_cases) {
    const parsed = new URL(url);
    const isHttpScheme = parsed.protocol === 'http:' || parsed.protocol === 'https:';
    const hasCredentials = Boolean(parsed.username || parsed.password);

    if (!isHttpScheme || hasCredentials) {
      assert.equal(getSafeExternalUrl(url), null, `Expected unsafe URL to be rejected: ${url}`);
    } else if (allowedShape) {
      assert.equal(
        getSafeExternalUrl(url),
        parsed.toString(),
        `Expected safe HTTP(S) URL to be accepted: ${url}`,
      );
    }
  }

  assert.equal(getSafeExternalUrl('https://user@example.com/feed.xml'), null);
  assert.equal(getSafeExternalUrl('https://:pass@example.com/feed.xml'), null);
  assert.equal(getSafeExternalUrl('javascript:alert(1)'), null);
  assert.equal(getSafeExternalUrl(undefined), null);
});
