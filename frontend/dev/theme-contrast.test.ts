import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { getReviewStatusClasses } from '../src/lib/report-status';
import { getAnalystDispositionClasses } from '../src/lib/analyst-disposition';

const css = readFileSync(new URL('../src/app/globals.css', import.meta.url), 'utf8');

function hexToRgb(hex: string): [number, number, number] {
  const value = Number.parseInt(hex.slice(1), 16);
  return [(value >> 16) & 255, (value >> 8) & 255, value & 255];
}

function luminance(hex: string): number {
  const channels = hexToRgb(hex).map((channel) => {
    const normalized = channel / 255;
    return normalized <= 0.03928
      ? normalized / 12.92
      : ((normalized + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(first: string, second: string): number {
  const lighter = Math.max(luminance(first), luminance(second));
  const darker = Math.min(luminance(first), luminance(second));
  return (lighter + 0.05) / (darker + 0.05);
}

function lightToken(name: string): string {
  const rootBlock = css.match(/:root\s*\{([\s\S]*?)\n\}/)?.[1] ?? '';
  const value = rootBlock.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`))?.[1];
  assert.ok(value, `Missing ${name} in the light theme`);
  return value;
}

function darkToken(name: string): string {
  const darkBlock = css.match(/\.dark\s*\{([\s\S]*?)\n\}/)?.[1] ?? '';
  const value = darkBlock.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`))?.[1];
  assert.ok(value, `Missing ${name} in the dark theme`);
  return value;
}

test('dark theme uses deep blue-black dusk canvas with near-white primary ink', () => {
  const [r, , b] = hexToRgb(darkToken('--surface-0'));
  assert.ok(b > r, 'Expected dark canvas to carry a blue-black dusk hue');
  assert.ok(luminance(darkToken('--surface-0')) < 0.02, 'Expected deep dark canvas luminance');
  assert.ok(contrastRatio(darkToken('--text-primary'), darkToken('--surface-0')) >= 12);
  assert.ok(contrastRatio(darkToken('--text-primary'), darkToken('--surface-1')) >= 10);
  assert.ok(contrastRatio(darkToken('--text-secondary'), darkToken('--surface-0')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--text-secondary'), darkToken('--surface-1')) >= 4.5);
});

test('light theme primary and secondary ink meet WCAG AA contrast on canvas and paper surfaces', () => {
  assert.ok(contrastRatio(lightToken('--text-primary'), lightToken('--surface-0')) >= 12);
  assert.ok(contrastRatio(lightToken('--text-primary'), lightToken('--surface-1')) >= 12);
  assert.ok(contrastRatio(lightToken('--text-secondary'), lightToken('--surface-0')) >= 4.5);
  assert.ok(contrastRatio(lightToken('--text-secondary'), lightToken('--surface-1')) >= 4.5);
});

test('warm lookout accent and text selection tokens meet WCAG AA contrast in both themes', () => {
  assert.ok(contrastRatio(lightToken('--accent-warm'), lightToken('--surface-0')) >= 4.5);
  assert.ok(contrastRatio(lightToken('--accent-warm'), lightToken('--surface-1')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--accent-warm'), darkToken('--surface-0')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--accent-warm'), darkToken('--surface-1')) >= 4.5);

  assert.ok(contrastRatio(lightToken('--selection-ink'), lightToken('--selection-bg')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--selection-ink'), darkToken('--selection-bg')) >= 4.5);
});

test('field borders meet 3:1 against surfaces and lookout sky, and placeholders meet 4.5:1 in both themes', () => {
  const lightSky = css.match(/\.auth-scene,\s*\n\.landing-hero\s*\{[\s\S]*?--sky:\s*(#[0-9a-fA-F]{6})/)?.[1];
  const darkSky = css.match(/\.dark \.auth-scene,\s*\n\.dark \.landing-hero\s*\{[\s\S]*?--sky:\s*(#[0-9a-fA-F]{6})/)?.[1];
  assert.ok(lightSky, 'Missing light --sky token');
  assert.ok(darkSky, 'Missing dark --sky token');

  for (const bg of [lightToken('--surface-0'), lightToken('--surface-1'), lightSky]) {
    assert.ok(contrastRatio(lightToken('--field-border'), bg) >= 3.0, `Expected light --field-border >= 3:1 on ${bg}`);
  }
  for (const bg of [darkToken('--surface-0'), darkToken('--surface-1'), darkSky]) {
    assert.ok(contrastRatio(darkToken('--field-border'), bg) >= 3.0, `Expected dark --field-border >= 3:1 on ${bg}`);
  }

  assert.ok(contrastRatio(lightToken('--field-placeholder'), lightToken('--surface-0')) >= 4.5);
  assert.ok(contrastRatio(lightToken('--field-placeholder'), lightToken('--surface-1')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--field-placeholder'), darkToken('--surface-0')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--field-placeholder'), darkToken('--surface-1')) >= 4.5);
});

test('dark report status badges (Needs revision and Classification reconciled) meet WCAG AA contrast', () => {
  assert.ok(contrastRatio(darkToken('--color-amber-800'), darkToken('--color-amber-50')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--color-emerald-700'), darkToken('--surface-0')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--color-emerald-700'), darkToken('--surface-1')) >= 4.5);
  assert.ok(contrastRatio(darkToken('--color-emerald-700'), darkToken('--color-emerald-50')) >= 4.5);
});

test('review-attention text meets WCAG AA contrast in the dark theme', () => {
  assert.ok(
    contrastRatio(darkToken('--text-warning'), darkToken('--bg-warning')) >= 4.5,
  );
});

test('review-status warning badge remains legible in the dark theme', () => {
  assert.equal(
    getReviewStatusClasses('needs_attention'),
    'bg-[var(--border-warning)] text-[var(--text-primary)]',
  );
  assert.ok(
    contrastRatio(darkToken('--text-primary'), darkToken('--border-warning')) >= 4.5,
  );
});

test('analyst disposition badges remain legible in the dark theme', () => {
  const cases = [
    ['accepted', '--color-green-800', '--color-green-100'],
    ['needs_revision', '--color-amber-700', '--color-amber-50'],
    ['rejected', '--color-red-800', '--color-red-50'],
    ['unreviewed', '--color-zinc-700', '--color-zinc-100'],
  ] as const;

  for (const [state, foreground, background] of cases) {
    assert.match(getAnalystDispositionClasses(state), /bg-|text-/);
    assert.ok(contrastRatio(darkToken(foreground), darkToken(background)) >= 4.5);
  }
});
