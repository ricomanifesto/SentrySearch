import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import tailwindColours from 'tailwindcss/colors';

import { getReviewStatusClasses } from '../src/lib/report-status';
import { collectColourPairs, readComponentSources } from './theme-colour-pairs';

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

test('dark theme primary and secondary ink meet WCAG AA contrast on canvas and paper surfaces', () => {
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
    ['--color-green-800', '--color-green-100'],
    ['--color-amber-700', '--color-amber-50'],
    ['--color-red-800', '--color-red-50'],
    ['--color-zinc-700', '--color-zinc-100'],
  ] as const;

  for (const [foreground, background] of cases) {
    assert.ok(contrastRatio(darkToken(foreground), darkToken(background)) >= 4.5);
  }
});

type Rgba = [number, number, number, number];
type Theme = 'light' | 'dark';

function parseColour(value: string): Rgba {
  if (value.startsWith('#')) {
    const hex = value.length === 4 ? value.replace(/[^#]/g, '$&$&') : value;
    return [...hexToRgb(hex), 1];
  }
  const rgba = value.match(/^rgba\((\d+), (\d+), (\d+), ([\d.]+)\)$/);
  if (rgba) return [Number(rgba[1]), Number(rgba[2]), Number(rgba[3]), Number(rgba[4])];
  const oklch = value.match(/^oklch\(([\d.]+)% ([\d.]+) ([\d.]+)\)$/);
  assert.ok(oklch, `Unreadable colour ${value}`);
  const lightness = Number(oklch[1]) / 100;
  const hue = (Number(oklch[3]) * Math.PI) / 180;
  const a = Number(oklch[2]) * Math.cos(hue);
  const b = Number(oklch[2]) * Math.sin(hue);
  const l = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s = (lightness - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const channels = [
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ].map((channel) => {
    const linear = Math.min(1, Math.max(0, channel));
    return Math.round(255 * (linear <= 0.0031308 ? 12.92 * linear : 1.055 * linear ** (1 / 2.4) - 0.055));
  });
  return [channels[0], channels[1], channels[2], 1];
}

const themeBlocks: Record<Theme, string> = {
  light: css.match(/:root\s*\{([\s\S]*?)\n\}/)?.[1] ?? '',
  dark: css.match(/\.dark\s*\{([\s\S]*?)\n\}/)?.[1] ?? '',
};

function themeColour(name: string, theme: Theme): Rgba {
  const [token, opacity = '100'] = name.split('/');
  for (const block of theme === 'dark' ? [themeBlocks.dark, themeBlocks.light] : [themeBlocks.light]) {
    const value = block.match(new RegExp(`${token}:\\s*([^;]+);`))?.[1];
    if (value) {
      const [red, green, blue, alpha] = parseColour(value);
      return [red, green, blue, (alpha * Number(opacity)) / 100];
    }
  }
  const [, family, shade] = token.match(/^--color-([a-z]+)(?:-(\d+))?$/) ?? [];
  const palette = (tailwindColours as unknown as Record<string, string | Record<string, string>>)[family];
  const value = typeof palette === 'string' ? palette : palette?.[shade];
  assert.ok(value, `Unknown colour ${token}`);
  const [red, green, blue] = parseColour(value);
  return [red, green, blue, Number(opacity) / 100];
}

function flatten(layers: string[], theme: Theme): string {
  // Whatever lies under the listed layers is the page itself.
  const colours = [...layers, '--background'].map((name) => themeColour(name, theme));
  const flat = colours.reduceRight((below, [red, green, blue, alpha]) => [
    ...[red, green, blue].map((channel, index) => channel * alpha + below[index] * (1 - alpha)),
    1,
  ] as Rgba);
  return '#' + flat.slice(0, 3).map((channel) => Math.round(channel).toString(16).padStart(2, '0')).join('');
}

test('colour pairs are derived from shared elements, nesting, states and lookups', () => {
  const source = `
    const tones: Record<string, string> = { ok: 'bg-emerald-100 text-emerald-800', bad: 'bg-red-50 text-red-800' };
    function label(kind: string) { return kind ? 'text-blue-700' : 'text-blue-800'; }
    export function Card({ on, kind }) {
      return (
        <section className={\`p-2 \${on ? 'bg-zinc-950' : 'bg-zinc-100 hover:bg-zinc-200'}\`}>
          <p className={on ? 'text-white' : 'text-zinc-700'}>Title</p>
          <div className="bg-amber-50"><span className={label(kind)}>Note</span></div>
          <span className={tones[kind]}>Tone</span>
          <span aria-hidden="true" className="text-zinc-400">/</span>
          <span className="text-zinc-300" />
        </section>
      );
    }`;
  const found = collectColourPairs(new Map([['card.tsx', source]]))
    .map(({ text, backgrounds }) => `${text} on ${backgrounds.join(' over ')}`.replaceAll('--color-', ''))
    .sort();
  assert.deepEqual(found, [
    'blue-700 on amber-50',
    'blue-800 on amber-50',
    'emerald-800 on emerald-100',
    'red-800 on red-50',
    'white on zinc-950',
    'zinc-700 on zinc-100',
    'zinc-700 on zinc-200',
  ]);
});

const usedPairs = collectColourPairs(readComponentSources(new URL('../src/', import.meta.url)));

for (const theme of ['light', 'dark'] as const) {
  test(`every text and background pair used by the components meets WCAG AA contrast in the ${theme} theme`, () => {
    const failures = usedPairs.flatMap(({ text, backgrounds, where }) => {
      const ratio = contrastRatio(flatten([text, ...backgrounds], theme), flatten(backgrounds, theme));
      return ratio < 4.5 ? [`${text} on ${backgrounds.join(' over ')} is ${ratio.toFixed(2)}:1 at ${where}`] : [];
    });
    assert.ok(usedPairs.length > 0);
    assert.deepEqual(failures, []);
  });
}
