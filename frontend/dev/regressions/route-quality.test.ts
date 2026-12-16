import assert from 'node:assert/strict';
import test from 'node:test';

import type { RoutePerformance } from '../../src/lib/api-contracts';
import { getRouteQualityPresentation } from '../../src/lib/route-quality';

const labels = {
  primary: 'Primary',
  fallback: 'Fallback',
  legacy_aggregate: 'Legacy',
  unrecorded: 'Unrecorded',
};

const mixed: RoutePerformance = {
  route: 'primary',
  report_count: 2,
  runtime_recorded_count: 0,
  avg_processing_time_ms: null,
  scored_report_count: 1,
  avg_quality_score: 5,
  quality_half_width: null,
  quality_interval: [0, 5],
  distinguishable_from: [],
  evaluated_v2_count: 1,
  pass_rate: 0,
  pass_rate_interval: [0, 1],
};

test('a recorded zero pass rate takes precedence over a perfect legacy score', () => {
  const legacy: RoutePerformance = { ...mixed, route: 'fallback', evaluated_v2_count: 0 };
  const view = getRouteQualityPresentation(mixed, [mixed, legacy], labels);
  assert.equal(view.mode, 'binary');
  assert.equal(view.pointPercent, 0);
  assert.deepEqual(view.intervalPercent, [0, 100]);
  assert.equal(view.indistinguishableNote, null);
});

test('a missing binary result does not turn into a legacy score or a measured zero', () => {
  const incomplete = { ...mixed, pass_rate: null };
  const view = getRouteQualityPresentation(incomplete, [incomplete], labels);
  assert.equal(view.mode, 'unrecorded');
  assert.equal(view.pointPercent, null);
  assert.equal(view.intervalPercent, null);
});
