import assert from 'node:assert/strict';
import test from 'node:test';

import {
  defaultReportQuery,
  reportQueryFromSearchParams,
  reportQuerySearchParams,
  toListReportFilters,
  toSearchFilters,
} from '../../src/lib/report-query';

test('a copied queue link preserves reserved characters and separates analyst judgment from gate results', () => {
  const state = {
    ...defaultReportQuery,
    query: 'one + two & three#4',
    reviewState: 'accepted',
    evaluationGate: 'fail' as const,
  };
  const link = reportQuerySearchParams(state, 3);
  assert.equal(link.get('page'), '3');
  const restored = reportQueryFromSearchParams(new URLSearchParams(link.toString()));
  assert.deepEqual(restored, state);
  for (const filters of [toListReportFilters(restored), toSearchFilters(restored)]) {
    assert.deepEqual(filters.evaluation_verdicts, ['fail']);
    assert.deepEqual(filters.analyst_dispositions, ['accepted']);
    assert.equal(filters.review_statuses, undefined);
    assert.equal(filters.requires_action, false);
  }
});

test('unknown queue filters restore the actionable view and a clean link', () => {
  const params = new URLSearchParams(
    'review_state=obsolete&evaluation_gate=unknown&sort_by=missing&sort_order=reverse',
  );
  const state = reportQueryFromSearchParams(params);
  assert.deepEqual(state, defaultReportQuery);
  assert.equal(toListReportFilters(state).requires_action, true);
  assert.equal(reportQuerySearchParams(state).toString(), '');
});
