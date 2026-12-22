import assert from 'node:assert/strict';
import test from 'node:test';
import { performance } from 'node:perf_hooks';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

import {
  authFormReducer,
  canSubmitAuthForm,
  createAuthFormState,
  DEFAULT_CAPTCHA_LOAD_ERROR,
  resolveResetPasswordAccessState,
} from '../src/lib/auth-form-machine';
import {
  createJudgmentFormState,
  deriveJudgmentSubmissionGate,
  judgmentFormReducer,
  resolveReviewBannerState,
} from '../src/lib/review-state-machine';
import {
  createDeleteDialogState,
  deleteDialogReducer,
  resolveReportDetailViewState,
} from '../src/lib/report-detail-machine';
import {
  api,
  DASHBOARD_ANALYTICS_QUERY_KEY,
  mapDashboardAnalyticsToActivities,
  SentrySearchAPI,
} from '../src/lib/api';
import { createClient, resetSupabaseClientCache } from '../src/lib/supabase';
import {
  NARRATIVE_MARKDOWN_COMPONENTS,
  NARRATIVE_REMARK_PLUGINS,
  narrativeMarkdown,
  ReportNarrative,
} from '../src/components/report/report-narrative';
import { ActivityFeed } from '../src/components/activity-feed';
import { splitReportContent } from '../src/lib/report-content';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import type { AnalyticsDashboard, ClaimAttributionEntry } from '../src/lib/api-contracts';

// ---------------------------------------------------------------------------
// 1. Auth Form + Turnstile State Machine
// ---------------------------------------------------------------------------

test('auth form machine starts idle when captcha is required and ready otherwise', () => {
  const withCaptcha = createAuthFormState({ requiresCaptcha: true });
  assert.equal(withCaptcha.status, 'idle');
  assert.equal(withCaptcha.captchaToken, null);
  assert.equal(withCaptcha.captchaResetKey, 0);
  assert.equal(withCaptcha.error, null);
  assert.equal(canSubmitAuthForm(withCaptcha), false);

  const withoutCaptcha = createAuthFormState({ requiresCaptcha: false });
  assert.equal(withoutCaptcha.status, 'ready');
  assert.equal(withoutCaptcha.captchaToken, null);
  assert.equal(canSubmitAuthForm(withoutCaptcha), true);
});

test('auth form machine runs idle -> ready -> submitting -> succeeded with deterministic captcha reset', () => {
  let state = createAuthFormState({ requiresCaptcha: true });

  // Cannot submit without a captcha token
  const ignoredSubmit = authFormReducer(state, { type: 'SUBMIT_START' });
  assert.strictEqual(ignoredSubmit, state);

  state = authFormReducer(state, { type: 'CAPTCHA_CHANGED', token: 'tok-1' });
  assert.equal(state.status, 'ready');
  assert.equal(state.captchaToken, 'tok-1');
  assert.equal(canSubmitAuthForm(state), true);

  state = authFormReducer(state, { type: 'SUBMIT_START' });
  assert.equal(state.status, 'submitting');
  assert.equal(state.error, null);
  assert.equal(canSubmitAuthForm(state), false);

  // Double-submit and captcha mutation are ignored while submitting
  assert.strictEqual(authFormReducer(state, { type: 'SUBMIT_START' }), state);
  assert.strictEqual(
    authFormReducer(state, { type: 'CAPTCHA_CHANGED', token: 'tok-late' }),
    state,
  );

  state = authFormReducer(state, { type: 'SUBMIT_SUCCEEDED' });
  assert.equal(state.status, 'succeeded');
  assert.equal(state.captchaToken, null);
  assert.equal(state.captchaResetKey, 1);
  assert.equal(state.error, null);
  assert.equal(canSubmitAuthForm(state), false);

  // Post-success mutations are ignored
  assert.strictEqual(authFormReducer(state, { type: 'SUBMIT_START' }), state);
  assert.strictEqual(
    authFormReducer(state, { type: 'CAPTCHA_CHANGED', token: 'tok-after' }),
    state,
  );
});

test('auth form machine atomically resets Turnstile token and increments resetKey on submit failure', () => {
  let state = createAuthFormState({ requiresCaptcha: true });
  state = authFormReducer(state, { type: 'CAPTCHA_CHANGED', token: 'tok-1' });
  state = authFormReducer(state, { type: 'SUBMIT_START' });
  state = authFormReducer(state, { type: 'SUBMIT_FAILED', error: 'Invalid credentials' });

  assert.equal(state.status, 'failed');
  assert.equal(state.error, 'Invalid credentials');
  assert.equal(state.captchaToken, null);
  assert.equal(state.captchaResetKey, 1);
  assert.equal(canSubmitAuthForm(state), false);

  // Turnstile auto-re-solves: preserves error message for readability while enabling resubmit
  state = authFormReducer(state, { type: 'CAPTCHA_CHANGED', token: 'tok-2' });
  assert.equal(state.status, 'failed');
  assert.equal(state.error, 'Invalid credentials');
  assert.equal(state.captchaToken, 'tok-2');
  assert.equal(canSubmitAuthForm(state), true);

  // Starting a retry atomically clears stale error
  state = authFormReducer(state, { type: 'SUBMIT_START' });
  assert.equal(state.status, 'submitting');
  assert.equal(state.error, null);
  assert.equal(state.captchaToken, 'tok-2');
});

test('auth form machine preserves captcha token on client-side validation failure and ignores invalid completions', () => {
  let state = createAuthFormState({ requiresCaptcha: true });
  // Cannot complete when not submitting
  assert.strictEqual(authFormReducer(state, { type: 'SUBMIT_SUCCEEDED' }), state);
  assert.strictEqual(authFormReducer(state, { type: 'SUBMIT_FAILED', error: 'bad' }), state);

  state = authFormReducer(state, { type: 'CAPTCHA_CHANGED', token: 'tok-valid' });
  state = authFormReducer(state, { type: 'VALIDATION_FAILED', error: "Those passwords don't match." });
  assert.equal(state.status, 'failed');
  assert.equal(state.error, "Those passwords don't match.");
  assert.equal(state.captchaToken, 'tok-valid');
  assert.equal(state.captchaResetKey, 0);

  state = authFormReducer(state, { type: 'CLEAR_ERROR' });
  assert.equal(state.status, 'ready');
  assert.equal(state.error, null);
  assert.equal(state.captchaToken, 'tok-valid');

  // Token expiry transitions ready -> idle
  state = authFormReducer(state, { type: 'CAPTCHA_CHANGED', token: null });
  assert.equal(state.status, 'idle');
  assert.equal(state.captchaToken, null);
});

test('auth form machine surfaces Turnstile script and widget load failures via CAPTCHA_ERROR', () => {
  let state = createAuthFormState({ requiresCaptcha: true });
  state = authFormReducer(state, { type: 'CAPTCHA_CHANGED', token: 'tok-1' });
  assert.equal(state.status, 'ready');

  const errored = authFormReducer(state, { type: 'CAPTCHA_ERROR' });
  assert.equal(errored.status, 'failed');
  assert.equal(errored.captchaToken, null);
  assert.equal(errored.error, DEFAULT_CAPTCHA_LOAD_ERROR);
  assert.equal(canSubmitAuthForm(errored), false);

  const customErrored = authFormReducer(createAuthFormState({ requiresCaptcha: true }), {
    type: 'CAPTCHA_ERROR',
    error: 'Turnstile blocked by network policy.',
  });
  assert.equal(customErrored.status, 'failed');
  assert.equal(customErrored.error, 'Turnstile blocked by network policy.');

  // Ignored when captcha is not required or when submitting/succeeded
  const noCaptcha = createAuthFormState({ requiresCaptcha: false });
  assert.strictEqual(authFormReducer(noCaptcha, { type: 'CAPTCHA_ERROR' }), noCaptcha);

  const submitting = authFormReducer(state, { type: 'SUBMIT_START' });
  assert.strictEqual(authFormReducer(submitting, { type: 'CAPTCHA_ERROR' }), submitting);

  const succeeded = authFormReducer(submitting, { type: 'SUBMIT_SUCCEEDED' });
  assert.strictEqual(authFormReducer(succeeded, { type: 'CAPTCHA_ERROR' }), succeeded);
});

test('reset-password access state resolver distinguishes checking, unavailable, and ready', () => {
  assert.equal(resolveResetPasswordAccessState(true, false), 'checking');
  assert.equal(resolveResetPasswordAccessState(true, true), 'checking');
  assert.equal(resolveResetPasswordAccessState(false, false), 'unavailable');
  assert.equal(resolveResetPasswordAccessState(false, true), 'ready');
});

// ---------------------------------------------------------------------------
// 2. Review Readiness Banner & Analyst Judgment State Machine
// ---------------------------------------------------------------------------

test('review banner machine resolves every operational readiness variant explicitly', () => {
  const generating = resolveReviewBannerState({ status: 'generating' });
  assert.equal(generating.kind, 'generating');
  assert.equal(generating.isLiveStatus, false);

  const genFailed = resolveReviewBannerState({ status: 'generation_failed' });
  assert.equal(genFailed.kind, 'generation_failed');

  const pending = resolveReviewBannerState({ status: 'evaluation_pending' });
  assert.equal(pending.kind, 'evaluation_pending');
  assert.equal(pending.isLiveStatus, true);

  const evalFailed = resolveReviewBannerState({
    status: 'needs_evaluation',
    retryPending: true,
    retryDisabled: false,
    retryError: true,
  });
  assert.equal(evalFailed.kind, 'evaluation_failed');
  assert.equal(evalFailed.canRetryEvaluation, true);
  assert.equal(evalFailed.retryButtonDisabled, true);
  assert.equal(evalFailed.retryButtonLabel, 'Starting evaluation…');
  assert.equal(evalFailed.showRetryError, true);

  const reviewable = resolveReviewBannerState({ status: 'reviewable' });
  assert.equal(reviewable.kind, 'reviewable');
  assert.equal(reviewable.showAttentionDetails, false);

  const needsAttention = resolveReviewBannerState({ status: 'needs_attention' });
  assert.equal(needsAttention.kind, 'needs_attention');
  assert.equal(needsAttention.showAttentionDetails, true);

  // Accepted only owns readiness when acceptanceEligible is true
  const accepted = resolveReviewBannerState({
    status: 'needs_attention',
    analystDisposition: 'accepted',
    acceptanceEligible: true,
  });
  assert.equal(accepted.kind, 'accepted');
  assert.equal(accepted.label, 'Accepted for reuse');
  assert.equal(accepted.showAttentionDetails, true);

  const staleAccepted = resolveReviewBannerState({
    status: 'needs_attention',
    analystDisposition: 'accepted',
    acceptanceEligible: false,
  });
  assert.equal(staleAccepted.kind, 'needs_attention');
  assert.equal(staleAccepted.label, 'Needs analyst review');

  const needsRevision = resolveReviewBannerState({
    status: 'needs_attention',
    analystDisposition: 'needs_revision',
    acceptanceEligible: false,
  });
  assert.equal(needsRevision.kind, 'needs_revision');
  assert.equal(needsRevision.label, 'Needs revision');

  const rejected = resolveReviewBannerState({
    status: 'reviewable',
    analystDisposition: 'rejected',
    acceptanceEligible: true,
  });
  assert.equal(rejected.kind, 'rejected');
  assert.equal(rejected.label, 'Rejected');
  assert.equal(rejected.showAttentionDetails, false);
});

test('analyst judgment machine enforces eligibility, acceptance admissibility, and conflict-note gates', () => {
  const initial = createJudgmentFormState('');
  assert.deepEqual(initial, { selected: '', note: '' });

  // Ineligible vintage hides controls
  const ineligible = deriveJudgmentSubmissionGate(initial, {
    eligibleForJudgment: false,
    eligibleForAcceptance: false,
    conflictCount: 0,
  });
  assert.equal(ineligible.status, 'ineligible');

  // Unselected cannot submit
  const unselected = deriveJudgmentSubmissionGate(initial, {
    eligibleForJudgment: true,
    eligibleForAcceptance: true,
    conflictCount: 0,
  });
  assert.equal(unselected.status, 'unselected');

  // Blocked acceptance cannot be selected via reducer
  const blockedSelect = judgmentFormReducer(initial, {
    type: 'SELECT_DISPOSITION',
    disposition: 'accepted',
    acceptanceBlocked: true,
  });
  assert.strictEqual(blockedSelect, initial);

  // Historical accepted disposition on an inadmissible vintage stays blocked
  const historicalAccepted = createJudgmentFormState('accepted');
  const blockedGate = deriveJudgmentSubmissionGate(historicalAccepted, {
    eligibleForJudgment: true,
    eligibleForAcceptance: false,
    conflictCount: 2,
  });
  assert.equal(blockedGate.status, 'acceptance_blocked');
  assert.equal(blockedGate.conflictNoteRequired, true);
  assert.equal(blockedGate.acceptanceBlocked, true);

  // Eligible acceptance with conflicts requires a non-whitespace note
  let form = judgmentFormReducer(initial, {
    type: 'SELECT_DISPOSITION',
    disposition: 'accepted',
    acceptanceBlocked: false,
  });
  form = judgmentFormReducer(form, { type: 'SET_NOTE', note: '   ' });
  const noteReqGate = deriveJudgmentSubmissionGate(form, {
    eligibleForJudgment: true,
    eligibleForAcceptance: true,
    conflictCount: 2,
  });
  assert.equal(noteReqGate.status, 'note_required');
  assert.equal(noteReqGate.conflictNoteRequired, true);

  // Providing a note unlocks ready gate
  form = judgmentFormReducer(form, { type: 'SET_NOTE', note: 'Verified dates against primary advisory.' });
  const readyGate = deriveJudgmentSubmissionGate(form, {
    eligibleForJudgment: true,
    eligibleForAcceptance: true,
    conflictCount: 2,
  });
  assert.equal(readyGate.status, 'ready');
  if (readyGate.status === 'ready') {
    assert.equal(readyGate.selected, 'accepted');
    assert.equal(readyGate.note, 'Verified dates against primary advisory.');
  }

  // Submitting state locks the panel
  const submittingGate = deriveJudgmentSubmissionGate(form, {
    eligibleForJudgment: true,
    eligibleForAcceptance: true,
    conflictCount: 2,
    pending: true,
  });
  assert.equal(submittingGate.status, 'submitting');

  // Needs revision works even when acceptance is blocked and note is empty
  const revisionForm = judgmentFormReducer(initial, {
    type: 'SELECT_DISPOSITION',
    disposition: 'needs_revision',
    acceptanceBlocked: true,
  });
  const revisionGate = deriveJudgmentSubmissionGate(revisionForm, {
    eligibleForJudgment: true,
    eligibleForAcceptance: false,
    conflictCount: 3,
  });
  assert.equal(revisionGate.status, 'ready');

  // Matching currentDisposition with empty note yields explicit unchanged gate
  const unchangedGate = deriveJudgmentSubmissionGate(revisionForm, {
    eligibleForJudgment: true,
    eligibleForAcceptance: true,
    conflictCount: 0,
    currentDisposition: 'needs_revision',
  });
  assert.equal(unchangedGate.status, 'unchanged');
  if (unchangedGate.status === 'unchanged') {
    assert.equal(unchangedGate.selected, 'needs_revision');
    assert.equal(unchangedGate.conflictNoteRequired, false);
    assert.equal(unchangedGate.acceptanceBlocked, false);
  }

  // Adding a non-whitespace note or switching disposition unlocks ready
  const withNote = judgmentFormReducer(revisionForm, {
    type: 'SET_NOTE',
    note: 'Added fresh indicator verification note.',
  });
  assert.equal(
    deriveJudgmentSubmissionGate(withNote, {
      eligibleForJudgment: true,
      eligibleForAcceptance: true,
      conflictCount: 0,
      currentDisposition: 'needs_revision',
    }).status,
    'ready',
  );
  const switched = judgmentFormReducer(revisionForm, {
    type: 'SELECT_DISPOSITION',
    disposition: 'rejected',
    acceptanceBlocked: false,
  });
  assert.equal(
    deriveJudgmentSubmissionGate(switched, {
      eligibleForJudgment: true,
      eligibleForAcceptance: true,
      conflictCount: 0,
      currentDisposition: 'needs_revision',
    }).status,
    'ready',
  );
});

// ---------------------------------------------------------------------------
// 3. Report Detail View Machine & Delete Confirmation Machine
// ---------------------------------------------------------------------------

test('report detail view machine resolves loading, unavailable, generating, failed, and completed states', () => {
  assert.equal(
    resolveReportDetailViewState({ isLoading: true, error: null, report: undefined }).kind,
    'loading',
  );
  assert.equal(
    resolveReportDetailViewState({ isLoading: false, error: new Error('boom'), report: undefined }).kind,
    'unavailable',
  );
  assert.equal(
    resolveReportDetailViewState({ isLoading: false, error: null, report: undefined }).kind,
    'unavailable',
  );

  // Transient background poll error keeps the already-loaded report visible with pollError: true
  const cachedWithError = resolveReportDetailViewState({
    isLoading: false,
    error: new Error('boom'),
    report: SAMPLE_REPORT,
  });
  assert.equal(cachedWithError.kind, 'completed');
  if (cachedWithError.kind === 'completed') {
    assert.equal(cachedWithError.pollError, true);
  }

  const generating = resolveReportDetailViewState({
    isLoading: false,
    error: new Error('poll glitch'),
    report: { ...SAMPLE_REPORT, status: 'generating', generation_stage: undefined },
  });
  assert.equal(generating.kind, 'generating');
  if (generating.kind === 'generating') {
    assert.equal(generating.stage, 'queued');
    assert.equal(generating.pollError, true);
  }

  const failed = resolveReportDetailViewState({
    isLoading: false,
    error: null,
    report: { ...SAMPLE_REPORT, status: 'failed' },
  });
  assert.equal(failed.kind, 'failed');
  if (failed.kind === 'failed') {
    assert.equal(failed.pollError, false);
  }

  const completed = resolveReportDetailViewState({
    isLoading: false,
    error: null,
    report: { ...SAMPLE_REPORT, status: 'completed' },
  });
  assert.equal(completed.kind, 'completed');
  if (completed.kind === 'completed') {
    assert.equal(completed.pollError, false);
  }
});

test('delete confirmation dialog machine enforces fixture guards, in-flight lock, and clean error reset', () => {
  let state = createDeleteDialogState();
  assert.equal(state.status, 'closed');

  // Fixture records can never open delete dialog
  assert.strictEqual(deleteDialogReducer(state, { type: 'OPEN', isFixtureRecord: true }), state);
  // Cannot confirm from closed
  assert.strictEqual(deleteDialogReducer(state, { type: 'CONFIRM_START' }), state);

  state = deleteDialogReducer(state, { type: 'OPEN', isFixtureRecord: false });
  assert.equal(state.status, 'confirming');

  state = deleteDialogReducer(state, { type: 'CONFIRM_START' });
  assert.equal(state.status, 'deleting');

  // Cannot close or double-confirm while deleting
  assert.strictEqual(deleteDialogReducer(state, { type: 'CLOSE' }), state);
  assert.strictEqual(deleteDialogReducer(state, { type: 'CONFIRM_START' }), state);

  state = deleteDialogReducer(state, { type: 'CONFIRM_FAILED' });
  assert.equal(state.status, 'failed');

  // Closing and reopening clears stale error
  state = deleteDialogReducer(state, { type: 'CLOSE' });
  assert.equal(state.status, 'closed');
  state = deleteDialogReducer(state, { type: 'OPEN', isFixtureRecord: false });
  assert.equal(state.status, 'confirming');
  assert.equal(state.error, null);

  // Confirm -> succeed closes dialog
  state = deleteDialogReducer(state, { type: 'CONFIRM_START' });
  state = deleteDialogReducer(state, { type: 'CONFIRM_SUCCEEDED' });
  assert.equal(state.status, 'closed');
});

// ---------------------------------------------------------------------------
// 4. Speed Optimizations: Dashboard Deduplication, Singleton Supabase, Memoization
// ---------------------------------------------------------------------------

test('dashboard and ActivityFeed share one getDashboardAnalytics network call via shared query key', async (t) => {
  let fetchCount = 0;
  const dashboardPayload: AnalyticsDashboard = {
    summary: {
      total_reports: 2,
      runs_this_week: 2,
      completed_reports_this_week: 2,
      failed_reports_this_week: 0,
      avg_quality_score: 4.2,
      scored_reports: 2,
      needs_attention_reports: 0,
      unresolved_reports: 1,
    },
    threat_distribution: { loader: 2 },
    quality_distribution: [],
    recent_activity_scan_limited: false,
    recent_activity: [
      {
        id: 'rep-1',
        tool_name: 'Cobalt Strike',
        created_at: '2026-08-14T12:00:00.000Z',
        quality_score: 4.2,
        evaluation_status: 'completed',
        review_status: 'reviewable',
        analyst_disposition: 'accepted',
        eligible_for_judgment: true,
        status: 'completed',
      },
    ],
  };

  t.mock.method(api, 'getDashboardAnalytics', async () => {
    fetchCount += 1;
    await new Promise((resolve) => setTimeout(resolve, 10));
    return dashboardPayload;
  });

  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: 60_000, retry: false } },
  });

  try {
    // Simulate Dashboard + ActivityFeed concurrently subscribing to the shared query key
    const [dashboardResult, activityFeedResult] = await Promise.all([
      client.fetchQuery({
        queryKey: [...DASHBOARD_ANALYTICS_QUERY_KEY],
        queryFn: () => api.getDashboardAnalytics(),
      }),
      client.fetchQuery({
        queryKey: [...DASHBOARD_ANALYTICS_QUERY_KEY],
        queryFn: () => api.getDashboardAnalytics(),
      }).then(mapDashboardAnalyticsToActivities),
    ]);

    assert.equal(fetchCount, 1, 'Expected exactly 1 GET /api/analytics/dashboard request');
    assert.equal(dashboardResult.summary.total_reports, 2);
    assert.equal(activityFeedResult.events.length, 1);
    assert.equal(activityFeedResult.events[0].description, 'Completed Cobalt Strike');

    // Rendering ActivityFeed against the same populated cache reads straight from ['analytics', 'dashboard']
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <ActivityFeed limit={6} compact={true} />
      </QueryClientProvider>,
    );
    assert.match(html, /Completed Cobalt Strike/);
    assert.equal(fetchCount, 1);
  } finally {
    client.clear();
  }
});

test('createClient caches a singleton browser client and SentrySearchAPI reuses it across requests', async () => {
  const prevUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const prevKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  process.env.NEXT_PUBLIC_SUPABASE_URL = 'https://example.supabase.co';
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = 'anon-test-key';
  resetSupabaseClientCache();

  try {
    const first = createClient();
    const second = createClient();
    assert.strictEqual(first, second, 'createClient() must return the same singleton instance');

    let factoryCalls = 0;
    let sessionReads = 0;
    const fakeSupabase = {
      auth: {
        getSession: async () => {
          sessionReads += 1;
          return { data: { session: { access_token: 'tok-abc' } } };
        },
      },
    };
    const testApi = new SentrySearchAPI({
      supabaseFactory: () => {
        factoryCalls += 1;
        return fakeSupabase as unknown as ReturnType<typeof createClient>;
      },
      adapter: async (config) => ({
        data: { status: 'ok', database: 'connected' },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      }),
    });

    await testApi.healthCheck();
    await testApi.healthCheck();
    await testApi.healthCheck();

    assert.equal(factoryCalls, 1, 'SentrySearchAPI must instantiate Supabase at most once');
    assert.equal(sessionReads, 3, 'Each request still attaches the active session token');
  } finally {
    resetSupabaseClientCache();
    if (prevUrl === undefined) delete process.env.NEXT_PUBLIC_SUPABASE_URL;
    else process.env.NEXT_PUBLIC_SUPABASE_URL = prevUrl;
    if (prevKey === undefined) delete process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
    else process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = prevKey;
  }
});

test('ReportNarrative hoists static config and memoizes narrativeMarkdown transformations', () => {
  assert.equal(NARRATIVE_REMARK_PLUGINS.length, 1);
  assert.equal(typeof NARRATIVE_MARKDOWN_COMPONENTS.h2, 'function');
  assert.equal(typeof NARRATIVE_MARKDOWN_COMPONENTS.a, 'function');

  // Build a retained legacy markdown body without server-placed citations
  const claims: ClaimAttributionEntry[] = Array.from({ length: 20 }, (_, i) => ({
    claim_class: 'detection_indicator',
    claim: `Observed persistence mechanism variant ${i} across enterprise endpoints`,
    source_ids: [`S${i + 1}`],
  }));
  const markdown = [
    '# Retained Legacy Report',
    ...claims.map((entry, i) => `\n## Section ${i + 1}\n\n- ${entry.claim}.\n`),
  ].join('\n');

  // Cold call computes attributed markdown; warm calls hit memo cache
  const coldStart = performance.now();
  const firstResult = narrativeMarkdown(markdown, claims);
  const coldMs = performance.now() - coldStart;

  const warmStart = performance.now();
  let lastResult = firstResult;
  for (let i = 0; i < 50; i += 1) {
    lastResult = narrativeMarkdown(markdown, claims);
  }
  const warmAvgMs = (performance.now() - warmStart) / 50;

  assert.equal(lastResult, firstResult);
  assert.match(firstResult, /#source-S1/);
  assert.ok(warmAvgMs <= coldMs + 0.5, `Expected memoized call (${warmAvgMs.toFixed(4)}ms) to be faster than cold (${coldMs.toFixed(4)}ms)`);

  // Rendered output remains intact and deterministic
  const html = renderToStaticMarkup(<ReportNarrative markdown={markdown} claimAttributions={claims} />);
  assert.match(html, /href="#source-S1"/);
  assert.match(html, /id="report-section-section-1"/);

  // Verify splitReportContent separates appendix cleanly on large markdown
  const fullMarkdown = `${markdown}\n## Quality Assessment Report\n\n### Section Scores\n\n| Section | Score |\n| --- | --- |\n| Findings | 4.5 |`;
  const parts = splitReportContent(fullMarkdown);
  assert.match(parts.narrative, /Observed persistence mechanism variant 0/);
  assert.match(parts.appendices, /Quality Assessment Report/);
});

test('evaluation refusal explains when to retry without exposing provider text', () => {
  const refused = resolveReviewBannerState({
    status: 'needs_evaluation',
    evaluationErrorCode: 'evaluator_access_denied',
  });
  assert.match(refused.description, /denied access/i);
  assert.match(refused.description, /after access is restored/i);
  assert.match(refused.description, /saved evidence/i);
  assert.equal(refused.canRetryEvaluation, true);
  const other = resolveReviewBannerState({
    status: 'needs_evaluation',
    evaluationErrorCode: 'private-detail',
  });
  assert.doesNotMatch(other.description, /denied access|private-detail/i);
});

test('exhausted spending limit explains how to resume scoring saved evidence', () => {
  const spent = resolveReviewBannerState({
    status: 'needs_evaluation',
    evaluationErrorCode: 'evaluator_budget_exhausted',
  });
  assert.match(spent.description, /spending limit/i);
  assert.match(spent.description, /retry after/i);
  assert.match(spent.description, /saved evidence/i);
  assert.doesNotMatch(spent.description, /denied access/i);
  assert.equal(spent.canRetryEvaluation, true);
});
