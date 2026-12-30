'use client';

import React from 'react';

import type {
  AnalystDispositionEvent,
  ReportDetail,
  StoredAnalystDisposition,
} from '@/lib/api-contracts';
import {
  getAnalystDispositionClasses,
  getAnalystDispositionLabel,
} from '@/lib/analyst-disposition';
import { getRecordedConflictCount } from '@/lib/review-attention';
import {
  createJudgmentFormState,
  deriveJudgmentSubmissionGate,
  judgmentFormReducer,
} from '@/lib/review-state-machine';
import { formatDate } from '@/lib/utils';

export type HitstopPhase = 'idle' | 'freeze' | 'release';

export const HITSTOP_FREEZE_MS = 80;
export const HITSTOP_RELEASE_MS = 160;

export type HitstopTimerHandles = {
  freeze: ReturnType<typeof setTimeout> | null;
  release: ReturnType<typeof setTimeout> | null;
};

export function clearHitstopTimers(
  timers: HitstopTimerHandles,
  cancelTimer: typeof clearTimeout = clearTimeout,
): void {
  if (timers.freeze !== null) {
    cancelTimer(timers.freeze);
    timers.freeze = null;
  }
  if (timers.release !== null) {
    cancelTimer(timers.release);
    timers.release = null;
  }
}

export function prefersReducedMotion(): boolean {
  return typeof window !== 'undefined'
    && Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches);
}

export function triggerHitstopBeat(
  timers: HitstopTimerHandles,
  setPhase: (phase: HitstopPhase) => void,
  options: {
    isReducedMotion?: () => boolean;
    schedule?: typeof setTimeout;
    cancelTimer?: typeof clearTimeout;
  } = {},
): void {
  const isReducedMotion = options.isReducedMotion ?? prefersReducedMotion;
  const schedule = options.schedule ?? setTimeout;
  const cancelTimer = options.cancelTimer ?? clearTimeout;

  clearHitstopTimers(timers, cancelTimer);

  if (isReducedMotion()) {
    setPhase('idle');
    return;
  }

  setPhase('freeze');
  timers.freeze = schedule(() => {
    timers.freeze = null;
    setPhase('release');
    timers.release = schedule(() => {
      timers.release = null;
      setPhase('idle');
    }, HITSTOP_RELEASE_MS);
  }, HITSTOP_FREEZE_MS);
}

type AnalystDispositionPanelProps = {
  report: ReportDetail;
  disabled?: boolean;
  pending?: boolean;
  /** The server refused the latest attempt. */
  failed?: boolean;
  /** An attempt ended without an answer, so it may have been saved. */
  unconfirmed?: boolean;
  reevaluationPending?: boolean;
  onRecord: (disposition: StoredAnalystDisposition, note: string) => void;
  onReevaluate: () => void;
};

const choices: Array<{
  value: StoredAnalystDisposition;
  label: string;
  description: string;
}> = [
  {
    value: 'accepted',
    label: 'Accept for reuse',
    description: 'The current evaluation and evidence are suitable for analyst handoff.',
  },
  {
    value: 'needs_revision',
    label: 'Needs revision',
    description: 'Keep this record in unresolved work until the named gaps are addressed.',
  },
  {
    value: 'rejected',
    label: 'Reject',
    description: 'Do not use this evaluation vintage for operational decisions.',
  },
];

function recordingFailureMessage(failed: boolean, unconfirmed: boolean): string | null {
  if (!unconfirmed) {
    return failed ? 'The judgment was not recorded. The existing audit history is unchanged.' : null;
  }
  return failed
    ? 'This attempt was not recorded, and an earlier one could not be confirmed. Check any judgment history below before you record it again.'
    : 'The page could not confirm whether the judgment was recorded. Check any judgment history below before you record it again.';
}

function dispositionEventLabel(event: AnalystDispositionEvent): string {
  return `${getAnalystDispositionLabel(event.disposition)} · evaluation ${event.evaluation_attempt}`;
}

export function AnalystDispositionPanel({
  report,
  disabled = false,
  pending = false,
  failed = false,
  unconfirmed = false,
  reevaluationPending = false,
  onRecord,
  onReevaluate,
}: AnalystDispositionPanelProps) {
  const currentSelection = report.current_disposition?.disposition ?? '';
  const [formState, dispatch] = React.useReducer(
    judgmentFormReducer,
    currentSelection,
    createJudgmentFormState,
  );
  const [hitstopPhase, setHitstopPhase] = React.useState<HitstopPhase>('idle');
  const hitstopTimersRef = React.useRef<HitstopTimerHandles>({ freeze: null, release: null });

  React.useEffect(() => {
    const timers = hitstopTimersRef.current;
    return () => {
      clearHitstopTimers(timers);
    };
  }, []);

  const conflictCount = React.useMemo(
    () => getRecordedConflictCount(report.quality_assessment),
    [report.quality_assessment],
  );
  const acceptanceBlocked = !report.eligible_for_acceptance;
  const gate = deriveJudgmentSubmissionGate(formState, {
    eligibleForJudgment: report.eligible_for_judgment,
    eligibleForAcceptance: !acceptanceBlocked,
    conflictCount,
    currentDisposition: report.current_disposition?.disposition ?? null,
    disabled,
    pending,
  });

  if (gate.status === 'ineligible') return null;

  const controlsLocked = gate.status === 'disabled' || gate.status === 'submitting';
  const conflictNoteRequired = gate.conflictNoteRequired;
  const failureMessage = recordingFailureMessage(failed, unconfirmed);

  return (
    <section
      data-contract="Report.AnalystDisposition.v1"
      className="mt-6 border-t border-[var(--border)] pt-6"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-zinc-950">Analyst disposition</h2>
          <p className="mt-1 max-w-2xl text-sm leading-6 text-zinc-600">
            Record whether this evaluation vintage can be reused. Each judgment is appended to the audit history; earlier decisions are never overwritten.
          </p>
        </div>
        <span
          data-hitstop-badge={hitstopPhase}
          className={`shrink-0 rounded-md px-2 py-1 text-sm font-medium ${getAnalystDispositionClasses(report.analyst_disposition)}`}
        >
          {getAnalystDispositionLabel(report.analyst_disposition)}
        </span>
      </div>

      <fieldset className="mt-5 divide-y divide-[var(--border)] border-y border-[var(--border)]" disabled={controlsLocked}>
        <legend className="sr-only">Disposition for evaluation {report.evaluation_attempts}</legend>
        {choices.map((choice) => (
          <label
            key={choice.value}
            className={`block border-l-4 py-4 pl-4 pr-3 ${choice.value === 'accepted' && acceptanceBlocked ? 'cursor-not-allowed border-transparent bg-[var(--surface-2)]/60 opacity-60' : 'cursor-pointer'} ${formState.selected === choice.value ? 'border-blue-600 bg-blue-50' : 'border-transparent'}`}
          >
            <span className="flex items-start gap-3">
              <input
                type="radio"
                name="analyst_disposition"
                value={choice.value}
                checked={formState.selected === choice.value}
                onChange={() => dispatch({
                  type: 'SELECT_DISPOSITION',
                  disposition: choice.value,
                  acceptanceBlocked,
                })}
                disabled={choice.value === 'accepted' && acceptanceBlocked}
                className="mt-1 h-4 w-4 border-[var(--field-border)] text-blue-600 focus:ring-blue-500"
              />
              <span>
                <span className="block text-sm font-medium text-zinc-950">{choice.label}</span>
                <span className="mt-1 block text-sm leading-6 text-zinc-600">{choice.description}</span>
              </span>
            </span>
          </label>
        ))}
      </fieldset>

      <label className="mt-4 block">
        <span className="text-sm font-medium text-zinc-800">
          Reviewer note{' '}
          <span className="font-normal text-zinc-500">
            {conflictNoteRequired ? `(required to accept ${conflictCount} recorded conflict${conflictCount === 1 ? '' : 's'})` : '(optional)'}
          </span>
        </span>
        <textarea
          value={formState.note}
          onChange={(event) => dispatch({ type: 'SET_NOTE', note: event.target.value })}
          maxLength={1000}
          aria-required={conflictNoteRequired}
          disabled={controlsLocked}
          rows={3}
          placeholder="Name the evidence checked, remaining uncertainty, or required revision."
          className="mt-2 block w-full rounded-md border border-[var(--field-border)] bg-[var(--surface-1)] px-3 py-2 text-sm text-zinc-950 outline-none placeholder:text-[var(--field-placeholder)] focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--bg-accent)] disabled:bg-[var(--surface-2)]"
        />
      </label>

      <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center">
        <button
          type="button"
          data-hitstop={hitstopPhase}
          disabled={gate.status !== 'ready'}
          onClick={() => {
            if (gate.status !== 'ready') return;
            onRecord(gate.selected, gate.note);
            triggerHitstopBeat(hitstopTimersRef.current, setHitstopPhase);
          }}
          className="tactile-press hitstop-commit inline-flex h-10 items-center justify-center rounded-md bg-zinc-950 px-4 text-sm font-medium text-[var(--surface-0)] hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50"
        >
          {gate.status === 'submitting' ? 'Recording judgment…' : 'Record judgment'}
        </button>
        {report.current_disposition || report.evaluation_verdict === 'legacy_likert' ? (
          <button
            type="button"
            disabled={disabled || reevaluationPending}
            onClick={onReevaluate}
            className="tactile-press inline-flex h-10 items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-4 text-sm font-medium text-zinc-800 hover:bg-[var(--surface-2)] disabled:pointer-events-none disabled:opacity-50"
          >
            {reevaluationPending ? 'Starting re-evaluation…' : 'Re-run evaluation'}
          </button>
        ) : null}
        <p className="text-sm text-zinc-500">Applies to evaluation {report.evaluation_attempts}.</p>
      </div>
      {report.evaluation_verdict === 'legacy_likert' ? (
        <p className="mt-3 text-sm leading-6 text-zinc-600">
          This record uses the retired 0–5 rubric. Use Re-run evaluation to upgrade it to binary criterion checks without repeating web research.
        </p>
      ) : null}
      {failureMessage ? (
        <p className="mt-3 text-sm text-red-700" role="alert">
          {failureMessage}
        </p>
      ) : null}
      {conflictNoteRequired ? (
        <p className="mt-3 text-sm text-amber-800">
          Name why reuse is justified while the recorded conflicts remain unresolved.
        </p>
      ) : null}
      {acceptanceBlocked ? (
        <p className="mt-3 text-sm text-amber-800">
          Accept for reuse is unavailable until deterministic evidence admissibility passes. Needs revision and Reject remain available for this audit record.
        </p>
      ) : null}

      {report.disposition_history.length > 0 ? (
        <details className="mt-5 border-t border-[var(--border)] pt-4">
          <summary className="cursor-pointer text-sm font-medium text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500">
            Judgment history · {report.disposition_history.length}
          </summary>
          <ol className="mt-3 divide-y divide-[var(--border)] border-y border-[var(--border)]">
            {[...report.disposition_history].reverse().map((event) => (
              <li key={event.id} className="py-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className={`rounded-md px-2 py-0.5 text-sm font-medium ${getAnalystDispositionClasses(event.disposition)}`}>
                    {dispositionEventLabel(event)}
                  </span>
                  <span className="text-sm text-zinc-500">{formatDate(event.created_at)}{event.is_current ? ' · current vintage' : ' · historical'}</span>
                </div>
                {event.note ? <p className="mt-2 text-sm leading-6 text-zinc-700">{event.note}</p> : null}
              </li>
            ))}
          </ol>
        </details>
      ) : null}
    </section>
  );
}
