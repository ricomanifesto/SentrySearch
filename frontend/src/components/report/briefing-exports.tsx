'use client';

import React from 'react';
import { useMutation } from '@tanstack/react-query';
import { AuthContext } from '@/contexts/auth-context';
import { api, type Report } from '@/lib/api';
import { briefingDocument, type BriefingFormat } from '@/lib/briefing-document';
import { canBrief, loadBriefings } from '@/lib/library-briefing';
import { downloadAsFile } from '@/lib/utils';

export function BriefingExports({ report }: { report?: Report }) {
  const account = React.useContext(AuthContext)?.user?.id;
  const active = account && report && canBrief(report, 'handoff') ? report : undefined;
  return (
    <BriefingActions
      key={JSON.stringify([account, active?.id, active?.evaluated_at])}
      account={account}
      report={active}
    />
  );
}

const action =
  'rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-3 py-2 font-medium text-zinc-900 min-h-11 hover:bg-[var(--surface-2)] disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]';

function BriefingActions({ account, report }: { account?: string; report?: Report }) {
  const request = useMutation({
    gcTime: 0,
    retry: false,
    networkMode: 'always',
    mutationFn: async (format: BriefingFormat) => {
      if (!account || !report) throw new Error('No selection');
      const [record] = await loadBriefings(api, account, [report], 'handoff');
      return { format, html: briefingDocument(record, format) };
    },
  });
  const prepare = (format: BriefingFormat) =>
    request.mutate(format, {
      onSuccess: ({ html }) => {
        if (format === 'slides' && account === api.getActiveUserId()) {
          downloadAsFile(html, 'sentrysearch-slides.html', 'text/html;charset=utf-8');
        }
      },
    });
  const disabled = !report || request.isPending;
  return (
    <section className="space-y-3 border-t border-[var(--border)] pt-5 text-sm leading-6 text-zinc-700">
      <h2 className="text-base font-semibold text-zinc-950">Executive briefing</h2>
      {!report && (
        <p>Select one accepted report with narrative, metadata and source evidence enabled.</p>
      )}
      <p>
        Use Save as PDF in the print dialog. Present the downloaded HTML slides offline with the
        arrow keys. Both include cited findings and source excerpts.
      </p>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className={action}
          disabled={disabled}
          onClick={() => prepare('executive')}
        >
          Print executive PDF
        </button>
        <button
          type="button"
          className={action}
          disabled={disabled}
          onClick={() => prepare('slides')}
        >
          Download slides
        </button>
      </div>
      {request.isPending && <p role="status">Checking current evidence and handoff eligibility…</p>}
      {request.isError && (
        <p role="alert">
          The report could not be verified. Refresh and check the evaluation, evidence and
          acceptance.
        </p>
      )}
      {request.data?.format === 'executive' && (
        <iframe
          title="Executive brief for printing"
          className="fixed left-0 top-0 h-0 w-0 border-0"
          tabIndex={-1}
          sandbox="allow-modals allow-same-origin"
          srcDoc={request.data.html}
          onLoad={(event) => {
            if (account === api.getActiveUserId()) event.currentTarget.contentWindow?.print();
          }}
        />
      )}
    </section>
  );
}
