'use client';

import { memo, useMemo, type ComponentPropsWithoutRef, type ReactNode } from 'react';
import ReactMarkdown, { type Components } from 'react-markdown';
import remarkGfm from 'remark-gfm';

import { getSafeExternalUrl } from './report-links';
import { reportHeadingId } from '@/lib/report-content';
import { applyClaimAttributions } from '@/lib/claim-attribution';
import type { ClaimAttributionEntry } from '@/lib/api-contracts';

type ReportNarrativeProps = {
  /** Rendered by the backend, including each high-risk claim's source anchor. */
  markdown: string;
  /**
   * Claim links for retained Markdown rendered before the backend placed
   * citations. Ignored when the Markdown already carries source anchors.
   */
  claimAttributions?: ClaimAttributionEntry[];
};

const SOURCE_ANCHOR = /\]\(#source-S[1-9]\d*\)/;
const LEADING_TITLE_HEADING = /^(?:\uFEFF)?[ \t]*# [^\n]+(?:\r?\n)+(?=\S)/;
const MAX_MEMO_ENTRIES_PER_ATTRIBUTION_LIST = 32;
const attributionCache = new WeakMap<ClaimAttributionEntry[], Map<string, string>>();

function stripLeadingTitleHeading(markdown: string): string {
  return markdown.replace(LEADING_TITLE_HEADING, '');
}

// TODO(retained-narrative-citations): Remove this compatibility path and
// claim-attribution.ts once no retained report's Markdown lacks server-placed
// source anchors.
export function narrativeMarkdown(
  markdown: string,
  claimAttributions?: ClaimAttributionEntry[],
): string {
  const normalized = stripLeadingTitleHeading(markdown);
  if (!claimAttributions?.length || SOURCE_ANCHOR.test(normalized)) return normalized;
  let byMarkdown = attributionCache.get(claimAttributions);
  const cached = byMarkdown?.get(normalized);
  if (cached !== undefined) {
    return cached;
  }
  const attributed = applyClaimAttributions(normalized, claimAttributions);
  if (!byMarkdown) {
    byMarkdown = new Map<string, string>();
    attributionCache.set(claimAttributions, byMarkdown);
  } else if (byMarkdown.size >= MAX_MEMO_ENTRIES_PER_ATTRIBUTION_LIST) {
    byMarkdown.clear();
  }
  byMarkdown.set(normalized, attributed);
  return attributed;
}

function safeNarrativeUrl(value: string | undefined): string | null {
  if (value && /^#source-S[1-9]\d*$/.test(value)) return value;
  return getSafeExternalUrl(value);
}

function transformNarrativeUrl(url: string): string {
  return safeNarrativeUrl(url) ?? '';
}

function headingText(children: ReactNode): string {
  return Array.isArray(children) ? children.join('') : String(children ?? '');
}

export const NARRATIVE_REMARK_PLUGINS = [remarkGfm];

export const NARRATIVE_MARKDOWN_COMPONENTS: Components = {
  h1: ({ children }) => (
    <h2 className="mt-10 border-b border-[var(--border)] pb-2.5 font-display text-2xl font-medium tracking-tight text-zinc-950 first:mt-0">
      {children}
    </h2>
  ),
  h2: ({ children }) => {
    const label = headingText(children);
    return (
      <h3 id={reportHeadingId(label)} className="scroll-mt-6 mt-9 border-b border-[var(--border)] pb-2 font-display text-xl font-medium tracking-tight text-zinc-950 first:mt-0">
        {children}
      </h3>
    );
  },
  h3: ({ children }) => (
    <h4 className="mt-8 text-lg font-semibold text-zinc-950">{children}</h4>
  ),
  h4: ({ children }) => (
    <h5 className="mt-6 text-base font-semibold text-zinc-950">{children}</h5>
  ),
  p: ({ children }) => <p className="mt-4 text-base leading-7 first:mt-0">{children}</p>,
  a: ({ href, children }) => {
    const safeHref = safeNarrativeUrl(href);
    const isSourceLink = safeHref?.startsWith('#source-') ?? false;
    return safeHref ? (
      <a
        href={safeHref}
        target={isSourceLink ? undefined : '_blank'}
        rel={isSourceLink ? undefined : 'noopener noreferrer'}
        className={isSourceLink
          ? "relative ml-1 inline-flex rounded-sm bg-blue-50 px-1.5 py-0.5 font-mono text-xs font-semibold text-blue-700 no-underline transition-colors after:absolute after:-inset-1.5 after:content-[''] hover:bg-blue-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-1"
          : 'rounded-sm font-medium text-blue-700 underline decoration-blue-300 underline-offset-2 hover:text-blue-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]'}
      >
        {children}
      </a>
    ) : (
      <span>{children}</span>
    );
  },
  ul: ({ children }) => <ul className="mt-4 list-disc space-y-2 pl-6 leading-7">{children}</ul>,
  ol: ({ children }) => <ol className="mt-4 list-decimal space-y-2 pl-6 leading-7">{children}</ol>,
  li: ({ children }) => <li className="pl-1">{children}</li>,
  blockquote: ({ children }) => (
    <blockquote className="mt-5 border-l-2 border-[var(--accent-warm)] bg-[var(--surface-2)] px-4 py-3 text-zinc-700">
      {children}
    </blockquote>
  ),
  table: ({ children }) => (
    <div className="mt-5 overflow-x-auto rounded-md border border-[var(--border)]">
      <table className="w-full border-collapse text-left text-sm">{children}</table>
    </div>
  ),
  thead: ({ children }) => <thead className="bg-[var(--surface-2)] text-zinc-950">{children}</thead>,
  th: ({ children }) => <th className="border-b border-[var(--border)] px-3 py-2 font-semibold">{children}</th>,
  td: ({ children }) => <td className="border-b border-[var(--border)] px-3 py-2 align-top leading-6 last:border-b-0">{children}</td>,
  pre: ({ children }) => (
    <pre className="mt-5 overflow-x-auto rounded-md border border-[var(--border)] bg-[var(--surface-1)] p-4 font-mono text-sm leading-6 text-zinc-800">
      {children}
    </pre>
  ),
  code: ({ className, children, ...props }: ComponentPropsWithoutRef<'code'>) => (
    <code
      className={className ?? 'rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-sm text-zinc-900'}
      {...props}
    >
      {children}
    </code>
  ),
  hr: () => <hr className="my-8 border-zinc-200" />,
  strong: ({ children }) => <strong className="font-semibold text-zinc-950">{children}</strong>,
};

export const ReportNarrative = memo(function ReportNarrative({
  markdown,
  claimAttributions,
}: ReportNarrativeProps) {
  const renderedMarkdown = useMemo(
    () => narrativeMarkdown(markdown, claimAttributions),
    [markdown, claimAttributions],
  );
  return (
    <div data-contract="Report.RenderedNarrative.v1" className="report-narrative mt-5 min-w-0 text-zinc-700">
      <ReactMarkdown
        remarkPlugins={NARRATIVE_REMARK_PLUGINS}
        urlTransform={transformNarrativeUrl}
        components={NARRATIVE_MARKDOWN_COMPONENTS}
      >
        {renderedMarkdown}
      </ReactMarkdown>
    </div>
  );
});
