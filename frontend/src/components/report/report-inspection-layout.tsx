import React from 'react';
import type { ReportSectionLink } from '@/lib/report-content';

export type ReportOutlineGroup = {
  id: string;
  label: string;
  onSelect?: () => void;
  children?: readonly ReportSectionLink[];
};

export function ReportInspectionSplit({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <div
      data-contract="Report.InspectionSplit.v1"
      className="mt-6 grid grid-cols-1 gap-8 xl:grid-cols-[minmax(0,1fr)_21rem] xl:items-start"
    >
      {children}
    </div>
  );
}

export function ReportInspectionMain({
  children,
}: {
  children: React.ReactNode;
}) {
  return <div className="min-w-0 space-y-6">{children}</div>;
}

export function ReportInspectionRail({
  id = 'source-evidence',
  outlineGroups,
  outlineTitle = 'Report outline',
  outlineAriaLabel = 'Report outline',
  children,
}: {
  id?: string;
  outlineGroups: readonly ReportOutlineGroup[];
  outlineTitle?: string;
  outlineAriaLabel?: string;
  children: React.ReactNode;
}) {
  return (
    <aside
      id={id}
      className="min-w-0 scroll-mt-6 space-y-6 border-t border-[var(--border)] pt-6 xl:sticky xl:top-20 xl:max-h-[calc(100dvh-6rem)] xl:self-start xl:overflow-y-auto xl:border-l xl:border-t-0 xl:pl-6 xl:pt-0"
    >
      {outlineGroups.length > 0 ? (
        <nav
          aria-label={outlineAriaLabel}
          data-contract="Report.OutlineTree.v1"
          className="hidden border-b border-[var(--border)] pb-5 xl:block"
        >
          <p className="text-sm font-semibold text-zinc-950">{outlineTitle}</p>
          <ul className="mt-2.5 space-y-1.5 text-sm">
            {outlineGroups.map((group) => (
              <li key={group.id}>
                <a
                  href={`#${group.id}`}
                  onClick={group.onSelect}
                  className="block rounded-sm py-0.5 font-medium text-zinc-800 transition-colors hover:text-[var(--text-accent)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
                >
                  {group.label}
                </a>
                {group.children && group.children.length > 0 ? (
                  <ul className="ml-2 mt-1 space-y-1 border-l border-[var(--border)] pl-3">
                    {group.children.map((section) => (
                      <li key={section.id} className="relative">
                        <span
                          aria-hidden="true"
                          className="absolute -left-3 top-2.5 h-px w-2 bg-[var(--border)]"
                        />
                        <a
                          href={`#${section.id}`}
                          className="block rounded-sm py-0.5 text-sm leading-5 text-zinc-600 transition-colors hover:text-[var(--text-accent)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
                        >
                          {section.label}
                        </a>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </li>
            ))}
          </ul>
        </nav>
      ) : null}
      {children}
    </aside>
  );
}
