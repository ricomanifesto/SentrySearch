import Link from 'next/link';
import { ArrowRightIcon } from '@heroicons/react/24/outline';

type WorkspaceHandoffProps = {
  href: '/auth/signup' | '/generate';
};

export function WorkspaceHandoff({ href }: WorkspaceHandoffProps) {
  return (
    <div className="flex flex-col gap-6 border-l-2 border-[var(--accent-warm)] pl-5 sm:flex-row sm:items-center sm:justify-between sm:pl-6">
      <div className="max-w-xl">
        <p className="text-sm font-medium text-[var(--accent-warm)]">Analyst workspace</p>
        <h2 className="mt-1.5 font-display text-2xl font-medium tracking-tight text-zinc-950">
          Start with evidence attached
        </h2>
        <p className="mt-2 text-base leading-7 text-zinc-600">
          Generate a report, inspect each source, and keep the evidence beside the
          analyst decision.
        </p>
      </div>
      <Link
        href={href}
        className="tactile-press group inline-flex h-11 shrink-0 items-center justify-center gap-2 self-start rounded-md bg-zinc-950 px-5 text-base font-medium text-[var(--surface-0)] transition-colors duration-150 hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2 sm:self-auto"
      >
        Open workspace
        <ArrowRightIcon
          className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5"
          aria-hidden="true"
        />
      </Link>
    </div>
  );
}
