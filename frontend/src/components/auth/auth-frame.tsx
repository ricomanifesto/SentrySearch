"use client";

import Link from "next/link";
import type { ReactNode } from "react";

export const authFieldClass =
  "mt-1 block h-11 w-full rounded-md border border-[var(--field-border)] bg-[var(--surface-1)] px-3 text-base text-zinc-950 outline-none transition-colors placeholder:text-[var(--field-placeholder)] focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--accent-warm)]/40";

export const authLinkClass =
  "rounded-sm font-medium text-blue-700 underline-offset-4 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2";

export const authPrimaryButtonClass =
  "tactile-press inline-flex h-11 w-full items-center justify-center rounded-md bg-zinc-950 px-5 text-base font-medium text-[var(--surface-0)] transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2 focus-visible:ring-offset-[var(--surface-1)] disabled:pointer-events-none disabled:opacity-60 sm:w-auto sm:min-w-40";

type AuthFrameProps = {
  title: string;
  description?: string;
  children?: ReactNode;
  footer?: ReactNode;
};

export function AuthFrame({
  title,
  description,
  children,
  footer,
}: AuthFrameProps) {
  return (
    <div
      data-surface="auth-entry"
      className="auth-scene overflow-x-hidden text-zinc-950"
    >
      <div className="auth-scene-content mx-auto w-full max-w-md px-4 pt-3 sm:px-6 sm:pt-8 lg:pt-12">
        <section
          aria-labelledby="auth-panel-title"
          className="auth-panel border-0 bg-transparent p-0 sm:rounded-md sm:border sm:border-[var(--sheet-border)] sm:bg-[var(--sheet-bg)] sm:p-5 sm:backdrop-blur-xs"
        >
          <h1
            id="auth-panel-title"
            className="font-display text-2xl font-medium tracking-tight text-zinc-950"
          >
            {title}
          </h1>
          {description ? (
            <p
              aria-live="polite"
              className="mt-1 text-sm leading-6 break-words text-zinc-700 sm:text-zinc-600"
            >
              {description}
            </p>
          ) : null}

          {children ? (
            <div className={description ? "mt-3.5" : "mt-3"}>{children}</div>
          ) : null}

          {footer ? (
            <div className="mt-4 border-t border-[var(--border)] pt-3 text-sm text-zinc-700 sm:text-zinc-600">
              {footer}
            </div>
          ) : null}
        </section>
      </div>
    </div>
  );
}

type AuthNoticeProps = {
  title: string;
  description?: string;
  actionHref: string;
  actionLabel: string;
  notice?: string;
  primaryAction?: boolean;
};

export function AuthNotice({
  title,
  description,
  actionHref,
  actionLabel,
  notice,
  primaryAction = false,
}: AuthNoticeProps) {
  const body = (
    <div className="space-y-2 text-sm leading-6 break-words text-zinc-600">
      {description ? <p>{description}</p> : null}
      {notice ? <p>{notice}</p> : null}
    </div>
  );

  if (primaryAction) {
    return (
      <AuthFrame title={title}>
        {body}
        <Link href={actionHref} className={`${authPrimaryButtonClass} mt-5`}>
          {actionLabel}
        </Link>
      </AuthFrame>
    );
  }

  return (
    <AuthFrame
      title={title}
      footer={
        <Link href={actionHref} className={authLinkClass}>
          {actionLabel}
        </Link>
      }
    >
      {body}
    </AuthFrame>
  );
}
