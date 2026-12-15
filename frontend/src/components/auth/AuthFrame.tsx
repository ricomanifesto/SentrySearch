"use client";

import Link from "next/link";
import type { ReactNode } from "react";

export const authFieldClass =
  "mt-1.5 block h-11 w-full rounded-lg border border-zinc-300 bg-white px-3 text-base text-zinc-950 outline-none transition-colors placeholder:text-zinc-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-100";

export const authLinkClass =
  "rounded-sm font-medium text-blue-700 underline-offset-4 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2";

export const authPrimaryButtonClass =
  "flex h-11 w-full items-center justify-center rounded-lg bg-zinc-950 px-4 text-base font-medium text-white transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-950 focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-60";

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
      <div className="auth-scene-content mx-auto w-full max-w-md px-4 pt-6 sm:px-6 sm:pt-10 lg:pt-14">
        <section
          aria-labelledby="auth-panel-title"
          className="auth-panel rounded-2xl border border-zinc-200 bg-white p-5 shadow-sm sm:p-7"
        >
          <h1
            id="auth-panel-title"
            className="text-2xl font-semibold tracking-tight text-zinc-950"
          >
            {title}
          </h1>
          {description ? (
            <p className="mt-2 text-sm leading-6 text-zinc-600">{description}</p>
          ) : null}

          {children ? (
            <div className={description ? "mt-5" : "mt-4"}>{children}</div>
          ) : null}

          {footer ? (
            <div className="mt-5 border-t border-zinc-200 pt-4 text-sm text-zinc-600">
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
    <div className="space-y-2 text-sm leading-6 text-zinc-600">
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
