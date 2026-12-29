/**
 * Authentication guard component that redirects unauthenticated users to login
 */

'use client';

import { Fragment, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { useAuth } from '@/contexts/auth-context';
import { AuthFrame, authLinkClass } from '@/components/auth/auth-frame';

interface AuthGuardProps {
  children: React.ReactNode;
  requireAuth?: boolean;
}

export function AuthGuard({ children, requireAuth = true }: AuthGuardProps) {
  const { user, loading } = useAuth();
  const router = useRouter();

  useEffect(() => {
    if (!loading && requireAuth && !user) {
      const nextPath = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      router.replace(`/auth/signin?next=${encodeURIComponent(nextPath)}`);
    }
  }, [user, loading, requireAuth, router]);

  if (loading) {
    return (
      <div
        className="auth-scene overflow-x-hidden text-zinc-950"
        role="status"
        aria-label="Checking workspace access"
      >
        <div className="auth-scene-content mx-auto w-full max-w-md px-4 pt-3 sm:px-6 sm:pt-8 lg:pt-12">
          <div className="auth-panel border-0 bg-transparent p-0 text-center sm:rounded-md sm:border sm:border-[var(--sheet-border)] sm:bg-[var(--sheet-bg)] sm:p-5 sm:backdrop-blur-xs">
            <div className="mx-auto mb-3 h-8 w-8 animate-spin rounded-full border-2 border-zinc-300 border-t-[var(--accent-warm)]" />
            <h1 className="font-display text-2xl font-medium tracking-tight text-zinc-950">Checking workspace access</h1>
            <p className="mt-1 text-sm leading-6 text-zinc-700 sm:text-zinc-600">
              Verifying your session.
            </p>
          </div>
        </div>
      </div>
    );
  }

  if (requireAuth && !user) {
    return (
      <AuthFrame
        title="Sign in to review saved intelligence"
        description="Your saved reports and generation history require an active session."
        footer={
          <button
            type="button"
            onClick={() => {
              const nextPath = `${window.location.pathname}${window.location.search}${window.location.hash}`;
              router.replace(`/auth/signin?next=${encodeURIComponent(nextPath)}`);
            }}
            className={authLinkClass}
          >
            Continue to sign in
          </button>
        }
      />
    );
  }

  // Emptying the query memory does not notify mounted pages. Rebuild them when the
  // account changes so they read again and drop what the previous account had open.
  return <Fragment key={user?.id}>{children}</Fragment>;
}
