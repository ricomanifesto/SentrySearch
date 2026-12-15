/**
 * Authentication guard component that redirects unauthenticated users to login
 */

'use client';

import { useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { useAuth } from '@/contexts/AuthContext';
import { AuthFrame, authLinkClass } from '@/components/auth/AuthFrame';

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
        <div className="auth-scene-content mx-auto w-full max-w-md px-4 pt-6 sm:px-6 sm:pt-10 lg:pt-14">
          <div className="auth-panel rounded-2xl border border-zinc-200 bg-white p-5 text-center shadow-sm sm:p-7">
            <div className="mx-auto mb-4 h-9 w-9 animate-spin rounded-full border-2 border-zinc-300 border-t-blue-600" />
            <h1 className="text-2xl font-semibold tracking-tight text-zinc-950">Checking workspace access</h1>
            <p className="mt-2 text-sm leading-6 text-zinc-600">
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

  return <>{children}</>;
}
