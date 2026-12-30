/**
 * React providers for SentrySearch frontend
 */

'use client';

import React from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RunWatch } from '@/components/run-watch';
import { AuthProvider } from '@/contexts/auth-context';

const NON_RETRYABLE_QUERY_STATUSES = new Set([401, 403, 404]);

function getErrorStatus(error: unknown): number | null {
  if (!error || typeof error !== 'object') {
    return null;
  }
  const response = (error as { response?: { status?: unknown } }).response;
  if (typeof response?.status === 'number') {
    return response.status;
  }
  const status = (error as { status?: unknown }).status;
  return typeof status === 'number' ? status : null;
}

export function shouldRetryAppQuery(failureCount: number, error: unknown): boolean {
  const status = getErrorStatus(error);
  if (status !== null && NON_RETRYABLE_QUERY_STATUSES.has(status)) {
    return false;
  }
  return failureCount < 2;
}

export function createAppQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // Cache for 5 minutes
        staleTime: 5 * 60 * 1000,
        // Keep in cache for 10 minutes
        gcTime: 10 * 60 * 1000,
        // Retry transient query failures up to twice; never retry auth/not-found errors
        retry: shouldRetryAppQuery,
        refetchOnWindowFocus: false,
      },
      mutations: {
        // Non-idempotent POST endpoints must never auto-retry on client read timeouts
        retry: 0,
      },
    },
  });
}

// Create a client for React Query
const queryClient = createAppQueryClient();

interface ProvidersProps {
  children: React.ReactNode;
}

export function Providers({ children }: ProvidersProps) {
  const handleSessionPurge = React.useCallback(() => {
    queryClient.clear();
  }, []);

  return (
    <AuthProvider onSessionPurge={handleSessionPurge}>
      <QueryClientProvider client={queryClient}>
        <RunWatch />
        {children}
      </QueryClientProvider>
    </AuthProvider>
  );
}
