'use client'

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { User } from '@supabase/supabase-js'
import { api, type SentrySearchAPI } from '@/lib/api'
import { clearPendingGenerateSubmission } from '@/lib/generate-submission-machine'
import { localReportCache, type LocalReportCache } from '@/lib/local-report-cache'
import { createClient, hasSupabaseConfig } from '@/lib/supabase'

export type AuthContextType = {
  user: User | null
  loading: boolean
  signUp: (
    email: string,
    password: string,
    name: string,
    captchaToken: string
  ) => Promise<{ error: Error | null }>
  signIn: (
    email: string,
    password: string,
    captchaToken: string
  ) => Promise<{ error: Error | null }>
  requestPasswordReset: (
    email: string,
    captchaToken: string
  ) => Promise<{ error: Error | null }>
  // `email` is the account whose password was changed
  updatePassword: (password: string) => Promise<{ error: Error | null; email?: string }>
  signOut: () => Promise<{ error: Error | null }>
}

export const AuthContext = createContext<AuthContextType | undefined>(undefined)

export type AuthSessionClient = {
  auth: {
    getSession: () => Promise<{
      data?: { session?: { user?: User | null } | null } | null
      error?: unknown
    }>
    onAuthStateChange: (
      callback: (event: string, session: { user?: User | null } | null) => void | Promise<void>
    ) => { data: { subscription: { unsubscribe: () => void } } }
  }
}

export function subscribeToAuthSession(
  supabase: AuthSessionClient,
  handlers: {
    onUserChange: (user: User | null) => void
    onLoadingChange: (loading: boolean) => void
  }
) {
  let active = true
  let receivedAuthEvent = false

  // Get initial session safely so storage or network failures cannot strand loading=true.
  const getInitialSession = async () => {
    try {
      const result = await supabase.auth.getSession()
      if (!active || receivedAuthEvent) {
        return
      }
      if (result?.error) {
        handlers.onUserChange(null)
        return
      }
      handlers.onUserChange(result?.data?.session?.user ?? null)
    } catch {
      if (active && !receivedAuthEvent) {
        handlers.onUserChange(null)
      }
    } finally {
      if (active && !receivedAuthEvent) {
        handlers.onLoadingChange(false)
      }
    }
  }

  const initialSession = getInitialSession()

  // Listen for auth changes
  const { data: { subscription } } = supabase.auth.onAuthStateChange(
    async (_event, session) => {
      if (!active) {
        return
      }
      receivedAuthEvent = true
      handlers.onUserChange(session?.user ?? null)
      handlers.onLoadingChange(false)
    }
  )

  return {
    initialSession,
    unsubscribe: () => {
      active = false
      subscription.unsubscribe()
    },
  }
}

export type AuthSessionLifecycleOptions = {
  apiClient?: Pick<SentrySearchAPI, 'setActiveUserId'>
  replica?: Pick<LocalReportCache, 'clearAll'>
  queryClient?: { clear: () => void }
  onPurge?: () => void | Promise<void>
}

export function createAuthSessionLifecycleSync(options: AuthSessionLifecycleOptions = {}) {
  const apiClient = options.apiClient ?? api
  const replica = options.replica ?? localReportCache
  let previousUserId: string | null = null

  const purgeSessionCaches = async (): Promise<void> => {
    // Keep previousUserId: a read can still start until the session ends, and the
    // auth event that follows must then stop it and empty memory again.
    apiClient.setActiveUserId(null)
    clearPendingGenerateSubmission()
    options.queryClient?.clear()
    await Promise.all([replica.clearAll(), options.onPurge?.()])
  }

  const handleUserChange = async (nextUserId: string | null): Promise<boolean> => {
    const normalizedNext =
      typeof nextUserId === 'string' && nextUserId.trim().length > 0
        ? nextUserId.trim()
        : null
    const switchedOrSignedOut = previousUserId !== null && previousUserId !== normalizedNext
    previousUserId = normalizedNext
    apiClient.setActiveUserId(normalizedNext)

    if (switchedOrSignedOut) {
      clearPendingGenerateSubmission()
      options.queryClient?.clear()
      const clearPromise = replica.clearAll()
      await Promise.all([clearPromise, options.onPurge?.()])
      return true
    }

    return false
  }

  return {
    handleUserChange,
    purgeSessionCaches,
  }
}

export function AuthProvider({
  children,
  onSessionPurge,
}: {
  children: React.ReactNode
  onSessionPurge?: () => void | Promise<void>
}) {
  const [user, setUser] = useState<User | null>(null)
  const [supabase] = useState(() => (hasSupabaseConfig() ? createClient() : null))
  const [loading, setLoading] = useState(() => supabase !== null)
  const [sessionLifecycle] = useState(() =>
    createAuthSessionLifecycleSync({
      onPurge: onSessionPurge,
    })
  )

  useEffect(() => {
    if (!supabase) {
      return
    }

    const { unsubscribe } = subscribeToAuthSession(supabase, {
      onUserChange: (nextUser) => {
        setUser(nextUser)
        void sessionLifecycle.handleUserChange(nextUser?.id ?? null)
      },
      onLoadingChange: setLoading,
    })

    return unsubscribe
  }, [supabase, sessionLifecycle])

  const signUp = useCallback(async (
    email: string,
    password: string,
    name: string,
    captchaToken: string
  ) => {
    if (!supabase) {
      return { error: new Error('Authentication is not configured') }
    }

    try {
      const { error } = await supabase.auth.signUp({
        email,
        password,
        options: {
          emailRedirectTo: `${window.location.origin}/auth/signin`,
          captchaToken,
          data: {
            name,
          },
        },
      })
      return { error }
    } catch (error) {
      return { error: error as Error }
    }
  }, [supabase])

  const signIn = useCallback(async (email: string, password: string, captchaToken: string) => {
    if (!supabase) {
      return { error: new Error('Authentication is not configured') }
    }

    try {
      const { error } = await supabase.auth.signInWithPassword({
        email,
        password,
        options: {
          captchaToken,
        },
      })
      return { error }
    } catch (error) {
      return { error: error as Error }
    }
  }, [supabase])

  const signOut = useCallback(async () => {
    await sessionLifecycle.purgeSessionCaches()

    if (!supabase) {
      return { error: new Error('Authentication is not configured') }
    }

    try {
      const { error } = await supabase.auth.signOut()
      return { error }
    } catch (error) {
      return { error: error as Error }
    }
  }, [supabase, sessionLifecycle])

  const requestPasswordReset = useCallback(async (email: string, captchaToken: string) => {
    if (!supabase) {
      return { error: new Error('Authentication is not configured') }
    }

    try {
      const { error } = await supabase.auth.resetPasswordForEmail(email, {
        redirectTo: `${window.location.origin}/auth/reset-password`,
        captchaToken,
      })
      return { error }
    } catch (error) {
      return { error: error as Error }
    }
  }, [supabase])

  const updatePassword = useCallback(async (password: string) => {
    if (!supabase) {
      return { error: new Error('Authentication is not configured') }
    }

    try {
      const { data, error } = await supabase.auth.updateUser({ password })
      return { error, email: data.user?.email }
    } catch (error) {
      return { error: error as Error }
    }
  }, [supabase])

  const value = useMemo(() => ({
    user,
    loading,
    signUp,
    signIn,
    requestPasswordReset,
    updatePassword,
    signOut,
  }), [user, loading, signUp, signIn, requestPasswordReset, updatePassword, signOut])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
}
