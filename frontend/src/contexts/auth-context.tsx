'use client'

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { User } from '@supabase/supabase-js'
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
  updatePassword: (password: string) => Promise<{ error: Error | null }>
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

  // Get initial session safely so storage or network failures cannot strand loading=true.
  const getInitialSession = async () => {
    try {
      const result = await supabase.auth.getSession()
      if (!active) {
        return
      }
      if (result?.error) {
        handlers.onUserChange(null)
        return
      }
      handlers.onUserChange(result?.data?.session?.user ?? null)
    } catch {
      if (active) {
        handlers.onUserChange(null)
      }
    } finally {
      if (active) {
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

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [supabase] = useState(() => (hasSupabaseConfig() ? createClient() : null))
  const [loading, setLoading] = useState(() => supabase !== null)

  useEffect(() => {
    if (!supabase) {
      return
    }

    const { unsubscribe } = subscribeToAuthSession(supabase, {
      onUserChange: setUser,
      onLoadingChange: setLoading,
    })

    return unsubscribe
  }, [supabase])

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
    if (!supabase) {
      return { error: new Error('Authentication is not configured') }
    }

    try {
      const { error } = await supabase.auth.signOut()
      return { error }
    } catch (error) {
      return { error: error as Error }
    }
  }, [supabase])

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
      const { error } = await supabase.auth.updateUser({ password })
      return { error }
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
