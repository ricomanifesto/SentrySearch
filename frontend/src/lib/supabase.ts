/**
 * Supabase client configuration for SentrySearch
 */

import { createBrowserClient } from '@supabase/ssr'
import type { SupabaseClient } from '@supabase/supabase-js'

let browserClient: SupabaseClient | null = null
let cachedConfigKey: string | null = null
let recoveredUserId: string | null = null

export function hasSupabaseConfig() {
  return Boolean(process.env.NEXT_PUBLIC_SUPABASE_URL && process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY)
}

export function resetSupabaseClientCache() {
  browserClient = null
  cachedConfigKey = null
  recoveredUserId = null
}

// The account that a recovery link signed in to since this page was loaded
export function getRecoveredUserId() {
  return recoveredUserId
}

// Singleton browser client for client-side operations
export function createClient(): SupabaseClient {
  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL
  const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY

  if (!supabaseUrl || !supabaseAnonKey) {
    throw new Error('Supabase configuration is missing')
  }

  const configKey = `${supabaseUrl}\0${supabaseAnonKey}`
  if (browserClient && cachedConfigKey === configKey) {
    return browserClient
  }

  browserClient = createBrowserClient(
    supabaseUrl,
    supabaseAnonKey
  )
  cachedConfigKey = configKey
  // Listen from the start: the link can finish before any component is ready.
  browserClient.auth.onAuthStateChange((event, session) => {
    if (event === 'PASSWORD_RECOVERY') {
      recoveredUserId = session?.user.id ?? null
    }
  })
  return browserClient
}

// Database type definitions (will be generated from Supabase)
export type Database = {
  public: {
    Tables: {
      user_profiles: {
        Row: {
          id: string
          preferences: Record<string, unknown>
          created_at: string
          updated_at: string
        }
        Insert: {
          id: string
          preferences?: Record<string, unknown>
        }
        Update: {
          preferences?: Record<string, unknown>
        }
      }
      reports: {
        Row: {
          id: string
          user_id: string | null
          tool_name: string
          category: string
          threat_type: string
          quality_score: number | null
          processing_time_ms: number | null
          markdown_content: string | null
          threat_data: Record<string, unknown> | null
          search_tags: string[]
          created_at: string
          updated_at: string
        }
      }
    }
  }
}
