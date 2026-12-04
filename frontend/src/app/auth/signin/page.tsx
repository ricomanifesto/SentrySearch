"use client"

import { useCallback, useEffect, useReducer, useState } from "react"
import { useRouter } from "next/navigation"
import Link from "next/link"
import { useAuth } from "@/contexts/AuthContext"
import { AuthFrame } from "@/components/auth/AuthFrame"
import { TurnstileWidget } from "@/components/auth/TurnstileWidget"
import { getSafeNextPath } from "@/lib/auth-next"
import {
  authFormReducer,
  canSubmitAuthForm,
  createAuthFormState,
} from "@/lib/auth-form-machine"

const fieldClass =
  "mt-2 block h-11 w-full rounded-lg border border-zinc-300 bg-white px-3 text-sm text-zinc-950 outline-none transition-colors placeholder:text-zinc-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-100"

function getSignInDestination() {
  if (typeof window === "undefined") return "/dashboard"
  return getSafeNextPath(new URLSearchParams(window.location.search).get("next"))
}

export default function SignIn() {
  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [formState, dispatch] = useReducer(
    authFormReducer,
    { requiresCaptcha: true },
    createAuthFormState,
  )
  const { signIn, user } = useAuth()
  const router = useRouter()

  const handleCaptchaChange = useCallback((token: string | null) => {
    dispatch({ type: "CAPTCHA_CHANGED", token })
  }, [])

  useEffect(() => {
    if (user) {
      router.replace(getSignInDestination())
    }
  }, [user, router])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()

    const captchaToken = formState.captchaToken
    if (!captchaToken) {
      dispatch({
        type: "VALIDATION_FAILED",
        error: "Complete the security check before opening your workspace.",
      })
      return
    }

    if (!canSubmitAuthForm(formState)) {
      return
    }

    dispatch({ type: "SUBMIT_START" })

    try {
      const { error } = await signIn(email, password, captchaToken)

      if (error) {
        dispatch({ type: "SUBMIT_FAILED", error: error.message })
      } else {
        dispatch({ type: "SUBMIT_SUCCEEDED" })
        router.replace(getSignInDestination())
      }
    } catch {
      dispatch({ type: "SUBMIT_FAILED", error: "Something went wrong. Try again." })
    }
  }

  const isSubmitting = formState.status === "submitting"

  return (
    <AuthFrame
      eyebrow="Analyst access"
      title="Open your workspace"
      description="Continue reviewing saved reports, source context, and generated threat intelligence from one account."
      footer={
        <p>
          New to SentrySearch?{" "}
          <Link
            href="/auth/signup"
            className="font-medium text-blue-700 underline-offset-4 hover:underline"
          >
            Create a workspace
          </Link>
        </p>
      }
    >
      <form className="space-y-5" onSubmit={handleSubmit}>
        {formState.status === "failed" && (
          <div
            role="alert"
            className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800"
          >
            {formState.error}
          </div>
        )}

        <div>
          <label htmlFor="email" className="block text-sm font-medium text-zinc-800">
            Email
          </label>
          <input
            id="email"
            name="email"
            type="email"
            autoComplete="email"
            required
            className={fieldClass}
            placeholder="you@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </div>

        <div>
          <div className="flex items-center justify-between gap-4">
            <label htmlFor="password" className="block text-sm font-medium text-zinc-800">
              Password
            </label>
            <Link
              href="/auth/forgot-password"
              className="text-sm font-medium text-blue-700 underline-offset-4 hover:underline"
            >
              Forgot password?
            </Link>
          </div>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
            className={fieldClass}
            placeholder="Enter your workspace password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>

        <TurnstileWidget
          action="signin"
          onTokenChange={handleCaptchaChange}
          resetKey={formState.captchaResetKey}
        />

        <button
          type="submit"
          disabled={!canSubmitAuthForm(formState)}
          className="flex h-11 w-full items-center justify-center rounded-lg bg-zinc-950 px-4 text-sm font-medium text-white transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-950 focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-60"
        >
          {isSubmitting ? "Opening workspace…" : "Open workspace"}
        </button>
      </form>
    </AuthFrame>
  )
}
