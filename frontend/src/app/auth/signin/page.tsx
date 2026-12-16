"use client"

import { useCallback, useEffect, useReducer, useState } from "react"
import { useRouter } from "next/navigation"
import Link from "next/link"
import { useAuth } from "@/contexts/auth-context"
import {
  AuthFrame,
  authFieldClass,
  authLinkClass,
  authPrimaryButtonClass,
} from "@/components/auth/auth-frame"
import { TurnstileWidget } from "@/components/auth/turnstile-widget"
import { getSafeNextPath } from "@/lib/auth-next"
import {
  authFormReducer,
  canSubmitAuthForm,
  createAuthFormState,
} from "@/lib/auth-form-machine"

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

  const handleCaptchaError = useCallback(() => {
    dispatch({ type: "CAPTCHA_ERROR" })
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
        error: "Complete the security check before signing in.",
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
      title="Sign in"
      description="Start a report or open a saved one."
      footer={
        <div className="space-y-1">
          <p>
            Need an account?{" "}
            <Link href="/auth/signup" className={authLinkClass}>
              Sign up
            </Link>
          </p>
          <p>
            <Link href="/sample" className={authLinkClass}>
              Read the sample report
            </Link>
          </p>
        </div>
      }
    >
      <form className="space-y-3" onSubmit={handleSubmit}>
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
            className={authFieldClass}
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
            <Link href="/auth/forgot-password" className={`text-sm ${authLinkClass}`}>
              Forgot password?
            </Link>
          </div>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
            className={authFieldClass}
            placeholder="Enter your password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>

        <TurnstileWidget
          action="signin"
          onTokenChange={handleCaptchaChange}
          onError={handleCaptchaError}
          resetKey={formState.captchaResetKey}
        />

        <button
          type="submit"
          disabled={!canSubmitAuthForm(formState)}
          className={authPrimaryButtonClass}
        >
          {isSubmitting ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </AuthFrame>
  )
}
