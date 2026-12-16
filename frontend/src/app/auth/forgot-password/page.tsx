"use client"

import { useCallback, useReducer, useState } from "react"
import Link from "next/link"
import { useAuth } from "@/contexts/auth-context"
import {
  AuthFrame,
  AuthNotice,
  authFieldClass,
  authLinkClass,
  authPrimaryButtonClass,
} from "@/components/auth/auth-frame"
import { TurnstileWidget } from "@/components/auth/turnstile-widget"
import {
  authFormReducer,
  canSubmitAuthForm,
  createAuthFormState,
} from "@/lib/auth-form-machine"

export default function ForgotPassword() {
  const [email, setEmail] = useState("")
  const [formState, dispatch] = useReducer(
    authFormReducer,
    { requiresCaptcha: true },
    createAuthFormState,
  )
  const { requestPasswordReset } = useAuth()

  const handleCaptchaChange = useCallback((token: string | null) => {
    dispatch({ type: "CAPTCHA_CHANGED", token })
  }, [])

  const handleCaptchaError = useCallback(() => {
    dispatch({ type: "CAPTCHA_ERROR" })
  }, [])

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault()

    const captchaToken = formState.captchaToken
    if (!captchaToken) {
      dispatch({
        type: "VALIDATION_FAILED",
        error: "Complete the security check before requesting a recovery link.",
      })
      return
    }

    if (!canSubmitAuthForm(formState)) {
      return
    }

    dispatch({ type: "SUBMIT_START" })

    try {
      const { error } = await requestPasswordReset(email, captchaToken)

      if (error) {
        dispatch({ type: "SUBMIT_FAILED", error: error.message })
      } else {
        dispatch({ type: "SUBMIT_SUCCEEDED" })
      }
    } catch {
      dispatch({ type: "SUBMIT_FAILED", error: "Something went wrong. Try again." })
    }
  }

  if (formState.status === "succeeded") {
    return (
      <AuthNotice
        title="Check your email"
        description="If an account exists for that email, we sent a recovery link."
        actionHref="/auth/signin"
        actionLabel="Return to sign in"
        notice="Use the newest recovery link and open it in this browser."
      />
    )
  }

  const isSubmitting = formState.status === "submitting"

  return (
    <AuthFrame
      title="Reset your password"
      description="If that email matches an account, we’ll send you a recovery link."
      footer={
        <Link href="/auth/signin" className={authLinkClass}>
          Return to sign in
        </Link>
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
            onChange={(event) => setEmail(event.target.value)}
          />
        </div>

        <TurnstileWidget
          action="password_reset"
          onTokenChange={handleCaptchaChange}
          onError={handleCaptchaError}
          resetKey={formState.captchaResetKey}
        />

        <button
          type="submit"
          disabled={!canSubmitAuthForm(formState)}
          className={authPrimaryButtonClass}
        >
          {isSubmitting ? "Sending recovery link…" : "Send recovery link"}
        </button>
      </form>
    </AuthFrame>
  )
}
