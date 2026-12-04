"use client"

import { useCallback, useReducer, useState } from "react"
import Link from "next/link"
import { useAuth } from "@/contexts/AuthContext"
import { AuthFrame, AuthNotice } from "@/components/auth/AuthFrame"
import { TurnstileWidget } from "@/components/auth/TurnstileWidget"
import {
  authFormReducer,
  canSubmitAuthForm,
  createAuthFormState,
} from "@/lib/auth-form-machine"

const fieldClass =
  "mt-2 block h-11 w-full rounded-lg border border-zinc-300 bg-white px-3 text-sm text-zinc-950 outline-none transition-colors placeholder:text-zinc-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-100"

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
        description="If an account exists for that email, we sent a password recovery link. Open it in this browser to choose a new password."
        actionHref="/auth/signin"
        actionLabel="Return to sign in"
        notice="Use the newest recovery link if you request more than one."
      />
    )
  }

  const isSubmitting = formState.status === "submitting"

  return (
    <AuthFrame
      eyebrow="Account recovery"
      title="Reset your password"
      description="Enter the email you used for SentrySearch. We will send a secure recovery link if an account exists."
      footer={
        <Link
          href="/auth/signin"
          className="font-medium text-blue-700 underline-offset-4 hover:underline"
        >
          Return to sign in
        </Link>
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
            onChange={(event) => setEmail(event.target.value)}
          />
        </div>

        <TurnstileWidget
          action="password_reset"
          onTokenChange={handleCaptchaChange}
          resetKey={formState.captchaResetKey}
        />

        <button
          type="submit"
          disabled={!canSubmitAuthForm(formState)}
          className="flex h-11 w-full items-center justify-center rounded-lg bg-zinc-950 px-4 text-sm font-medium text-white transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-950 focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-60"
        >
          {isSubmitting ? "Sending recovery link…" : "Send recovery link"}
        </button>
      </form>
    </AuthFrame>
  )
}
