"use client"

import { useCallback, useEffect, useReducer, useState } from "react"
import { useRouter } from "next/navigation"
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
import { meetsPasswordPolicy, passwordPolicySummary } from "@/lib/password-policy"
import {
  authFormReducer,
  canSubmitAuthForm,
  createAuthFormState,
} from "@/lib/auth-form-machine"

export default function SignUp() {
  const [name, setName] = useState("")
  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [confirmPassword, setConfirmPassword] = useState("")
  const [formState, dispatch] = useReducer(
    authFormReducer,
    { requiresCaptcha: true },
    createAuthFormState,
  )
  const { signUp, user } = useAuth()
  const router = useRouter()

  const handleCaptchaChange = useCallback((token: string | null) => {
    dispatch({ type: "CAPTCHA_CHANGED", token })
  }, [])

  const handleCaptchaError = useCallback(() => {
    dispatch({ type: "CAPTCHA_ERROR" })
  }, [])

  useEffect(() => {
    if (user) {
      router.push("/dashboard")
    }
  }, [user, router])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()

    if (password !== confirmPassword) {
      dispatch({ type: "VALIDATION_FAILED", error: "Those passwords don't match." })
      return
    }

    if (!meetsPasswordPolicy(password)) {
      dispatch({ type: "VALIDATION_FAILED", error: passwordPolicySummary })
      return
    }

    const captchaToken = formState.captchaToken
    if (!captchaToken) {
      dispatch({
        type: "VALIDATION_FAILED",
        error: "Complete the security check before signing up.",
      })
      return
    }

    if (!canSubmitAuthForm(formState)) {
      return
    }

    dispatch({ type: "SUBMIT_START" })

    try {
      const { error } = await signUp(email, password, name, captchaToken)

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
        title="Confirm your email"
        description="Open the confirmation link in your inbox to activate your account."
        actionHref="/auth/signin"
        actionLabel="Return to sign in"
      />
    )
  }

  const isSubmitting = formState.status === "submitting"

  return (
    <AuthFrame
      title="Sign up"
      description="Generate and save threat reports."
      footer={
        <div className="space-y-1">
          <p>
            Already have an account?{" "}
            <Link href="/auth/signin" className={authLinkClass}>
              Sign in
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
          <label htmlFor="name" className="block text-sm font-medium text-zinc-800">
            Name
          </label>
          <input
            id="name"
            name="name"
            type="text"
            autoComplete="name"
            required
            className={authFieldClass}
            placeholder="Your name"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>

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
          <label htmlFor="password" className="block text-sm font-medium text-zinc-800">
            Password
          </label>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="new-password"
            minLength={12}
            required
            aria-describedby="password-policy"
            className={authFieldClass}
            placeholder="Create a password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <p id="password-policy" className="mt-1 text-sm leading-5 text-zinc-700 sm:text-zinc-600">
            {passwordPolicySummary}
          </p>
        </div>

        <div>
          <label
            htmlFor="confirmPassword"
            className="block text-sm font-medium text-zinc-800"
          >
            Confirm password
          </label>
          <input
            id="confirmPassword"
            name="confirmPassword"
            type="password"
            autoComplete="new-password"
            minLength={12}
            required
            className={authFieldClass}
            placeholder="Repeat your password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
          />
        </div>

        <TurnstileWidget
          action="signup"
          onTokenChange={handleCaptchaChange}
          onError={handleCaptchaError}
          resetKey={formState.captchaResetKey}
        />

        <button
          type="submit"
          disabled={!canSubmitAuthForm(formState)}
          className={authPrimaryButtonClass}
        >
          {isSubmitting ? "Creating account…" : "Create account"}
        </button>
      </form>
    </AuthFrame>
  )
}
