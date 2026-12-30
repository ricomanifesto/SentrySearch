"use client"

import { useReducer, useState } from "react"
import Link from "next/link"
import { useAuth } from "@/contexts/auth-context"
import {
  AuthFrame,
  AuthNotice,
  authFieldClass,
  authLinkClass,
  authPrimaryButtonClass,
} from "@/components/auth/auth-frame"
import { meetsPasswordPolicy, passwordPolicySummary } from "@/lib/password-policy"
import { getRecoveredUserId } from "@/lib/supabase"
import {
  authFormReducer,
  canSubmitAuthForm,
  createAuthFormState,
  hasUnusedRecoveryLink,
  resolveResetPasswordAccessState,
} from "@/lib/auth-form-machine"

export default function ResetPassword() {
  const [password, setPassword] = useState("")
  const [confirmPassword, setConfirmPassword] = useState("")
  const [submittedEmail, setSubmittedEmail] = useState<string>()
  const [formState, dispatch] = useReducer(
    authFormReducer,
    { requiresCaptcha: false },
    createAuthFormState,
  )
  const { user, loading: authLoading, updatePassword } = useAuth()

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault()

    if (password !== confirmPassword) {
      dispatch({ type: "VALIDATION_FAILED", error: "Those passwords don't match." })
      return
    }

    if (!meetsPasswordPolicy(password)) {
      dispatch({ type: "VALIDATION_FAILED", error: passwordPolicySummary })
      return
    }

    if (!canSubmitAuthForm(formState)) {
      return
    }

    // Another tab can change the account while this one is being updated.
    setSubmittedEmail(user?.email)
    dispatch({ type: "SUBMIT_START" })

    try {
      const { error, email } = await updatePassword(password)

      if (error) {
        dispatch({ type: "SUBMIT_FAILED", error: error.message })
      } else {
        setSubmittedEmail(email)
        dispatch({ type: "SUBMIT_SUCCEEDED" })
      }
    } catch {
      dispatch({ type: "SUBMIT_FAILED", error: "Something went wrong. Try again." })
    }
  }

  // On a slow connection the router can put a link that worked back in the address.
  const linkUnused =
    typeof window !== "undefined" &&
    hasUnusedRecoveryLink(window.location.href) &&
    getRecoveredUserId() !== user?.id
  const accessState = resolveResetPasswordAccessState(authLoading, Boolean(user), linkUnused)

  if (accessState === "checking") {
    return (
      <AuthFrame
        title="Checking your recovery link"
        footer={<span>Keep this page open while the link is verified.</span>}
      >
        <div role="status" className="text-sm leading-6 text-zinc-600">
          Checking recovery access…
        </div>
      </AuthFrame>
    )
  }

  if (accessState === "unavailable") {
    return (
      <AuthNotice
        title="Recovery link unavailable"
        description="This link has expired or is invalid."
        actionHref="/auth/forgot-password"
        actionLabel="Request a new link"
        notice="Request a new recovery link and open it in this browser."
        primaryAction
      />
    )
  }

  if (formState.status === "succeeded") {
    return (
      <AuthNotice
        title="Password updated"
        actionHref="/dashboard"
        actionLabel="Continue to dashboard"
        notice={`Your password was changed for ${submittedEmail || "this account"}.`}
        primaryAction
      />
    )
  }

  const isSubmitting = formState.status === "submitting"
  const accountEmail = isSubmitting ? submittedEmail : user?.email

  return (
    <AuthFrame
      title="Choose a new password"
      description={accountEmail ? `This changes the password for ${accountEmail}.` : undefined}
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
          <label htmlFor="password" className="block text-sm font-medium text-zinc-800">
            New password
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
            placeholder="Create a new password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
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
            Confirm new password
          </label>
          <input
            id="confirmPassword"
            name="confirmPassword"
            type="password"
            autoComplete="new-password"
            minLength={12}
            required
            className={authFieldClass}
            placeholder="Repeat your new password"
            value={confirmPassword}
            onChange={(event) => setConfirmPassword(event.target.value)}
          />
        </div>

        <button
          type="submit"
          disabled={!canSubmitAuthForm(formState)}
          className={authPrimaryButtonClass}
        >
          {isSubmitting ? "Updating password…" : "Update password"}
        </button>
      </form>
    </AuthFrame>
  )
}
