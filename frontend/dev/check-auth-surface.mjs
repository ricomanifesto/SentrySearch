import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { reportSurfaceSuccess } from './surface-reporter.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const signInPath = resolve(here, '../src/app/auth/signin/page.tsx');
const signUpPath = resolve(here, '../src/app/auth/signup/page.tsx');
const forgotPasswordPath = resolve(here, '../src/app/auth/forgot-password/page.tsx');
const resetPasswordPath = resolve(here, '../src/app/auth/reset-password/page.tsx');
const authFramePath = resolve(here, '../src/components/auth/auth-frame.tsx');
const authGuardPath = resolve(here, '../src/components/auth-guard.tsx');
const authContextPath = resolve(here, '../src/contexts/auth-context.tsx');
const turnstilePath = resolve(here, '../src/components/auth/turnstile-widget.tsx');
const passwordPolicyPath = resolve(here, '../src/lib/password-policy.ts');
const authNextPath = resolve(here, '../src/lib/auth-next.ts');
const settingsPath = resolve(here, '../src/app/settings/page.tsx');
const globalsPath = resolve(here, '../src/app/globals.css');
const layoutPath = resolve(here, '../src/app/layout.tsx');
const navPath = resolve(here, '../src/components/layout/navigation.tsx');

const signIn = await readFile(signInPath, 'utf8');
const signUp = await readFile(signUpPath, 'utf8');
const forgotPassword = await readFile(forgotPasswordPath, 'utf8');
const resetPassword = await readFile(resetPasswordPath, 'utf8');
const authFrame = await readFile(authFramePath, 'utf8');
const authGuard = await readFile(authGuardPath, 'utf8');
const authContext = await readFile(authContextPath, 'utf8');
const turnstile = await readFile(turnstilePath, 'utf8');
const passwordPolicy = await readFile(passwordPolicyPath, 'utf8');
const authNext = await readFile(authNextPath, 'utf8');
const settings = await readFile(settingsPath, 'utf8');
const globals = await readFile(globalsPath, 'utf8');
const layout = await readFile(layoutPath, 'utf8');
const nav = await readFile(navPath, 'utf8');
const combined = `${signIn}\n${signUp}\n${forgotPassword}\n${resetPassword}\n${authFrame}\n${authGuard}\n${settings}\n${turnstile}\n${passwordPolicy}`;

const expectations = [
  {
    name: 'uses a shared auth frame for the unauthenticated boundary',
    source: authFrame,
    pattern: /export function AuthFrame/,
  },
  {
    name: 'uses the shared scenic lookout surface without marketing hero copy',
    source: authFrame,
    pattern: /className="[^"]*\bauth-scene\b[^"]*"/,
    absentPattern: /Source-backed threat intelligence|Generate threat reports/,
  },
  {
    name: 'offers direct sample report access from sign-in',
    source: signIn,
    pattern: /href="\/sample"/,
  },
  {
    name: 'offers direct sample report access from sign-up',
    source: signUp,
    pattern: /href="\/sample"/,
  },
  {
    name: 'uses direct sign-in heading and action copy',
    source: signIn,
    pattern: /title="Sign in"[\s\S]*"Sign in"/,
    absentPattern: /Open your workspace|Open workspace|Analyst access/,
  },
  {
    name: 'uses direct sign-up heading and action copy',
    source: signUp,
    pattern: /title="Sign up"[\s\S]*"Create account"/,
    absentPattern: /Create your workspace|Create workspace/,
  },
  {
    name: 'uses product-specific success copy',
    source: signUp,
    pattern: /Confirm your email/,
  },
  {
    name: 'uses recovery-specific email guidance',
    source: forgotPassword,
    pattern: /notice="Use the newest recovery link/,
  },
  {
    name: 'uses recovery-specific expired-link guidance',
    source: resetPassword,
    pattern: /notice="Request a new recovery link/,
  },
  {
    name: 'uses recovery-specific password-update guidance',
    source: resetPassword,
    pattern: /notice=\{`Your password was changed for \$\{submittedEmail/,
  },
  {
    name: 'keeps sign-in routed through the auth API boundary',
    source: signIn,
    pattern: /signIn\(email, password, captchaToken\)/,
  },
  {
    name: 'keeps sign-up routed through the auth API boundary',
    source: signUp,
    pattern: /signUp\(email, password, name, captchaToken\)/,
  },
  {
    name: 'returns signup confirmations to the current app',
    source: authContext,
    pattern: /emailRedirectTo: `\$\{window\.location\.origin\}\/auth\/signin`/,
  },
  {
    name: 'offers password recovery from sign-in',
    source: signIn,
    pattern: /href="\/auth\/forgot-password"[\s\S]*Forgot password\?/,
  },
  {
    name: 'requests recovery through the auth API boundary',
    source: forgotPassword,
    pattern: /requestPasswordReset\(email, captchaToken\)/,
  },
  {
    name: 'updates recovered passwords through the auth API boundary',
    source: resetPassword,
    pattern: /updatePassword\(password\)/,
  },
  {
    name: 'uses the supported Supabase recovery request',
    source: authContext,
    pattern: /resetPasswordForEmail\(email,[\s\S]*\/auth\/reset-password/,
  },
  {
    name: 'requires a server-verified CAPTCHA token for public auth calls',
    source: authContext,
    pattern: /signUp[\s\S]*captchaToken[\s\S]*signInWithPassword[\s\S]*captchaToken[\s\S]*resetPasswordForEmail[\s\S]*captchaToken/,
  },
  {
    name: 'renders Cloudflare Turnstile through the canonical script',
    source: turnstile,
    pattern: /https:\/\/challenges\.cloudflare\.com\/turnstile\/v0\/api\.js\?render=explicit/,
  },
  {
    name: 'fails closed when the public Turnstile key is unavailable',
    source: turnstile,
    pattern: /if \(!siteKey\)[\s\S]*security check is unavailable/,
  },
  {
    name: 'protects sign-in, sign-up, and password recovery forms',
    source: `${signIn}\n${signUp}\n${forgotPassword}`,
    pattern: /action="signin"[\s\S]*action="signup"[\s\S]*action="password_reset"/,
  },
  {
    name: 'matches the production password policy',
    source: passwordPolicy,
    pattern: /password\.length >= 12[\s\S]*\/\[a-z\]\/[\s\S]*\/\[A-Z\]\/[\s\S]*\/\[0-9\]\//,
  },
  {
    name: 'uses the supported Supabase password update',
    source: authContext,
    pattern: /updateUser\(\{ password \}\)/,
  },
  {
    name: 'keeps accessible error alert semantics',
    source: combined,
    pattern: /role="alert"/,
  },
  {
    name: 'uses product-specific protected-route boundary copy',
    source: authGuard,
    pattern: /Sign in to review saved intelligence/,
  },
  {
    name: 'preserves protected-route intent through sign-in',
    source: authGuard,
    pattern: /\/auth\/signin\?next=\$\{encodeURIComponent\(nextPath\)\}/,
  },
  {
    name: 'returns sign-in to a validated internal destination',
    source: signIn,
    pattern: /getSafeNextPath/,
  },
  {
    name: 'rejects external auth return destinations',
    source: authNext,
    pattern: /url\.origin !== origin/,
  },
  {
    name: 'lets Turnstile follow the active color scheme',
    source: turnstile,
    pattern: /theme: "auto"/,
  },
  {
    name: 'pins Turnstile to the page language',
    source: turnstile,
    pattern: /language: "en-US"/,
  },
  {
    name: 'keeps the guarded loading boundary on shared theme tokens',
    source: authGuard,
    absentPattern: /#f7f7f3|#171915|#d8d9ce|#c8c9bd|#20231f|#5d6458/,
  },
  {
    name: 'uses accessible workspace access loading semantics',
    source: authGuard,
    pattern: /role="status"[\s\S]*aria-label="Checking workspace access"/,
  },
  {
    name: 'keeps required form controls',
    source: combined,
    pattern: /required/,
  },
  {
    name: 'removes generic placeholder identities',
    source: combined,
    absentPattern: /John Doe|john@example\.com/,
  },
  {
    name: 'removes old generic auth headings',
    source: combined,
    absentPattern: /Sign in to SentrySearch|Create your account|Authentication Required/,
  },
  {
    name: 'accepts regular email addresses in account copy',
    source: combined,
    absentPattern: /Work email|analyst@company\.com/,
  },
  {
    name: 'does not rely on the old stock gray auth background',
    source: combined,
    absentPattern: /bg-gray-50/,
  },
  {
    name: 'uses open borderless framing on phones and a thin small-radius tinted panel on desktop',
    source: authFrame,
    pattern: /auth-panel border-0 bg-transparent p-0 sm:rounded-md sm:border sm:border-\[var\(--sheet-border\)\] sm:bg-\[var\(--sheet-bg\)\] sm:p-5/,
    absentPattern: /rounded-2xl|shadow-sm/,
  },
  {
    name: 'declares the auth entry surface contract',
    source: authFrame,
    pattern: /data-surface="auth-entry"/,
  },
  {
    name: 'omits the promotional trust-signal card grid and ornamental eyebrow',
    source: authFrame,
    absentPattern: /auth-trust-signals|trustSignals|Source-first analysis|Saved review queue|Private workspace|\beyebrow\b/,
  },
  {
    name: 'renders the task heading as a compact h1 without hero display scale',
    source: authFrame,
    pattern: /<h1[\s\S]*id="auth-panel-title"[\s\S]*text-2xl/,
    absentPattern: /text-4xl|text-5xl/,
  },
  {
    name: 'uses a single compact centered panel with responsive spacing',
    source: authFrame,
    pattern: /max-w-md[\s\S]*px-4 pt-3[\s\S]*sm:pt-8/,
    absentPattern: /lg:grid-cols-|max-w-6xl/,
  },
  {
    name: 'shares the daylight lookout scene with auth screens',
    source: globals,
    pattern: /\.auth-scene,\s*\n\.landing-hero\s*\{[^}]*url\(['"]?\/lookout-day\.webp['"]?\)/,
  },
  {
    name: 'shares the dark lookout scene with auth screens',
    source: globals,
    pattern: /\.dark \.auth-scene,\s*\n\.dark \.landing-hero\s*\{[^}]*url\(['"]?\/lookout-night\.webp['"]?\)/,
  },
  {
    name: 'ties the auth scene height to the actual navbar height token without bottom main padding leak',
    source: globals,
    pattern: /--nav-height:\s*3\.5rem;[\s\S]*\.auth-scene\s*\{[^}]*min-height:\s*calc\(100dvh - var\(--nav-height\) - 1px\)/s,
  },
  {
    name: 'matches the actual navbar height class to the --nav-height token',
    source: nav,
    pattern: /flex h-14 justify-between/,
  },
  {
    name: 'keeps root main free of global bottom padding that leaks beneath scenic views',
    source: layout,
    absentPattern: /<main[^>]*pb-8/,
  },
  {
    name: 'reserves lookout clearance and compact short-desktop spacing for auth content',
    source: globals,
    pattern: /\.auth-scene-content\s*\{[^}]*padding-bottom:/s,
  },
  {
    name: 'tightens desktop block spacing on shorter viewports',
    source: globals,
    pattern: /@media \(width >= 64rem\) and \(height <= 800px\)/,
  },
  {
    name: 'centers the 300px security widget without clipping on narrow phones',
    source: globals,
    pattern: /\.auth-panel \[aria-label=['"]Security check['"]\]\s*\{[^}]*300px[^}]*50% - 150px/s,
  },
  {
    name: 'keeps light auth surfaces out of global dark-mode inversion',
    source: globals,
    absentPattern: /prefers-color-scheme:\s*dark/,
  },
  {
    name: 'defines shared auth field styling at least 16px on phones',
    source: authFrame,
    pattern: /export const authFieldClass =[\s\S]*\btext-base\b/,
  },
  {
    name: 'binds shared authFieldClass on sign-in inputs',
    source: signIn,
    pattern: /className=\{authFieldClass\}/,
  },
  {
    name: 'binds shared authFieldClass on sign-up inputs',
    source: signUp,
    pattern: /className=\{authFieldClass\}/,
  },
  {
    name: 'binds shared authFieldClass on forgot-password inputs',
    source: forgotPassword,
    pattern: /className=\{authFieldClass\}/,
  },
  {
    name: 'binds shared authFieldClass on reset-password inputs',
    source: resetPassword,
    pattern: /className=\{authFieldClass\}/,
  },
  {
    name: 'keeps recovery screens free of sample-report links',
    source: `${forgotPassword}\n${resetPassword}`,
    absentPattern: /href="\/sample"/,
  },
];

const failures = expectations.filter(({ source, pattern, absentPattern }) => {
  if (pattern && !pattern.test(source)) {
    return true;
  }

  if (absentPattern && absentPattern.test(source)) {
    return true;
  }

  return false;
});

if (failures.length > 0) {
  console.error('Auth surface contract check failed:');
  for (const failure of failures) {
    console.error(`- ${failure.name}`);
  }
  process.exit(1);
}

reportSurfaceSuccess('Auth', expectations.length);
