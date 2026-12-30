# SentrySearch Frontend

This directory contains the SentrySearch web app. Public pages explain the product and show a sample report. Signed-in pages provide report generation, review, search, export, analytics, and account settings.

## Run It

You need Node.js 22.23.4 and a SentrySearch API running on `http://localhost:8001`.

```bash
npm ci
cp .env.example .env.local
npm run dev
```

Open `http://localhost:3000`.

Set these values in `.env.local`:

```bash
NEXT_PUBLIC_API_URL=http://localhost:8001
NEXT_PUBLIC_SUPABASE_URL=https://your-project.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=your_supabase_anon_key
NEXT_PUBLIC_TURNSTILE_SITE_KEY=your_public_turnstile_site_key
```

Supabase provides sign-in and session handling. Cloudflare Turnstile protects account creation. All browser calls to protected API routes include the current Supabase access token.

## Main Routes

- `/` shows the public product overview.
- `/sample` links directly to observed use, detection, and mitigation in the sample report.
- `/sandbox` lets you review synthetic profiles in your browser. From either preview, only the subject goes to the editable `/generate` form.
- `/auth/*`: sign-up, sign-in, password reset, and recovery.
- `/generate`: create a threat profile.
- `/reports` and `/reports/[id]`: search, filter, inspect, retry evaluation, and delete saved reports.
- `/export`: prepare accepted report evidence packages with judgment history.
- `/analytics`: review volume, content quality, unresolved work, threat mix, activity, and authoring-route performance.
- `/settings`: view workspace identity, access posture, and generation policy.

## Checks

The browser tests in `npm test` use a local installation of Google Chrome. Set `CHROME_PATH` to use a different Chromium executable. They run with synthetic data and require no API server or credentials.

```bash
npm run check:surface-coverage
npm test
npm run lint
npm run format:check
npm run typecheck
npm run deadcode
npm run duplicates
npm run build
```

`check:surface-coverage` verifies that each product route keeps its required content and controls. `npm test` runs `npm run test:experience` with c8. It discovers all `.test.ts` and `.test.tsx` files under `dev/`. The aggregate minimums across `src/` include unexecuted TypeScript and TSX files. Lines and statements must reach 65%, branches 75%, and functions 80%.

Prettier checks `dev/regressions/`, the ESLint configuration, and the package manifest. Run `npm run format` to format that scope. Knip checks for unused files, dependency problems, and circular imports. jscpd checks `src/` for duplicated lines with a 1.25% limit.

## Stack

- Next.js 16 with the App Router
- React 19 and TypeScript
- Tailwind CSS 4
- TanStack Query for server state
- Axios for API requests
- Supabase for browser authentication

## Vercel

Deploy this directory as the Vercel project root and add the four public environment variables shown above. Set `NEXT_PUBLIC_API_URL` to the deployed FastAPI origin, such as `https://your-api-domain.com`, instead of the local value. Production builds run `npm run build` and write the Next.js output to `.next`. The build uses Turbopack so that Vercel can keep the address of every script, style and font that did not change. A browser then downloads only the changed files after a deployment. A webpack build gives every file a new address each time.
