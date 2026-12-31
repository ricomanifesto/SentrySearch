# Security Policy

## Reporting a Vulnerability

Do not report security vulnerabilities through public GitHub Issues, Discussions, pull requests, or comments.

Use one of these private reporting channels:

1. **GitHub Private Vulnerability Reporting:** Submit a private advisory via [Report a vulnerability](https://github.com/ricomanifesto/SentrySearch/security/advisories/new) on this repository's Security tab.
2. **Email:** Send a report to [security@ricomanifesto.com](mailto:security@ricomanifesto.com) with `SentrySearch security report` in the subject line. If sensitive evidence requires additional precautions, send a brief summary first to coordinate transfer.

Include the following when possible:

- The affected URL, API route, file, or commit SHA
- The affected component and runtime or browser environment
- Reproduction steps or a minimal proof of concept using synthetic report data
- The expected behavior and observed security impact
- Any known workarounds or mitigations

Do not include real API keys, tokens, session cookies, private workspace content, personal data, or credentials in your report. Use redacted placeholders or disposable synthetic values.

## Scope

This policy covers `https://sentrysearch.ricomanifesto.com/` (including `/`, `/sample`, `/sandbox`, `/sample.md`, and `/llms.txt`), the FastAPI backend, authentication and workspace isolation, source-fetch admissibility controls, and repository build and evaluation tooling.

**Safe testing:** Reproduce issues locally or against the read-only `/sandbox` synthetic fixtures whenever possible. Do not perform automated load testing, denial-of-service probes, credential stuffing, or high-volume requests that exhaust upstream model or search provider quotas against the live service.

Vulnerabilities in third-party software, malware families, or CVEs referenced inside generated threat profiles are outside this scope and should be reported to the affected vendor.

## What to Expect

The maintainer reviews reports on a best-effort basis, determines scope, and coordinates remediation and disclosure when appropriate. Please allow reasonable time for investigation and deployment before publishing details that could put users or live services at risk.

Security fixes are prepared against the `main` branch and rolled forward to production; fixes are not guaranteed for older commits or historical snapshots.

For reproducible non-security bugs in this repository, open an issue in [GitHub Issues](https://github.com/ricomanifesto/SentrySearch/issues).
