# AppSec Workbench

A Next.js App Router web application security testing workbench rewritten from OWASP ZAP concepts for educational security labs and authorized application assessments.

## Core Capabilities

- **Authorized Testing Gate & Operator Key**: Explicit confirmation modal and server-side consent verification (`X-Workbench-Consent`), plus optional `WORKBENCH_ACCESS_KEY` authentication, rate limiting, and `ALLOWED_SCAN_HOSTS` target allowlisting.
- **SSRF-Hardened Server Fetcher**: DNS resolution checks blocking loopback, private IPv4/IPv6 ranges, and link-local metadata endpoints across every redirect hop, plus streaming response size limits (`120 KB`).
- **DOM Spider Crawler & SSE Progress**: HTML parsing via `node-html-parser` (`<base>`, forms, scripts, iframes, `robots.txt`) with real-time Server-Sent Events progress streaming, error tracking, and scan cancellation.
- **Passive & Differential Active Scanner**: Client-side passive header/cookie/CSRF/token inspection alongside server-side baseline comparison, boolean differential SQLi probes, and multi-context XSS checks.
- **AI Remediation Guidance**: Server-side Gemini integration (`@google/genai`) analyzing selected findings to explain root causes, exploitation mechanics, and concrete code-level fixes.
- **Site Tree, History Inspector, Breakpoints & Export**: Hierarchical site map with scope controls, raw/split/hex HTTP traffic inspector, live request breakpoints, local session persistence, and HTML/XML/Markdown/JSON report exports.

## Environment Configuration

Copy `.env.example` to `.env.local` and configure as needed:

```bash
GEMINI_API_KEY=           # Required for AI remediation guidance (/api/zap/explain)
WORKBENCH_ACCESS_KEY=     # Optional operator key protecting proxy/scan endpoints
ALLOWED_SCAN_HOSTS=       # Optional comma-separated host allowlist (e.g. demo.example.com)
ALLOW_LOCAL_SCAN_TARGETS= # Set to "true" only in trusted local lab environments
```

## Development & Testing

```bash
npm install
npm run test       # Run Vitest unit tests
npm run typecheck  # Run TypeScript check
npm run lint       # Run ESLint
npm run dev        # Start development server on port 3000
```

## License & Attribution

Licensed under the **Apache License 2.0** (see `LICENSE` and `LEGALNOTICE.md`).
This application is a clean-room Next.js/TypeScript rewrite inspired by workflows from OWASP Zed Attack Proxy (ZAP), restructured and hardened as **AppSec Workbench** with independent scanning rules, server-side SSRF protections, and Gemini remediation integration.
