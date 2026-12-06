# Security Summary

| Reviewed Files | Issues Resolved | Safeguards Verified |
| --- | --- | --- |
| `src/lib/zap/ssrf.ts`, `src/lib/zap/server-http.ts` | Internal network, loopback, cloud metadata, DNS rebinding, and redirect-hop targeting from server-side fetches; silent rewriting of non-app localhost ports (`:8080` -> `:3000`); unbounded memory allocation on large response bodies. | DNS resolution and IP range validation block private, loopback, link-local, unique-local, multicast, and IPv4-mapped addresses across both the initial request and every manual redirect hop (`MAX_REDIRECTS = 5`). Only exact `/api/demo-target` paths on the active workbench host route locally. Response streams abort at `120,000` bytes via `ReadableStream` chunk tracking. |
| `src/lib/zap/request-guard.ts`, `src/app/api/zap/auth/route.ts`, `src/components/zap/ConsentGateModal.tsx` | Unauthenticated open proxy/scanner endpoints, cross-origin requests, missing operator authorization confirmation, and missing server-side context scope enforcement. | Every `/api/zap/*` endpoint enforces same-origin `Origin` validation, requires `X-Workbench-Consent: authorized`, verifies `WORKBENCH_ACCESS_KEY` in constant time (`crypto.timingSafeEqual`) when configured, enforces optional `ALLOWED_SCAN_HOSTS` allowlists and context `includeRegexes`/`excludeRegexes` on the server, and applies per-client sliding-window rate limits. |
| `src/lib/zap/spider-parser.ts`, `src/app/api/zap/spider/route.ts`, `src/app/api/zap/ascan/route.ts` | Fragile regex HTML crawling, silently swallowed crawl failures, shallow single-payload active checks without baselines, and non-cancellable blocking scan requests. | DOM parsing uses `node-html-parser` with `<base>` URL resolution and `robots.txt` discovery; crawl errors emit explicit `crawl_error` events; active scans fetch clean baselines and run boolean differential checks alongside error and reflection probes; both routes stream progress over Server-Sent Events and abort cleanly on client disconnect. |
| `src/lib/gemini.ts`, `src/app/api/zap/explain/route.ts`, `src/lib/zap/report-generator.ts`, `src/lib/zap/storage.ts` | Absence of server-side AI remediation guidance, potentially misleading external scanner branding in reports, and volatile browser-only session state. | Gemini remediation runs strictly on the server using `process.env.GEMINI_API_KEY`; exported XML/HTML/Markdown reports accurately identify `AppSec Workbench` and escape untrusted findings; browser session state persists safely in `localStorage` with bounded message and body caps while operator access keys stay in memory only. |

## PoC Verification

### 1. Server-Side Internal Network & Metadata Protection (Initial + Redirect Hop)
- **Attack Vector:** An untrusted caller submits `http://169.254.169.254/latest/meta-data/` or a public domain that DNS-resolves to `127.0.0.1` (or redirects via `302 Location: http://127.0.0.1/admin`) to `/api/zap/send`.
- **Verification Trace:**
  1. `validateAndResolveTargetUrl` in `src/lib/zap/ssrf.ts` rejects non-HTTP schemes, embedded URL credentials, blocked hostnames (`localhost`, `metadata.google.internal`, `169.254.169.254`), and any literal or DNS-resolved IP matching private/reserved IPv4 or IPv6 ranges (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`, IPv4-mapped `::ffff:*`).
  2. Live `POST /api/zap/send` against `http://169.254.169.254/latest/meta-data/` and `http://localhost:8080/dvwa` returned `HTTP 403` (`"Target host ... is blocked by SSRF policy."`), confirming arbitrary localhost ports are never rewritten to `:3000`.
  3. `executeHttpMessage` in `src/lib/zap/server-http.ts` uses `redirect: "manual"` and re-invokes `validateAndResolveTargetUrl` on each `Location` target before dispatching the next hop.
  4. Unit tests in `src/lib/zap/__tests__/ssrf.test.ts` pass for private IPv4/IPv6 ranges, DNS rebinding mocks, non-rewriting of `localhost:8080`, and scope/allowlist enforcement.

### 2. Operator Consent, Access Key, Scope & Rate-Limit Enforcement
- **Attack Vector:** Automated cross-origin or unconsented script invokes `/api/zap/send`, `/api/zap/spider`, `/api/zap/ascan`, or `/api/zap/explain` directly, or attempts to bypass UI-only scope rules.
- **Verification Trace:**
  1. `guardWorkbenchRequest` in `src/lib/zap/request-guard.ts` rejects mismatched `Origin` headers with `HTTP 403`, missing `X-Workbench-Consent: authorized` with `HTTP 403`, invalid/missing `WORKBENCH_ACCESS_KEY` with `HTTP 401`, and excessive burst traffic with `HTTP 429`.
  2. Live `POST /api/zap/send` without `X-Workbench-Consent` returned `HTTP 403`.
  3. Live `POST /api/zap/send` targeting `/api/demo-target/products` with `excludeRegexes: [".*/products.*"]` returned `HTTP 403` (`"Target URL is outside the configured context scope."`).

### 3. Bounded Response Reading & Report Output Escaping
- **Attack Vector:** Target server streams multi-megabyte HTTP responses to exhaust Node.js memory, or returns `<script>` tags inside probed parameters that later appear in exported HTML/XML reports.
- **Verification Trace:**
  1. `readBoundedResponseText` in `src/lib/zap/server-http.ts` reads `res.body.getReader()` incrementally, truncates cleanly at `120,000` bytes, and cancels the upstream stream via `reader.cancel()`.
  2. `generateZapHtmlReport` and `generateZapXmlReport` in `src/lib/zap/report-generator.ts` entity-encode special characters (`&`, `<`, `>`, `"`, `'`) across all rendered report fields, verified by `src/lib/zap/__tests__/report-generator.test.ts`.
