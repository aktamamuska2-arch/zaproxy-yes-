# ZAP Web Security Workbench

A Next.js App Router rewrite of core OWASP Zed Attack Proxy (ZAP) web application security testing workflows.

## Ported Features

- **Quick Start & Automated Scan**: Run server-side Spider crawling + Passive analysis + Policy-driven Active scanning against any HTTP/HTTPS URL or the built-in `/api/demo-target` vulnerable storefront.
- **Sites Tree (`SiteMap`)**: Hierarchical site map organized by host, path segments, and HTTP methods with inline High/Medium risk counters and scope toggles.
- **HTTP History & Request/Response Inspector**: Filterable traffic log with Split Headers/Body, Raw HTTP, Parameters table, Hex dump, analyst notes, and custom tags.
- **Manual Request Editor & Resend**: Craft or replay custom HTTP requests with editable methods, headers, and bodies.
- **Alerts & Triage**: Risk-grouped vulnerability viewer with CWE/WASC metadata, evidence, remediation guidance, False Positive/Confirmed triage, manual alert creation, and deletion.
- **Active Scan & Scan Policies**: Policy manager (`Default Policy`, `API-Minimal`, `St-Low-Th-Med`, `St-High-Th-High`) with configurable per-rule Threshold and Strength, Passive Scan rule toggles, and Regex Auto-Tagging.
- **HTTP Breakpoints**: Rule-based request interception allowing live editing before dispatch.
- **Parameters & HTTP Sessions**: Aggregated URL/Form/JSON/Cookie parameter discovery and session token tracking.
- **Report Export**: Export findings in `OWASPZAPReport` XML, HTML, Markdown, and JSON formats.

## Development

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).
