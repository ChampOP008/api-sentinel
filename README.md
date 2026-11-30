# API Sentinel — API Discovery & Security Auditor

Built by **Abhay Dinesh Naik** ([@ChampOP008](https://github.com/ChampOP008)).

API Sentinel is a browser-based defensive cybersecurity tool for discovering API surfaces from HAR/network traces, auditing live public endpoints and OWASP security headers, inspecting JWT tokens locally, and exporting structured security reports.

## Features
- **HAR / Network Trace Endpoint Discovery**: Upload or load sample `.har` captures to extract, deduplicate, and classify `XHR`/`Fetch` API routes, HTTP methods, query parameters, and auth headers.
- **Live Endpoint & Header Audit**: Probe public CORS-enabled endpoints (e.g., `https://api.github.com/users/ChampOP008`) to inspect response status, latency, and security headers.
- **Local JWT Inspector**: Decode JWT headers and claims 100% client-side and detect weak algorithms (`alg: none`), missing `exp`, or sensitive payload fields.
- **Exportable Audit Report**: Download findings as JSON or Markdown.

## Run Locally
```bash
npm install
npm run dev
```
