<div align="center">

# 🛡️ API Sentinel

**Browser-Based API Discovery, OWASP Security Header Audit & Local JWT Inspector**

[![Live Demo](https://img.shields.io/badge/Live_Demo-api--sentinel--abhay.netlify.app-00C7B7?style=for-the-badge&logo=netlify&logoColor=white)](https://api-sentinel-abhay.netlify.app)
[![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-v4-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![OWASP API](https://img.shields.io/badge/Focus-OWASP_API_Security-10B981?style=for-the-badge)](#)

[Features](#-key-features) • [Security Checks](#-automated-security-checks) • [Project Structure](#-project-structure) • [Run Locally](#-run-locally)

</div>

---

## 🔍 Overview

**API Sentinel** is a defensive application-security workbench built for security analysts, cloud engineers, and developers. It extracts and catalogs API endpoints from `.har` network captures, probes live CORS-enabled HTTPS endpoints, inspects JWTs 100% client-side, and exports structured JSON audit reports.

> *Designed for authorized defensive auditing, API inventory discovery, and security hygiene verification.*

## ✨ Key Features

| Module | Capability |
| :--- | :--- |
| 📁 **HAR / Trace Endpoint Discovery** | Upload any `.har` network capture (or load the built-in sample capture) to extract, deduplicate, and filter `GET` / `POST` / `PUT` / `DELETE` / `GraphQL` routes and query parameters. |
| 🌐 **Live Endpoint & Header Probe** | Probe public CORS-enabled HTTPS URLs from the browser to measure latency, HTTP status, HTTPS transport, and CORS-exposed response headers. |
| 🔑 **100% Client-Side JWT Inspector** | Decode JWT headers and claims locally (tokens never leave the browser) with presets for testing weak vs. healthy tokens. |
| 📊 **One-Click JSON Audit Export** | Download full discovery statistics and endpoint-level risk findings as `api-sentinel-report.json`. |

## 🚨 Automated Security Checks

- **Transport & Secrets**: Flags unencrypted `http://` endpoints and credentials/tokens exposed in URL query strings (`?token=`, `?key=`, `?secret=`).
- **Access Control & Surface**: Detects unauthenticated sensitive paths (`/admin`, `/internal`, `/debug`, `/export`).
- **Headers & CORS**: Highlights wildcard CORS (`Access-Control-Allow-Origin: *`), `X-Powered-By` server fingerprinting, and missing HSTS headers.
- **JWT Hygiene**: Flags insecure `alg: "none"`, empty signatures, missing/expired `exp` claims, and PII fields inside base64 payloads.

## 📂 Project Structure

```text
api-sentinel/
├── src/
│   ├── utils/
│   │   └── securityAudit.js   # HAR parser, risk scorer & local JWT decoder
│   ├── App.jsx                # Dashboard UI, filters, live probe & report export
│   ├── index.css
│   └── main.jsx
├── index.html
├── netlify.toml
└── package.json
```

## 💻 Run Locally

```bash
git clone https://github.com/ChampOP008/api-sentinel.git
cd api-sentinel
npm install
npm run dev
```

Build for production:

```bash
npm run build
```

## 👤 Author

**Abhay Dinesh Naik** — AWS Cloud Engineer & Full-Stack Developer  
🐙 [github.com/ChampOP008](https://github.com/ChampOP008) · 📧 `nabhay858@gmail.com`
