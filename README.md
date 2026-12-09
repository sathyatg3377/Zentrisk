# Zentrisk

An enterprise web console for the Fortify toolchain. It covers SAST and DAST scanning, issue audit, Fortify Aviator triage and auto-remediation, and executive reporting in one web application. Scans are performed by the real OpenText Fortify tools; the app drives them through **fcli** and the **WebInspect REST API**.

It is portable: the application server only needs **fcli** and the **ScanCentral Client** (which fcli installs on demand). OpenText SAST is **not** installed here — source code is packaged on this server and translated + scanned on the ScanCentral SAST sensors. DAST runs over REST APIs. No machine-specific install paths are configured.

| Area | What you can do | Fortify tool that does the work |
|---|---|---|
| **SAST** | Upload a ZIP or a folder from the browser (no server paths), choose the language / build tool (or auto-detect), and scan on ScanCentral SAST; results publish to an existing or new SSC application version | `fcli ssc action run package` (ScanCentral Client) + `fcli sc-sast scan start` |
| **Repositories** | Connect GitHub (incl. Enterprise) and GitLab (incl. self-managed), import all repositories, and scan any of them — or many at once — in one click. Code is downloaded through the REST API (git is not needed) | GitHub / GitLab REST API + ScanCentral SAST |
| | List, follow and cancel ScanCentral SAST scans; sensors and pools; readiness check (SSC session, client auth token, active sensors) | `fcli sc-sast` |
| | Upload FPRs to an application version | `fcli ssc artifact upload` |
| **DAST** | Scan a web site or an API definition (OpenAPI, OData, GraphQL, gRPC, SOAP); pause, continue, stop; view the WebInspect scan log; export FPR and publish to SSC (interrupted scans publish their partial results and explain why they stopped) | OpenText DAST (WebInspect) REST API |
| | Start, pause, resume, complete and publish ScanCentral DAST scans; settings, policies, sensors | `fcli sc-dast` |
| **Applications** | Browse and create SSC application versions, risk by Fortify priority, artifacts, approvals | `fcli ssc appversion / artifact / issue count` |
| **Audit** | Audit workbench: filter by priority and filter set; set Analysis, assign, comment, suppress (single or bulk); rule details, comments, history | `fcli ssc issue list / get / update` |
| **Aviator** | SAST audit, DAST audit, SAST↔DAST correlation, quota check, SSC preparation | `fcli aviator ssc …` |
| **Remediation** | Download remediation cache, preview fixes, apply all or selected fixes to source | `fcli aviator ssc download-remediations-cache / apply-remediations` |
| **Report center** | Security assessment report (grade, risk, OWASP/CWE/PCI mapping, findings) and portfolio risk report (A–F grades, risk register) as print-ready HTML/PDF, CSV and JSON; report library; daily/weekly/monthly schedules | Live SSC data via `fcli ssc issue count / list` |
| | SARIF, version summary, policy check, ServiceNow, SonarQube, GitLab exports; SSC BIRT reports (PDF/DOC/XLS) | `fcli ssc action run …`, `fcli ssc report …` |
| **Operations** | Background job queue with live logs, files produced by jobs, an fcli console for admins, toolchain management (install/register/update rulepacks) | `fcli tool …` |

## Enterprise features

- **Sign-in and RBAC.** Users are local accounts with scrypt-hashed passwords. Every API route checks one of five roles:

  | Permission | Administrator | Security Lead | Security Auditor | Developer | Viewer |
  |---|:-:|:-:|:-:|:-:|:-:|
  | view | ✓ | ✓ | ✓ | ✓ | ✓ |
  | audit issues | ✓ | ✓ | ✓ | | |
  | run scans / upload / create versions | ✓ | ✓ | | | |
  | run Aviator | ✓ | ✓ | ✓ | | |
  | preview / download remediations | ✓ | ✓ | | ✓ | |
  | apply remediations to source | ✓ | ✓ | | | |
  | reports | ✓ | ✓ | ✓ | ✓ | |
  | admin (users, settings, connections, fcli console, audit log) | ✓ | | | | |

- **Audit trail.** Sign-ins (including failures), user and setting changes, every job with the exact (redacted) commands it ran, issue audit changes, uploads and downloads all go to `data/audit.log` as JSON lines. You can view it under Administration → Audit log.
- **Session security.** Sessions use HttpOnly, SameSite=Strict cookies. They expire after 8 hours idle or 24 hours total. A CSRF header is required on every change. Five failed sign-ins lock that user/IP pair for 15 minutes. Passwords need at least 12 characters with letters and digits, and new accounts must change their password at first sign-in.
- **Safe process execution.** Tools are started without a shell, using argument arrays. User values are passed as single `--option=value` tokens. IDs are validated. Secrets go to fcli through environment variables (`FCLI_DEFAULT_SSC_PASSWORD`, `FCLI_DEFAULT_SSC_TOKEN`, `FCLI_DEFAULT_SC_SAST_CLIENT_AUTH_TOKEN`, Aviator `--token=env:`), never on the command line, and they are redacted in logs.
- **Path restrictions.** Under *Allowed source roots* you can limit which server folders scans and remediation may read or modify.
- **Hardened HTTP.** Strict Content-Security-Policy (no inline scripts), frame denial, no-sniff, no-referrer, HSTS when TLS is on, and optional HTTPS.
- **Job queue.** Concurrency is configurable. Jobs survive page reloads and are shared across the team, and job history is persisted.
- **Encrypted secrets.** Integration credentials (the WebInspect API password) are stored AES-256-GCM encrypted in `data/secrets.json` and never sent back to the browser. Set `ACC_SECRET_KEY` to supply the key; otherwise a random key is kept in `data/.secret-key`.
- **Security posture dashboard.** KPIs, priority donut, risk-grade distribution, riskiest application versions, critical/high findings and OWASP Top 10 for the focused version, and platform health.
- **Vulnerability details.** Click any finding (dashboard or audit workbench) to open its full page: rule description, recommendation and references, the vulnerable source line, the clickable data-flow trace, classification, audit controls, comments (Aviator highlighted) and audit history.
- **Enterprise UI.** Data-classification banner, collapsible navigation, breadcrumbs, live connection status for SSC/Aviator/DAST API, a Ctrl+K command palette, light and dark themes.
- **No third-party dependencies.** It needs only Node.js 18 or later, which suits air-gapped networks.

## Requirements

- Node.js 18+ (tested with 24)
- fcli 3.x (tested with 3.30), found through `FCLI_PATH`, `FCLI_HOME`, `./tools/fcli(.exe)`, `~/fortify/tools/bin` or `PATH`
- For SAST: a ScanCentral SAST controller with at least one sensor, and the controller's `client_auth_token` entered with **Connect ScanCentral SAST** on **Fortify connections**. Optional on this server: Maven / Gradle / .NET SDK, only if you want ScanCentral to run those builds while packaging
- For repository scans: a GitHub or GitLab access token (read-only: repository contents / `read_api` + `read_repository`), entered on the **Repositories** page
- For DAST: the "Fortify DAST API" (WebInspect API) service reachable from the server, and/or ScanCentral DAST
- ScanCentral Client: nothing to install — fcli downloads the right version on first use
- Access to Fortify SSC (with ScanCentral SAST/DAST) and, for Aviator features, a Fortify Aviator tenant

## Run

```powershell
cd C:\fortify_dashboard
npm start
```

Open http://localhost:8087.

On first start, an `admin` account is created and its one-time password is written to `data\initial-admin-password.txt`. Sign in, set a new password, and delete that file.

Then:

1. **Fortify connections** (admin): each product has its own card with a status, a **Connect** button and a **Check** button.
   - **Fortify SSC**: URL plus user/password or token. Check = session valid and REST API answering.
   - **ScanCentral SAST**: the controller `client_auth_token` (validated against the controller, then stored encrypted on this server) plus an SSC sign-in, because fcli can only attach ScanCentral to an SSC session when the session is created. Check = SSC session, controller reachable and version, token in the session and accepted by the controller, active sensors. Once the token is saved, every later SSC sign-in includes it automatically.
   - **Fortify Aviator**: URL plus access token.
   These fcli sessions act as the app's service account.
2. **Administration → Users**: add your team with the right roles.
3. **DAST API**: on the **DAST scans** page click **DAST API settings** (or go to **Administration → Integrations**), enter the WebInspect API base URL, e.g. `http://dast-host:8089/webinspect/api/v1`, click **Test connection**, then **Save**. Check the toolchain under Administration → Integrations. **Administration → Settings**: organization name, data classification and *Allowed source roots*.
4. Pick an application version in the top bar and start scanning.

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `HOST` | `127.0.0.1` | Bind address. Use `0.0.0.0` to serve your network. |
| `PORT` | `8087` | HTTP(S) port |
| `TLS_CERT`, `TLS_KEY` | — | PEM certificate and key. Enables HTTPS. **Required when serving a network.** |
| `DATA_DIR` | `./data` | Users, settings, jobs, audit log, FPRs, packages, reports |
| `TRUST_PROXY` | — | Set to `1` behind a reverse proxy, to record client IPs from `X-Forwarded-For` |
| `FCLI_PATH` / `FCLI_HOME` | auto | Location of fcli (also configurable in the UI) |
| `ACC_SECRET_KEY` | generated | Key for encrypting stored integration secrets (64 hex chars or a passphrase) |

Example for a shared server:

```powershell
$env:HOST="0.0.0.0"; $env:PORT="8443"; $env:TLS_CERT="C:\certs\appsec.pem"; $env:TLS_KEY="C:\certs\appsec.key"; npm start
```

To run it as a Windows service, wrap `node server.js` with a service manager such as NSSM or WinSW. Run the service under a dedicated account that owns the fcli state directory (`%USERPROFILE%\.fortify`) and can read your source folders.

## How it works

```
Browser (SPA) ──HTTPS/JSON + SSE──► Node server ──spawn (no shell)──► fcli ─► SSC / ScanCentral SAST & DAST / Aviator
                                   │                              └─► fcli ssc action run package (ScanCentral Client)
                                   ├──REST──► GitHub / GitLab API (repository list, ZIP download)
                                   ├──REST──► WebInspect API (DAST scans, FPR export)
                                   ├─ auth + RBAC + CSRF
                                   ├─ job queue (live logs via Server-Sent Events)
                                   └─ data/: users.json, settings.json, jobs.json, audit.log, fpr/, packages/, reports/, remediations/
```

```
server.js            HTTP(S) server, static files, bootstrap
lib/routes.js        REST API: every endpoint, its permission and the tool commands it runs
lib/fcli.js          Safe process runner, JSON parsing, error summaries, secret redaction
lib/jobs.js          Background job queue with streaming logs
lib/auth.js          Users, roles, password hashing, sessions, lockout
lib/audit.js         Append-only audit log
lib/settings.js      Admin-editable settings
lib/tools.js         fcli discovery and toolchain inventory (fcli tool registry)
lib/webinspect.js    WebInspect REST API client
lib/reports.js       Assessment and portfolio report generation (HTML/CSV/JSON)
lib/secrets.js       Encrypted secret store
lib/sast.js          ScanCentral language / build profiles and auto-detection
lib/scm.js           GitHub and GitLab REST clients
lib/zip.js           Dependency-free, zip-slip-safe ZIP extraction
public/              Single-page app (vanilla JS modules, no build step)
```

## Notes and limits

- All users share the server's Fortify sessions, so SSC sees the service account. The app records the real user in its own audit log.
- Site credentials for DAST network authentication are sent to the WebInspect API in the scan request only; they are not stored or logged.
- The WebInspect API's default port (8083) is also a common Tomcat/SSC port. If SSC already uses it, configure the DAST API on another port in Fortify Monitor and set that URL under Administration → Integrations.
- HTML reports contain no scripts and are served with a sandboxed CSP. Use the browser's Print → Save as PDF for PDF copies.
- Report schedules run inside the server process, as the schedule owner, and are checked every minute.
- *Apply fixes* changes files in the given source directory. Use a clean branch and review the diff.
- Job history keeps the last 300 jobs, and each job keeps its last 5,000 log lines.
