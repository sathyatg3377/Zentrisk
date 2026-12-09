# Roadmap: Zentrisk replaces the SSC web UI

Goal: people work only in this app. We get there in two phases.

- **Phase 1:** SSC keeps running underneath, and the app covers everything users do in the SSC web UI.
- **Phase 2:** move features off SSC one at a time, until SSC is optional.

Scans always run on real Fortify tools:

- SAST: ScanCentral SAST sensors, with code packaged by the ScanCentral Client.
- DAST: the WebInspect REST API.
- AI audit and remediation: Fortify Aviator.

## Phase 1: SSC behind the app (no one opens the SSC UI)

| Area | SSC screen | Status in this app |
|---|---|---|
| Portfolio | Dashboard | Done: enterprise dashboard, risk, SLA |
| Applications | Application/version list, create | Done |
| | Version attributes (all types, required checks) | **Done in 2.4.0** |
| | Version settings: name, description, active, issue template | **Done in 2.4.0** |
| | Version user/LDAP access | **Done in 2.4.0** |
| | Delete version (typed confirmation) | **Done in 2.4.0** |
| | Rename application, application-level attributes | Next |
| | Custom tags assigned to a version (Applications → version → Settings) | **Done in 2.7.0** |
| | Processing rules, bug tracker settings | Later |
| Artifacts | Upload, approve, list | Done |
| | Delete artifact | **Done in 2.4.0** |
| | Download artifact / FPR | Next |
| Audit | Issue list, filter sets, groups, analysis, comments, suppress, assign | Done |
| | Bulk audit of every issue matching the filters (batched), all version custom tags with "requires comment" enforced, hidden/suppressed/removed toggles, group by category/folder/analysis/file/…, CSV export | **Done in 2.6.0** |
| | Version-wide audit activity (who changed what, comments, Aviator) and per-issue history | **Done in 2.6.0** |
| Scans | ScanCentral SAST (upload, folder, GitHub/GitLab), DAST via API, sensors & pools | Done |
| | Assign versions to sensor pools | Next |
| Reports | SSC report templates, assessment reports, schedules | Done |
| Administration | SSC local users: create, edit, roles, password reset, suspend, delete; LDAP entities listed | **Done in 2.5.0** |
| | SSC tokens: list, create (shown once), extend, revoke | **Done in 2.5.0** |
| | SSC roles: view | **Done in 2.5.0**; creating custom roles is next |
| | Issue templates (upload, edit tags, default, download XML, delete), attribute definitions (create, options, required/hidden, delete), custom tag definitions (values, comment/restricted/extensible/hidden flags, delete) — Platform → SSC templates & tags | **Done in 2.7.0** |
| | Alerts and notifications | Later |
| | Rulepacks, plugins, system jobs/logs | Later |

## Phase 2: SSC becomes optional

Each step keeps working with SSC until its replacement is proven.

1. **Own results store.** Parse FPR files (audit.fvdl plus audit.xml) into the app's database, including issues, traces, snippets and rule metadata, so issues, history and trends no longer need SSC queries.
2. **Own audit trail.** Analysis tags, comments, suppression and assignment are stored in the app and merged forward on each new scan by issue instance ID, the same way SSC does it.
3. **ScanCentral without SSC.** Send packages straight to the ScanCentral SAST controller using the client auth token, then download the FPR into the results store. Publishing to SSC becomes optional.
4. **DAST results.** WebInspect FPR and XML imported straight into the results store.
5. **Aviator.** Run Aviator on FPRs held by the app (fcli `aviator ssc` commands need SSC, so this step depends on what Aviator offers without SSC).
6. **Reports and policy.** Reports, SLA and security gates computed from the app's own store.
7. **Switch.** A setting "Results backend: SSC | Built-in", with migration that copies existing SSC versions and their audit history.

What still needs SSC or Fortify licensing in Phase 2: rulepack updates (Fortify Software Security Content) and the ScanCentral controller and sensors themselves.
