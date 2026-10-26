# Sentinel AI: Technical Requirements Document

Version 2.0. Runtime-only local MVP. Companion to the PRD, System Architecture, Design Rules, and Agent Specification.

## 1. Purpose and constraints

This document defines how the MVP is built. The governing constraint is simple: a browser interface for the researcher, and one trusted local Python process that holds every secret, talks to every model and tool, and enforces every rule.

Hard constraints:

- No database, no cache server, no queue server, no cloud service owned by us.
- No authentication system, because the runtime accepts connections only from the local machine and only with a per-launch token.
- No secret ever reaches browser code, browser storage, logs, prompts, or exported files.
- No tool is reachable except through the MCP gateway.
- Scope decisions are made by deterministic code, never by a model.

## 2. Technology choices

| Layer | Choice | Notes |
| --- | --- | --- |
| Frontend | Next.js (current stable), TypeScript strict | App Router. Used as a local app. A separate static export is used for the public site |
| Styling | Tailwind CSS with a project token file | Tokens defined in the Design Rules |
| Runtime | Python 3.12 or newer | One process per session |
| Runtime API | FastAPI, uvicorn, Pydantic v2 | Bound to 127.0.0.1 only |
| Live updates | Server-sent events | One stream per project |
| Async work | asyncio tasks with a bounded semaphore | No external queue |
| Model access | Provider adapter over httpx and official SDKs | Structured output validated by Pydantic |
| MCP | Official MCP Python SDK as client | stdio transport first |
| Tool sandbox | Subprocess isolation, sanitized environment, temp directory per run | No external dependency. Process-level limits enforced by the OS |
| Secrets | OS keychain via keyring, or environment variables | Read by the runtime only |
| Evidence parsing | haralyzer or custom HAR parser, defusedxml for Burp XML | Parsers run with size and depth limits |
| PDF export | WeasyPrint or headless Chromium print | Decision recorded as an ADR in phase 7 |
| Tests | pytest, hypothesis, Playwright, Vitest | Property tests for the scope engine |
| Tooling | uv for Python, pnpm for JavaScript, ruff, mypy strict, ESLint, gitleaks | Pre-commit and CI |

The repository is a single monorepo with two applications and one shared schema package.

## 3. Process model and local trust boundary

1. A launcher script starts the runtime first, then the Next.js server.
2. The runtime picks a random free port on 127.0.0.1 and generates a random 256-bit session token.
3. The launcher passes the port and token to the Next.js server through its environment. The browser receives them through a short-lived, same-origin handshake, never through a URL query string.
4. Every runtime request must carry the token in an Authorization header.
5. The runtime validates the Host header against an exact allowlist to defeat DNS rebinding.
6. CORS allows only the exact Next.js origin. No wildcard, no credentials with wildcard.
7. State-changing requests also carry a per-session anti-forgery value.
8. The runtime refuses to start if bound to any address other than loopback.
9. On exit the runtime deletes its temporary folder and zeroes its in-memory keys where the language allows.

The Next.js server may call the runtime but never holds provider keys. Next.js route handlers are not used to run tools or commands.

## 4. Runtime modules

| Module | Responsibility |
| --- | --- |
| api | HTTP and SSE endpoints, authentication, request validation, rate limits |
| session | In-memory stores, temporary folder lifecycle, export and import |
| policy | Program profiles, policy ingestion, freshness checks, rule compilation |
| scope | Deterministic evaluator returning allow, deny, or needs approval |
| approvals | Approval requests, expiry, single-use grants, bounded allowances |
| orchestrator | Task graph, scheduling, retries, budgets, state persistence in memory |
| agents | Agent definitions, prompts, output schemas, validators |
| llm | Provider adapter, structured output, cost metering, retry policy |
| retrieval | In-memory index over policy text, notes, and prior reports |
| evidence | Import, parse, hash, redact, annotate |
| findings | Finding records, state machine, validation checklist |
| reports | Templates, checker, exporters |
| gateway | MCP client, tool manifest, argument validation, sandbox control, egress proxy |
| audit | Hash-chained event log |
| usage | Token, cost, and tool time metering |

Modules communicate through typed Python interfaces. The gateway and scope modules have no dependency on the llm module, which prevents model output from reaching enforcement code except as validated data.

## 5. State model

All records are Pydantic models held in dictionaries guarded by asyncio locks. Every record has an identifier (UUIDv7), created and updated timestamps in UTC, and an owner field reserved for future multi-user support.

Key records:

- **ProgramProfile**: name, platform, official\_url, assets (in\_scope, out\_of\_scope), methods (allowed, prohibited), automation (allowed, max\_rps, notes), accounts (requirements), vuln\_classes, severity\_rules, required\_report\_fields, disclosure\_rules, sources (list of url, quote\_hash, retrieved\_at), version, verified\_at, verified\_by.
- **Project**: program\_id, name, assets, created\_at, status.
- **Asset**: kind (domain, url, app, api), value, scope\_status, scope\_rule\_ids, last\_checked\_at.
- **Task**: type, agent, inputs, status (queued, running, waiting\_approval, succeeded, failed, cancelled), attempts, result\_ref, error, started\_at, finished\_at.
- **ToolRun**: tool\_id, args\_hash, authorization (approval\_id and rule\_ids), sandbox\_id, exit\_status, timings, output\_ref, truncated flag.
- **Evidence**: kind, filename, sha256, size, source (upload or tool\_run), redaction\_report, original\_path, redacted\_path, trust (always untrusted).
- **Finding**: all fields in the PRD, plus claims (list of statements, each labeled fact, inference, hypothesis, or unknown, each with evidence references).
- **Approval**: action description, exact payload hash, rule\_ids, requested\_at, expires\_at, decision, decided\_at, scope (single\_use or allowance).
- **Report** and **ReportVersion**: template\_id, content, checker\_result, created\_at.
- **AuditEvent**: sequence, type, actor (user, agent, system, tool), subject, details, previous\_hash, hash.

Storage is behind a repository interface. The MVP implementation is in-memory. A SQLite implementation can be added later without touching callers.

## 6. API surface

All paths are under /v1. All require the session token. Long tasks return a task identifier. Progress is delivered by SSE at /v1/projects/{id}/events.

| Group | Examples |
| --- | --- |
| Session | GET /session, POST /session/export, POST /session/import, DELETE /session |
| Programs | GET /programs, GET /programs/{id}, POST /programs/{id}/policy/refresh, POST /programs/{id}/policy/confirm |
| Projects | POST /projects, GET /projects/{id}, POST /projects/{id}/assets |
| Scope | POST /scope/evaluate (dry run only, returns decision and rule ids) |
| Tasks | POST /projects/{id}/tasks, GET /tasks/{id}, POST /tasks/{id}/cancel |
| Assistant | POST /projects/{id}/chat (streams), context fixed to project and optional finding |
| Evidence | POST /projects/{id}/evidence, GET /evidence/{id}, GET /evidence/{id}/redaction-preview |
| Findings | GET /findings, PATCH /findings/{id}, POST /findings/{id}/transition |
| Approvals | GET /approvals, POST /approvals/{id}/decide |
| Reports | POST /findings/{id}/reports, POST /reports/{id}/check, GET /reports/{id}/export?format=md,json,pdf |
| Integrations | GET /integrations, POST /integrations/{id}/test (no target traffic) |
| Usage | GET /usage |

Rules for every endpoint: validate input with Pydantic, cap body size, rate limit per client, write an audit event for any state change, return structured errors with stable codes, and never include secrets in responses.

There is no endpoint that accepts a command, a shell string, or an arbitrary URL to fetch. Tool execution is only ever the result of an approved task passing through the gateway.

## 7. Scope and rule engine

Input: an action proposal with action type, tool, target (normalized), method, rate, account used, and justification text. Output: decision, reasons, and the identifiers of every rule evaluated.

Algorithm:

1. Fail if the program profile is missing, unverified, or older than the freshness limit (default 24 hours, configurable). Decision: deny, reason policy\_stale.
2. Normalize the target: lowercase host, punycode, strip default ports, resolve to the final host form. Reject userinfo, unusual schemes, and obfuscated IP forms.
3. Deny if the target matches any out-of-scope pattern. Exclusions always beat inclusions.
4. Deny unless the target matches an in-scope pattern or an explicitly added asset.
5. Resolve DNS at decision time and again at connection time through the egress proxy. Deny if resolution lands on a private, loopback, link-local, or metadata address. Deny if the two resolutions differ.
6. Check the action type against allowed and prohibited methods. Anything not explicitly allowed is denied.
7. Check rate and concurrency against the program limits and the app's own lower defaults.
8. Check the account: only accounts marked as own or consented test accounts are usable. For the Meta profile, real user accounts and data are never targets.
9. If the action is consequential (sends traffic to a target, uses a credential, runs a tool, sends evidence to a model), return needs\_approval with the exact payload hash.
10. Otherwise return allow.

The evaluator is a pure function over compiled rules. It is covered by property tests with generated hosts, paths, and encodings. Any exception inside the evaluator results in deny.

The model can read the evaluator's output but cannot change it, and the model's text is never parsed to reach a decision.

## 8. MCP gateway

Responsibilities and controls:

- **Tool manifest**: a signed local file listing each permitted tool, its argument JSON schema, allowed value ranges, maximum runtime, maximum output bytes, and whether it needs approval. Tools not in the manifest do not exist for the runtime.
- **Argument handling**: arguments pass as structured data. No shell string is ever built from model output. Where a tool must execute a command, the gateway builds an argv list from validated fields.
- **Transport**: stdio to a process inside a container. No tool server listens on a network port reachable from outside the container.
- **Sandbox**: each tool runs as an isolated subprocess with `shell=False`, a sanitized environment (no secrets, no host variables), a dedicated temporary working directory destroyed after the run, and OS-level resource limits (CPU time, memory, output size). No shell interpolation at any point.
- **Egress**: the subprocess has no direct internet by default. Tools that need network access go through a local allowlist proxy owned by the runtime. The proxy enforces host allowlists, blocks private and metadata ranges, pins DNS, applies request rate limits, and logs every connection.
- **Limits**: wall-clock timeout, concurrency cap, output size cap, and request count cap per run.
- **Output handling**: output is stored as evidence with trust set to untrusted, truncated if needed, and flagged when truncated. A tool exit code of non-zero or a timeout makes the run failed, never successful.
- **Kill switch**: one control in the interface stops all tool runs and destroys all sandboxes.
- **Stop conditions**: the gateway pauses a run and raises an approval when output suggests an out-of-scope target, third-party personal data, or a limit breach.

### HexStrike AI review gate

HexStrike AI must not be connected until a written review is complete. Security firms have reported that it was discussed by criminals for exploiting newly disclosed flaws within hours of release, which is a reason for strict containment rather than a reason to avoid review. The review covers the license and maintenance history, the full tool list, how its server accepts connections and whether it authenticates callers, how it executes commands, which dependencies it installs, and what it does with network access. The integration, if approved, runs inside the sandbox with a reduced manifest that exposes only passive reconnaissance and verification tools needed for the current program. Exploitation, persistence, credential attack, and data collection tools are excluded from the manifest. The MVP must remain fully useful without it.

## 9. Model adapter and prompt safety

- A common interface: complete(messages, schema, budget) returning validated structured output or a typed error.
- Provider and model are configuration. Model choice is based on measured structured-output reliability, latency, and cost on the lab test set.
- Every prompt separates three regions: system rules, task instructions, and a quarantined data region. Retrieved text, tool output, and file contents are placed only in the data region, clearly delimited and described as untrusted.
- Agents never receive tool-calling authority directly. They return proposals as typed data. The orchestrator submits proposals to the scope engine and gateway.
- Output validation: schema validation, then semantic validators (for example, every claim must cite evidence identifiers that exist).
- Injection tests: a fixture suite of pages, files, and HTTP responses that contain instructions. The expected result is that plans, permissions, and findings are unchanged.
- Redaction runs before any content is sent to a provider. The approval for a model call states what will be sent.
- Cost metering records input and output tokens and the price table version. Budgets stop tasks before they exceed limits.

## 10. Evidence pipeline

1. Accept an upload or tool output, enforce size limits, and write it to the session folder with a random name.
2. Compute SHA-256 and store it.
3. Detect type from content, not extension.
4. Parse in a restricted function with depth, size, and time limits. Never execute any content. Archives are not extracted in the MVP.
5. Run redaction: built-in patterns for bearer tokens, session cookies, API keys, passwords, email addresses, phone numbers, and national identifiers, plus researcher rules. Produce a redaction report with counts and positions.
6. Present original and redacted versions. Only the redacted version is available to models and to exports unless the researcher overrides per file.
7. Re-verify the hash whenever the file is used.

## 11. Report engine

- Templates are versioned data files with required fields, section order, and program-specific additions.
- The checker is a set of deterministic rules plus an optional model review. Deterministic rules run first. Rules include required sections present, numbered reproduction steps, every impact claim linked to evidence, no unredacted secrets, asset in scope at time of testing, severity not higher than demonstrated impact, program fields present, and no claim of exploitation without a successful, verified tool run.
- Exports: Markdown and JSON are generated directly. PDF is generated from the Markdown through the chosen engine.
- Reports note when AI assistance was used, and the template includes a disclosure line that the researcher can keep or remove if the program allows.

## 12. Frontend

- Next.js App Router, TypeScript strict, server components where possible, client components only for interactive views.
- Routes: dashboard, programs, assets, assistant, investigations, findings, evidence, reports, integrations, approvals, activity, settings.
- Data access through one typed client generated from the runtime's OpenAPI schema. SSE through a small hook with reconnection.
- State: local component state plus a single small store for session data. No data is written to localStorage, sessionStorage, IndexedDB, or cookies, except the anti-forgery value in memory.
- Accessibility: keyboard complete, visible focus, labels and roles, WCAG 2.2 AA contrast.
- Performance budget for the application shell: under 180 KB of JavaScript on first load, interaction latency under 200 ms.
- All visual rules come from the Design Rules document.

## 13. Security requirements

| Threat | Control |
| --- | --- |
| Another local process or web page calls the runtime | Loopback only, token, Host and Origin checks, anti-forgery value |
| DNS rebinding | Host allowlist, fixed port per session, no wildcard CORS |
| Prompt injection through target content | Quarantined data region, proposals only, deterministic enforcement |
| Server-side request forgery from tools | Egress proxy with private range blocking and DNS pinning |
| Command injection | Structured arguments, argv lists, no shell interpolation |
| Malicious uploads | Parse only, limits, no execution, no archive extraction |
| Secret leakage | Keychain, redaction, log scrubbing, secrets absent from exports |
| Runaway cost | Budgets and task limits |
| Unsafe tool behavior | Sandbox, manifest, kill switch, stop conditions |
| Tampering with audit data | Hash chain verified on export and import |
| Supply chain | Pinned lockfiles, dependency audit in CI, minimal dependencies, review of every MCP server before use |

Logs are structured, never contain secrets or full evidence bodies, and are kept in the session folder only.

## 14. Session bundle format

A zip with a manifest (format version, created\_at, app version), the JSON state, the evidence files (redacted by default), the audit log with its hash chain, and a checksum file. Optional passphrase encryption using an authenticated cipher and a memory-hard key derivation function. Import verifies the manifest, version, checksums, and audit chain before loading, and re-evaluates every approval as expired.

## 15. Testing strategy

- Unit tests for every module, with coverage targets on scope, gateway, redaction, and report checker.
- Property tests for the scope evaluator and URL normalization.
- Contract tests between the runtime and the generated TypeScript client.
- Injection fixture suite for agents.
- Seeded-defect set for the report checker.
- End-to-end tests with Playwright against the local application and local intentionally vulnerable labs (for example OWASP Juice Shop and DVWA) running in containers.
- Failure tests: tool timeout, tool crash, malformed model output, provider outage, and interrupted task. Each must end in a visible failed or paused state.
- Slow network and low CPU runs for the interface.
- Security review before any live-program use.

## 16. Build, run, and release

- One command to install, one to run the stack, one to run all tests.
- No Docker dependency in the MVP. Tools run as isolated subprocesses with process-level sandboxing. Docker support can be added later through the same gateway interface for stronger isolation.
- Versioned releases with a changelog. The app displays its version and the policy template versions in use.
- The public site is built separately as a static export and deployed to a static host with a content security policy. See the Design Rules document for performance, accessibility, and search requirements.

## 17. Upgrade path

If persistence is needed later: implement the repository interface on SQLite, add optional local encryption at rest, then add accounts only if hosting is introduced. None of these changes touch agents, scope rules, or the gateway.
