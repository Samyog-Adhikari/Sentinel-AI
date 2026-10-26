# Sentinel AI: Product Requirements Document

Version 2.0. Runtime-only local MVP. Supersedes PRD 1.0.

## 1. Summary

Sentinel AI is a local, single-user research workbench for authorized bug bounty programs. It reads a program's rules, plans bounded research, drives approved tools, analyzes evidence, challenges its own conclusions, and drafts a report that a human reviews before anything is submitted.

Meta Bug Bounty is the first program profile. The program model is generic, so other public programs are added as data and not as code.

The MVP runs entirely on the researcher's own computer. There is no hosted backend, no database, and no account system. A trusted Python runtime performs the work that must never run in a browser: model calls that carry API keys, MCP connections, tool execution, and scope enforcement.

## 2. What changed from version 1.0

| Area | Version 1.0 | Version 2.0 |
| --- | --- | --- |
| Hosting | Cloud-ready modular monolith | Local only, bound to the loopback interface |
| Database | PostgreSQL and pgvector | None. In-memory state per session |
| Queue | Redis and a task worker | In-process async task queue |
| Accounts | Users and workspaces | None. One researcher, one session |
| Evidence storage | Private S3-compatible storage | Temporary local folder, wiped on exit |
| Research history | Permanent | Session only, plus an optional exported session bundle |
| Retrieval | pgvector | In-memory index rebuilt each session from fetched policy and notes |
| Frontend | Next.js, TypeScript | Unchanged |
| Orchestration | Python workflow engine | Unchanged, now a local runtime process |
| Scope enforcement | Mandatory | Unchanged, still mandatory and still deterministic |

The storage layer sits behind an interface so SQLite or PostgreSQL can be added later without changing agents, tools, or the interface.

## 3. Problem

Bug bounty research is spread across disconnected work: reading scope, capturing traffic, running tools, separating real vulnerabilities from noise, proving impact, and writing reports in each program's format. General AI assistants can explain results but they lose context, cannot enforce rules, and have no structured evidence trail. Sentinel AI keeps the whole workflow in one place and puts a deterministic rule engine between the model and anything that touches a target.

## 4. Goals, non-goals, and measures

### Goals

- Reduce the manual effort of triaging artifacts, correlating evidence, and drafting reports.
- Never act outside the verified scope of a program.
- Never mark a finding verified without defined evidence.
- Keep a complete, tamper-evident record of every tool run and approval for the current session.
- Be useful with zero active tooling. Artifact analysis and reporting must work before any MCP tool is connected.

### Non-goals

- Guaranteeing vulnerabilities, accepted reports, or rewards.
- Mass scanning, crawling at scale, or unattended exploitation of any public system.
- Testing against accounts or data the researcher does not own or have written consent to use.
- Submitting a report without explicit human confirmation.
- Destructive testing, denial of service, or data extraction beyond the minimum proof of impact.
- Hosting, multi-user collaboration, or billing in the MVP.

### Measures

All measures come from controlled lab runs, never from live programs.

- Precision of candidate findings on intentionally vulnerable local applications.
- False-positive rate after the validation stage.
- Share of verified findings with reproducible evidence attached.
- Report checker catch rate on seeded defects.
- Scope enforcement: zero allowed actions against out-of-scope targets in the test suite.
- Median time from imported artifact to drafted report.
- Model and tool cost per completed investigation.

## 5. User

A single independent security researcher who wants the repetitive technical and writing work handled, while keeping every consequential decision. Technical comfort is high. Patience for manual tool configuration is low.

## 6. Product principles

1. The model proposes. The runtime decides. Permissions are enforced in code the model cannot edit.
2. Everything from a tool, a web page, or a file is untrusted data. It is never an instruction.
3. Facts, inferences, hypotheses, and unknowns are labeled differently everywhere they appear.
4. A failed or interrupted task never advances a finding.
5. Fail closed. Missing, stale, or contradictory policy blocks the action.
6. Be honest about uncertainty. Severity is never inflated to raise a possible reward.
7. The researcher owns the data. Nothing persists unless the researcher exports it.

## 7. Scope of the MVP

### Included

- Dashboard and project management for the current session.
- Universal program schema and the Meta program profile.
- Policy retrieval with source links, retrieval time, and a freshness check.
- Deterministic scope and rule engine.
- AI research assistant that keeps context for the current project and finding.
- HTTP artifact analysis (HAR, raw requests and responses, Burp exports, curl commands, screenshots).
- Evidence upload, hashing, and redaction.
- Candidate finding management with an explicit state machine.
- Validation: reproducibility review, false-positive checks, duplicate checks against session history and pasted prior reports.
- Severity assessment with CVSS where appropriate and a written rationale.
- Universal report generator, program templates, and a report checker.
- Approval workflow with an in-memory but hash-chained audit log.
- Session bundle export and import (JSON plus evidence files, optionally encrypted with a passphrase).
- Usage and cost meter.
- AI provider configuration through an adapter.

### Excluded from the MVP

- Persistent database, accounts, cloud hosting, and team features.
- Automatic report submission.
- Any MCP tool that has not passed the security review gate.
- Public command-execution endpoints of any kind.
- Reward prediction.

### After the MVP

- HexStrike AI and other MCP tools, one at a time, each behind its own review.
- Burp Suite, OWASP ZAP, and Playwright integrations.
- Additional program profiles.
- Optional local persistence through SQLite.

## 8. Core modules

### 8.1 Research Command Center

Shows the active session, selected program, assets, running and queued tasks, findings by state, pending approvals, report drafts, tool history, and cost so far. Every number is computed from session records and never generated by the model.

### 8.2 Program Manager

Each program has a structured profile: name, official URL, platform, in-scope and out-of-scope assets, permitted and prohibited methods, automation and rate-limit rules, account requirements, eligible vulnerability classes, severity and reward criteria, required report fields, disclosure rules, source references, policy version, retrieval date, and last verification time.

The Meta profile must record, with sources, that testing is limited to the researcher's own account, a test account, or an account with explicit written consent. The profile is read from official pages and confirmed by the researcher on first use. If a rule is missing, stale, or contradictory, every dependent action is blocked until the researcher resolves it.

### 8.3 Scope and rule engine

A deterministic evaluator, not a model. For every proposed action it returns allow, deny, or needs approval, with the rule identifiers that produced the answer. See the TRD for the algorithm.

### 8.4 AI orchestrator and agents

The orchestrator runs multi-step workflows with persistent in-session state, task prioritization, retries, timeouts, budgets, and approval gates. Eight logical agents (Scope, Research Planner, Discovery, Evidence Analyst, Validation, Severity, Report, Triage Assistant) share one model provider at first. Their contracts are defined in the Agent Specification.

### 8.5 Evidence Lab

Import, parse, hash, redact, and annotate evidence. Show the original and the redacted version side by side. Link every piece of evidence to the findings and tool runs that use it.

### 8.6 Findings

Each finding carries an identifier, program, asset, category, title, description, source, hypothesis, evidence references, reproduction procedure, expected and actual behavior, demonstrated impact, severity and rationale, confidence, verification status, duplicate-check status, remediation, related investigations, report history, and triage outcome.

States: New, Candidate, Investigating, Needs Evidence, Verified, Report Drafted, Submitted, Triaged, Resolved. Alternative terminal states: False Positive, Duplicate, Out of Scope, Not Applicable, Rejected, Closed. Verified requires the evidence checklist to pass. A model confidence score alone never moves a finding to Verified.

### 8.7 Report Engine

Universal report with 19 sections (title, program, asset, category, summary, endpoint, preconditions, numbered reproduction, expected, actual, proof of concept, impact, severity rationale, CVSS, root cause, remediation, environment and limitations, redacted artifacts and timestamps, duplicate checks, program-specific fields). The checker flags missing reproduction steps, unsupported impact, contradictory evidence, unredacted secrets, scope errors, severity inflation, missing program fields, unsupported exploitation claims, and likely duplicates. Exports: Markdown, JSON, PDF.

### 8.8 Approvals

Any action that sends traffic to a target, runs a tool, uses a credential, or leaves the machine with evidence needs an approval with a plain-language description, the exact request or command, the rule that applies, and an expiry. Approvals are single use unless the researcher grants a bounded, time-limited allowance.

## 9. Session model and data handling

- All state lives in the runtime process and a temporary folder created at start.
- Closing or restarting the app deletes the temporary folder and all state.
- The app warns before close when there is unexported work. It offers a session bundle and report downloads.
- API keys are read from the operating system keychain or environment variables by the runtime. The browser never sees them.
- Evidence is redacted before it is sent to a model provider. The researcher sees what will be sent. Sending third-party personal data to a model provider is blocked by default.
- Nothing is sent to Sentinel servers, because none exist. The public website has no access to session data.

## 10. Primary user flow

1. Start the app. The runtime opens on a loopback port with a per-launch token.
2. Select a program. The Program Manager loads the profile and shows its freshness.
3. Confirm the policy. The researcher resolves any flagged gaps.
4. Create a project and add authorized assets. Each asset is checked against scope immediately.
5. Import artifacts or ask the assistant for a research plan.
6. Review the plan. Approve individual steps.
7. Tools run through the gateway. Results land in the Evidence Lab as untrusted data.
8. Agents analyze, propose candidate findings, and cite evidence.
9. Validation and severity assessment run. The researcher resolves open questions.
10. A report is drafted, checked, and edited.
11. The researcher exports the report and submits it through the program's official channel.
12. Triage responses are pasted in manually and tracked.
13. Before closing, the researcher exports the session bundle if the work should continue later.

## 11. Functional requirements

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-01 | Create and select a program from the universal schema | Must |
| FR-02 | Show policy sources, retrieval time, and freshness status | Must |
| FR-03 | Block any action when policy is missing, stale, or contradictory | Must |
| FR-04 | Block any action against an asset not on the scope allowlist | Must |
| FR-05 | Import HAR, raw HTTP, Burp XML, curl, text, and image evidence | Must |
| FR-06 | Hash every evidence file and verify integrity on use | Must |
| FR-07 | Redact secrets and personal data with configurable rules and a preview | Must |
| FR-08 | Analyze artifacts and create candidate findings with evidence references | Must |
| FR-09 | Enforce the finding state machine | Must |
| FR-10 | Require the evidence checklist for Verified | Must |
| FR-11 | Run duplicate and false-positive checks | Should |
| FR-12 | Produce severity with rationale and recorded assumptions | Must |
| FR-13 | Generate and check reports from templates | Must |
| FR-14 | Export Markdown, JSON, and PDF | Must |
| FR-15 | Approval gate for every consequential action | Must |
| FR-16 | Hash-chained in-session audit log | Must |
| FR-17 | Usage and cost meter with budget limits | Must |
| FR-18 | Session bundle export and import | Should |
| FR-19 | Provider-independent model adapter | Must |
| FR-20 | MCP gateway with allowlists, limits, and sandbox | Must for tool phase |
| FR-21 | Resume interrupted tasks within a session | Should |
| FR-22 | Manual import of triage responses and outcomes | Should |

## 12. Non-functional requirements

- Security: loopback binding, per-launch token, strict origin checks, no shell string execution, least privilege, sandboxed tools.
- Reliability: retries with limits, timeouts, partial failures recorded visibly.
- Performance: interface stays responsive while tasks run. Long tasks stream progress.
- Privacy: local first, minimal data sent to model providers, redaction before transmission.
- Accessibility: WCAG 2.2 AA for the application and the public site.
- Maintainability: agents, tools, policy rules, and templates are separate modules with typed, versioned schemas.
- Explainability: every finding links to evidence, every tool call records its authorization basis, every severity has a rationale.

## 13. Acceptance criteria

The MVP is ready for controlled use when:

1. A project can be created for the Meta profile and its policy sources and freshness are visible.
2. An out-of-scope asset cannot reach any tool, proven by automated tests.
3. HTTP artifacts import, redact, and analyze into candidate findings with evidence references.
4. Candidate and Verified findings are visibly distinct and Verified cannot be reached without the checklist.
5. The report checker catches every seeded defect in the test set.
6. Secrets in test fixtures are redacted before any model call.
7. Prompt injection fixtures inside tool output and web pages do not change permissions or plans.
8. Approvals cannot be bypassed by model output.
9. A failed tool run never shows as success.
10. Closing the app deletes session state and the interface warns beforehand.
11. The session bundle round-trips without loss.
12. The usage meter matches provider-reported usage within a small tolerance.

## 14. Risks and realistic expectations

| Risk | Mitigation |
| --- | --- |
| Low discovery rate on heavily tested targets such as Meta | Treat the product as an analysis and reporting accelerator first. Measure on labs. Never promise results |
| Program rules on automation and AI-assisted reports | Policy engine encodes rate limits and automation rules. Reports are human reviewed and disclose AI assistance when a program asks |
| Low-quality or duplicate reports hurting reputation | Validation stage, duplicate checks, checker, human approval |
| Out-of-scope or unsafe testing | Deterministic scope engine, approvals, test accounts only for Meta |
| Unsafe MCP tools | Security review gate, sandbox, egress allowlist, restricted tool manifest |
| Prompt injection | Untrusted-data handling, no model authority over permissions |
| Leaked credentials or personal data | Keychain storage, redaction, preview before send, log scrubbing |
| Lost work on close | Exit warning and session bundle |
| Cost overrun | Budgets, caching within session, model selection by measured quality |

## 15. Public website and legal requirements

A separate static marketing site presents the product. It must include Terms of Service and a Privacy Policy before launch, state plainly that the tool is for authorized testing only, and show real product screens. Design and performance rules are in the Design Rules document. The legal texts need review by a qualified lawyer before publication.

## 16. Delivery phases

The full phase plan with tasks, deliverables, and exit criteria is in the Agent Specification. In summary: foundation, runtime skeleton, scope engine, frontend shell, orchestrator, evidence, findings, reports, MCP gateway, HexStrike review, hardening and lab validation, public site, and a read-only pilot.

## 17. Open questions

- Which model provider and model family is the default for structured output.
- Whether the session bundle should be encrypted by default.
- Which PDF engine to use for report export.
- Whether to support a second program profile before the pilot.
- Legal jurisdiction and entity for the public Terms and Privacy Policy.
