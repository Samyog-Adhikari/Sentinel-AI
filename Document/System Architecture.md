# Sentinel AI: System Architecture

Version 2.0. Runtime-only local MVP.

## 1. Architecture in one paragraph

The researcher uses a Next.js interface in a local browser. That interface talks only to a Python runtime on the same machine. The runtime is the single trusted component. It holds secrets, calls model providers, enforces scope, drives approved tools through a sandboxed gateway, and keeps all state in memory. Nothing is stored after the session unless the researcher exports it.

## 2. System context

```
  Researcher
      |
      v
  Browser (Next.js interface, no secrets, no stored data)
      |  loopback HTTP + SSE, session token
      v
  Local Runtime (Python, FastAPI)  <---- trusted zone
      |            |             |
      |            |             +--> Model provider APIs (HTTPS, redacted content only)
      |            |
      |            +--> Official program pages (policy retrieval, read only)
      |
      +--> MCP Gateway --> Isolated subprocesses --> Egress proxy --> Approved targets only

  Session folder (temporary)  <---- evidence files, audit log, wiped on exit
```

External parties: model providers, official bug bounty program pages, and, after approval, in-scope targets reached through the egress proxy. There is no Sentinel-owned server in the data path.

## 3. Trust zones

| Zone | Contents | Trust |
| --- | --- | --- |
| Browser | Next.js pages and scripts | Low. Holds no secrets, makes no decisions |
| Runtime core | api, policy, scope, approvals, orchestrator, audit | High. The only place permissions are decided |
| Model zone | Provider adapter and the model itself | Medium. Output is data that must validate. Never authoritative |
| Tool zone | Isolated subprocesses and MCP servers | Low. Treated as hostile and isolated |
| Target zone | Program assets reached through the proxy | Untrusted. Everything returned is data |
| Evidence zone | Files in the session folder | Untrusted content with trusted hashes |

The core rule is that data may flow from lower zones to higher zones only after validation, and authority never flows upward. A model or a tool can suggest. Only the runtime core can authorize.

## 4. Components

```
  +------------------------------ Runtime core ------------------------------+
  |                                                                          |
  |  api -----> orchestrator -----> agents ----> llm adapter ---> providers  |
  |   |            |    |             |                                        |
  |   |            |    |             +--> retrieval (in-memory index)         |
  |   |            |    |                                                       |
  |   |            |    +--> approvals ---> user                                |
  |   |            |                                                           |
  |   |            +--> scope engine <--- policy store <--- policy ingestion   |
  |   |            |                                                           |
  |   |            +--> gateway ---> subprocess sandbox ---> egress proxy ---> targets    |
  |   |                                                                        |
  |   +--> evidence ---> redaction ---> findings ---> reports                  |
  |                                                                            |
  |  audit (hash chain)   usage meter   session store (in memory)             |
  +----------------------------------------------------------------------------+
```

The gateway can only be reached from the orchestrator after the scope engine has returned allow or an approval has been granted. The orchestrator is the only caller. The agents have no handle to the gateway.

## 5. Key flows

### 5.1 Starting a project

1. The researcher selects a program.
2. Policy ingestion fetches official pages, extracts rules into the ProgramProfile, and stores source references and hashes of the quoted text.
3. The researcher reviews the extracted rules and confirms them. The profile gets a verified timestamp.
4. Assets are added. Each is evaluated by the scope engine immediately and labeled in scope, out of scope, or unresolved.

### 5.2 Running a research task

1. The Research Planner agent returns a plan as typed steps.
2. For each step the orchestrator creates a proposal and asks the scope engine for a decision.
3. Allowed steps that are consequential become approval requests showing the exact payload.
4. After approval the gateway validates arguments against the tool manifest, starts an isolated subprocess, and runs the tool through the egress proxy.
5. Output is stored as untrusted evidence, hashed, and redacted.
6. Analysis agents read redacted evidence inside the quarantined data region and return structured claims with evidence references.
7. Validation and Severity agents review claims. The findings module applies the state machine and the evidence checklist.
8. Every step writes an audit event.

### 5.3 Scope decision

```
  proposal --> policy fresh? --no--> DENY (policy_stale)
                  |yes
                  v
          normalize target --> excluded? --yes--> DENY
                  |no
                  v
          in scope? --no--> DENY
                  |yes
                  v
          resolves to public address? --no--> DENY
                  |yes
                  v
          method allowed? --no--> DENY
                  |yes
                  v
          rate and account ok? --no--> DENY
                  |yes
                  v
          consequential? --yes--> NEEDS APPROVAL --> user decides
                  |no
                  v
                ALLOW
```

Any error at any step is a denial.

### 5.4 Report creation

A Verified finding is selected. The Report Agent drafts from claims and evidence only. The checker runs deterministic rules and then an optional model review. The researcher edits, re-checks, and exports. The export is blocked while the checker reports a blocking defect, with an explicit override that is logged.

### 5.5 Closing the session

The interface lists unexported findings, evidence, and reports. The researcher exports a bundle or downloads reports. On exit the runtime stops tool processes, deletes the session folder, and ends.

## 6. State machines

### Finding

New, Candidate, Investigating, Needs Evidence, Verified, Report Drafted, Submitted, Triaged, Resolved. Side exits from any non-terminal state: False Positive, Duplicate, Out of Scope, Not Applicable, Rejected, Closed.

Transition guards:

- Candidate requires at least one evidence reference and one labeled hypothesis.
- Verified requires reproduction steps that were executed or independently confirmed, expected and actual behavior, demonstrated impact, and an in-scope asset check at test time. A model score cannot satisfy these.
- Report Drafted requires Verified.
- Submitted is set only by the researcher after submitting through the official channel.

### Task

Queued, Running, Waiting Approval, Succeeded, Failed, Cancelled. A task becomes Succeeded only when every required output validates. Timeouts, crashes, and malformed outputs set Failed. A Failed task never feeds a finding transition.

### Approval

Requested, Approved, Denied, Expired, Consumed. Single-use approvals are Consumed on first use. The payload hash in the approval must equal the payload hash at execution, otherwise the run is denied.

## 7. Data and storage

| Data | Location | Lifetime |
| --- | --- | --- |
| Records (programs, projects, findings, tasks, approvals, reports) | Runtime memory | Session |
| Evidence files and redacted copies | Session folder | Session |
| Audit log | Memory with a mirror in the session folder | Session |
| Retrieval index | Memory | Session |
| API keys | OS keychain or environment | Outside the app |
| Exports | Researcher's chosen download location | Researcher controlled |

A repository interface isolates storage so that SQLite can replace memory later.

## 8. Interfaces

- Browser to runtime: HTTP with a bearer token and SSE, loopback only.
- Runtime to providers: HTTPS through the adapter, redacted input only.
- Runtime to MCP servers: stdio to isolated subprocesses.
- Sandbox to internet: only through the egress proxy.
- Runtime to official program pages: read-only HTTPS fetch with a fixed user agent and a low rate.

## 9. Failure modes and responses

| Failure | Response |
| --- | --- |
| Policy cannot be fetched or parsed | Block dependent actions, show the gap, allow manual entry with a source note |
| Model returns invalid structure | Retry within limits, then fail the task visibly |
| Provider outage or rate limit | Back off, show status, never fall back silently to a different provider |
| Tool timeout or crash | Mark failed, terminate subprocess, clean up temp directory, keep partial output as evidence flagged incomplete |
| Proxy blocks a request | Record as a scope event, pause the run, ask the researcher |
| Evidence hash mismatch | Quarantine the file and block use |
| Runtime crash | Session is lost by design, the interface says so and points to any exported bundle |
| Browser reload | Interface reconnects, the runtime still holds state |

## 10. Deployment view

The MVP is a local install on the researcher's machine: the runtime and the Next.js app. There is no Docker dependency and no cloud deployment. Tools run as isolated subprocesses with process-level sandboxing. The public marketing site is a separate static build with no connection to the runtime.

```
  Local machine
    - Runtime process (loopback only)
    - Next.js process
    - Tool subprocesses (started by the gateway, isolated, temporary)
    - Egress proxy (loopback, started by the runtime)

  Public internet (separate)
    - Static marketing site, Terms, Privacy Policy, sitemap, robots
```

## 11. Design decisions and alternatives

| Decision | Reason | Alternative considered |
| --- | --- | --- |
| Python runtime beside Next.js | Tools, MCP, and orchestration are strongest in Python and need a trusted process | Run everything in Next.js route handlers. Rejected because it puts command execution and secrets close to browser-facing code |
| In-memory state | Smallest possible surface and fastest build | SQLite from day one. Deferred, interface ready |
| Deterministic scope engine | Rules must be testable and immune to prompt content | Model-based scope checks. Rejected |
| Egress proxy | Enforces target limits even if a tool misbehaves | Trust each tool to respect arguments. Rejected |
| Process sandbox over Docker | No installation dependency, simpler for single-user local MVP | Docker containers. Deferred, gateway interface supports both |
| Gateway after the core | Tool phase can ship later without blocking the MVP | Build tools first. Rejected |
| Single provider first, adapter from day one | Faster start, no lock-in | Multi-provider routing. Deferred |

## 12. Growth path

1. Optional encrypted local persistence.
2. More program profiles and templates.
3. More reviewed MCP tools, each behind its own manifest entry.
4. Team features only if hosting is introduced, with real authentication and a database at that point.

## 13. Architecture acceptance checks

- Static analysis confirms no module outside the orchestrator can import the gateway.
- A test proves the runtime refuses non-loopback binding.
- A test proves a request without the token or with a wrong Host header fails.
- A test proves no secret value appears in any response, log line, prompt, or export.
- A test proves the egress proxy blocks private, loopback, link-local, and metadata addresses and a DNS rebinding case.
