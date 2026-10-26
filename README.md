# Sentinel AI

AI-orchestrated bug bounty research platform. Local-first, single-user MVP.

## Architecture

```
sentinel-ai/
├── frontend/          # Next.js + TypeScript (dashboard, AI chat, findings, reports)
├── runtime/           # Python (AI orchestration, MCP client, scope engine, tool gateway)
├── packages/
│   └── shared-schemas/ # TypeScript types generated from Pydantic models
├── Document/          # PRD, TRD, System Architecture, Design Rules, Agent Spec
└── scripts/           # Launcher and dev utilities
```

## Quick Start

### Prerequisites

- Node.js 20+ and pnpm
- Python 3.12+ and uv

### Install

```bash
pnpm install
cd runtime && uv sync
```

### Run (development)

```bash
pnpm dev
```

This starts both the Python runtime (loopback only) and the Next.js frontend.

### Test

```bash
pnpm test          # frontend tests
cd runtime && uv run pytest  # runtime tests
```

## Documents

- [PRD](Document/PRD.md)
- [System Architecture](Document/System%20Architecture.md)
- [TRD](Document/TRD.md)
- [Design Rules](Document/Design%20Rules.md)
- [Agent Specification](Document/Agent%20Specification.md)

## Security

- Runtime binds to 127.0.0.1 only with a per-launch token.
- No secrets in browser code, logs, or exports.
- Scope decisions are deterministic code, never model output.
- Tools run in isolated subprocesses with sanitized environments.

## License

Private. All rights reserved.
