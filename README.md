# AI Bridge

**One live shared mind for every AI you use** — so Muse, Claude, and
ChatGPT understand the same things, at the same time, and you never
re-explain yourself again.

Live demo: https://yash-ai-bridge.fly.dev · MCP endpoint:
`https://yash-ai-bridge.fly.dev/mcp`

## The problem

People use several AI assistants. Each one knows different things about
them — projects, preferences, decisions. Switching tools means starting
from zero, and asking one AI to act on something another AI knows is
impossible.

## What it does

AI Bridge is an OAuth-protected [MCP](https://modelcontextprotocol.io)
server that every AI connects to. Everything that happens becomes an
**event** in one append-only log, and memory, current state, presence, and
audit are views over it.

- **Live context** — `get_live_context` returns current state, recent
  changes, open approvals, and which AIs are active right now.
- **Publish as you go** — `publish_event` records facts and decisions the
  moment they happen; `what_changed` tells an AI exactly what changed
  since it last looked.
- **Shared memory** — `save_note`, `search_notes`, `list_projects`,
  `add_project`, scoped per user with read/write permissions.
- **Action queue** — ask Claude to send an email and it calls
  `queue_email`; your assistant shows you the exact draft, you approve,
  it sends. The server only queues drafts and never sends anything itself;
  human approval is enforced by the assistant workflow that polls the
  queue, not by the server.
- **Import your past** — upload a ChatGPT or Claude export ZIP; candidate
  memories are extracted for your review before anything is saved, and the
  raw export is discarded.
- **Live dashboard** — presence row, approvals, and a timeline that
  updates in real time over server-sent events.

## How it works

- **Stack:** Node.js ≥22, zero npm dependencies, `node:sqlite`, Docker.
- **Auth:** OAuth 2.1 authorization server built in — dynamic client
  registration, PKCE (S256), scoped tokens (`memory:read`,
  `memory:write`), refresh-token rotation, revocation, per-user isolation.
- **Real-time:** SSE stream with sequence-based resume for clients that
  can subscribe; Claude/ChatGPT get latest state on every tool call
  (consumer apps can't receive pushes — anyone promising otherwise is
  overselling).
- **Tests:** 19 end-to-end tests covering OAuth, isolation, PKCE, the
  action queue, import, the event log, presence, and the live stream.

## Connect Claude

Customize → Connectors → Add custom connector →
`https://yash-ai-bridge.fly.dev/mcp`

## Connect ChatGPT

ChatGPT on the web → Plugins → Add custom MCP server → same URL, choose
OAuth. (Plan availability for custom MCP servers varies.)

## Run it yourself

```bash
cd hosted
npm test     # 19 tests
npm start    # node app.mjs
```

Deploy guide: [hosted/DEPLOY.md](hosted/DEPLOY.md). It needs a public
HTTPS origin (`BASE_URL`) and a persistent volume for SQLite.

## What this is not

- It does **not** sync or scrape ChatGPT/Claude consumer chats — there is
  no official API for that.
- It does **not** turn a ChatGPT Plus / Claude Pro subscription into API
  access. Subscriptions and API billing are separate.
- The server itself never sends, messages, or pays — it only queues
  drafts for an assistant to act on after human approval (a workflow
  rule the assistant must honour; the server cannot enforce it). User
  memory is never used for training.

## Roadmap

- Coordination: claimable tasks and handoffs between AIs
- Understanding: entity graph, contradiction detection, semantic search
- Ingest: calendar, email, GitHub, browser capture — scoped and switchable
- Teams: shared workspaces with roles and admin audit

Built by [Yash Jagtap](https://github.com/Yashjagtap29), an AI & Data
Science engineering student, with Muse.
