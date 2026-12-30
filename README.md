# AI Bridge (Synq)

I use Claude, ChatGPT and Muse almost every day, and the annoying part
is that none of them know what the others know. I kept re-explaining the
same projects and decisions in every tool.

So I built this: one MCP server that all of them connect to. Whatever
happens in one place gets written to a shared event log, and the others
can read the current state when they need it. I'm calling the product
Synq now, the repo name is still ai-bridge because that's what it
started as.

Live instance: https://synq-live.fly.dev
MCP endpoint: `https://synq-live.fly.dev/mcp`

Sign-ups on my instance are closed for now (a security review pointed
out that strangers could sign up and queue things into my own
assistant's inbox — that got fixed, but I'm keeping it closed until
it's ready for other people). You can self-host it, instructions below.

## What it actually does

- **Shared memory** — notes and projects any connected AI can read and
  write (`save_note`, `search_notes`, `list_projects`, `add_project`).
  Everything is scoped per user.
- **Event log** — instead of just storing notes, things that happen get
  appended as events with a sequence number. `get_live_context` gives an
  AI the current state plus recent changes, `what_changed` gives it
  everything since the last sequence number it saw, and
  `publish_event` is how AIs record facts/decisions as they happen.
- **Presence** — the dashboard shows which AIs have been active recently.
  It's based on tool calls, so it's approximate.
- **Email queue** — this came from a real annoyance: I asked Claude to
  send an email and it couldn't. Now it can call `queue_email`, which
  puts a draft in a queue. My assistant polls the queue, shows me the
  exact draft, and only sends after I approve. Worth being clear: the
  server itself never sends anything, and the approval step is enforced
  by the assistant's workflow, not by this code. If you self-host, you
  need something polling the queue that follows that rule.
- **Import** — you can upload a ChatGPT or Claude data export and it
  pulls out candidate memories for you to review before saving. It's
  heuristic extraction, not magic, expect to reject a fair amount. The
  raw export isn't stored.
- **Dashboard** — a simple web UI with a live timeline over SSE.

## Stack / how it works

Node 22+, no npm dependencies, SQLite via `node:sqlite`, one file
(`hosted/app.mjs`) for basically everything. That was a deliberate
choice to keep deployment trivial, though the file is getting long and
I'll probably split it at some point.

Auth is the part I spent the most time on: it's a full OAuth 2.1
authorization server — dynamic client registration, PKCE, scoped tokens
(`memory:read` / `memory:write`), refresh token rotation, revocation.
Claude and ChatGPT both connect to it as a custom MCP connector and go
through the normal consent flow.

There are 19 tests (`hosted/test/app.test.mjs`) covering the OAuth flow,
per-user isolation, the queue, import, and the event log. They've
caught real bugs, including a few from an external review (open
redirect, rate-limit IP handling behind Fly's proxy, `what_changed`
returning a sequence number you couldn't safely resume from).

## Connecting Claude / ChatGPT

Claude: Customize → Connectors → Add custom connector →
`https://synq-live.fly.dev/mcp` (or your own instance's `/mcp`).

ChatGPT (web): Plugins → Add custom MCP server → same URL, OAuth.
Whether your plan allows custom MCP servers varies.

## Running your own

```bash
cd hosted
npm test
npm start
```

For a real deployment you need a public HTTPS origin (Claude/ChatGPT
connect from their servers, so localhost won't work for them) and a
persistent disk for the SQLite file. [hosted/DEPLOY.md](hosted/DEPLOY.md)
has the Fly.io setup I use, including the env vars (`BASE_URL`,
`ADMIN_TOKEN`, `ADMIN_USER_EMAIL`, `SIGNUPS_CLOSED`).

## Limitations, honestly

- It does **not** sync your ChatGPT/Claude chat history live. There's
  no official API for that. AIs only know what gets published to the
  bridge during a conversation, plus whatever you import.
- Consumer Claude/ChatGPT can't receive pushes. They get fresh state
  when they call a tool. The SSE stream is for clients that can
  subscribe (the dashboard, your own apps).
- A Plus/Pro subscription doesn't give you API access, and this doesn't
  change that.
- No email verification or password reset yet. Don't open sign-ups on
  your instance until you've thought about that.
- The Python files in the root (`server.py`, `bridge.py`) are the
  original prototype I started with. The hosted Node app is the real
  thing.

## Where I want to take it

- Coordination between AIs: claimable tasks and handoffs, so one model
  can pass work to another (e.g. Claude writes, GPT generates images,
  something else deploys). This is the part I'm most interested in.
- Semantic search over memory instead of keyword matching.
- Contradiction detection when two AIs record conflicting facts.
- Maybe shared workspaces for teams, later.

## About

Built by me, [Yash Jagtap](https://github.com/Yashjagtap29) — final-year
AI & Data Science student in Pune. I use it daily, which is how most of
the bugs got found. Issues and PRs welcome, though I can't promise fast
replies during exam season.
