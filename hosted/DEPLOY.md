# Deploying AI Bridge

The app is a single Node process with a SQLite database. It needs:

1. A public **HTTPS** origin (Claude and ChatGPT connect from their own
   infrastructure, so localhost will not work for them).
2. A **persistent volume** for the SQLite file.
3. `BASE_URL` set to that exact public origin — the OAuth issuer and the
   MCP resource URL are derived from it, and tokens are bound to it.
   Changing the domain later invalidates existing connections.

## Option A: Fly.io (container + volume)

App names are global on Fly.io, so `ai-bridge` in fly.toml will almost
certainly be taken — pick a unique name first (e.g. `yash-ai-bridge`),
put it in fly.toml's `app =`, and use that same name in `BASE_URL`.
`BASE_URL` must be set before the first deploy, because OAuth tokens are
bound to it.

```bash
fly launch --no-deploy --name <unique-app-name> --region bom
fly volumes create ai_bridge_data --size 1 --region bom
fly secrets set BASE_URL=https://<unique-app-name>.fly.dev
fly deploy
curl https://<unique-app-name>.fly.dev/healthz   # expect {"ok":true}
```

Note: a fresh Fly volume is root-owned while the app runs as the
unprivileged `node` user, so the image starts via `entrypoint.sh`, which
chowns `/data` and then drops privileges. Don't remove it, or the app
will crash on first boot trying to create its SQLite file.

## Option B: Render / Railway / any Docker host

Deploy the included `Dockerfile`, attach a persistent disk mounted at
`/data`, and set:

```text
BASE_URL=https://<your-public-origin>
PORT=8080
DB_PATH=/data/ai-bridge.db
```

## Option C: your own VPS

```bash
docker build -t ai-bridge .
docker run -d --restart unless-stopped -p 8080:8080 \
  -v ai-bridge-data:/data \
  -e BASE_URL=https://bridge.example.com \
  ai-bridge
```

Put Caddy or nginx in front for HTTPS, e.g. Caddy:
`bridge.example.com { reverse_proxy localhost:8080 }`

## Verify after deploying

```bash
curl https://<origin>/healthz
curl https://<origin>/.well-known/oauth-protected-resource
curl -i -X POST https://<origin>/mcp -d '{}'   # expect 401 + WWW-Authenticate
```

## Connect Claude

Customize → Connectors → Add custom connector → paste
`https://<origin>/mcp`. Claude discovers the OAuth endpoints, registers
itself, and sends the user through sign-in + consent.

## Connect ChatGPT

ChatGPT on the web → Plugins → Add custom MCP server → paste
`https://<origin>/mcp` and choose OAuth. (Plan availability for custom
MCP servers varies; check the account's Plugins page.)

## Action queue: queued emails (`queue_email`)

A connected assistant (Claude/ChatGPT) cannot send email itself. With the
`queue_email` MCP tool (existing `memory:write` scope, so no re-consent) it
queues a draft; the user's personal assistant polls the admin API, shows the
draft to the user for approval, sends it, then marks the action complete.
`list_actions` (`memory:read`) lets any connected assistant check status.

Enable the admin API by setting a long random secret, and scope it to the
operator's account:

```bash
fly secrets set ADMIN_TOKEN=<long-random-string>
fly secrets set ADMIN_USER_EMAIL=you@example.com
```

Without `ADMIN_TOKEN` the admin routes return 503. With it, they require
`Authorization: Bearer <ADMIN_TOKEN>`.

**Set `ADMIN_USER_EMAIL`.** When set, `GET /api/actions/pending` returns
only that user's actions and `complete` only works on that user's actions
(other users' ids return 404). Without it the API returns **every** user's
queued drafts — anyone who registers and calls `queue_email` could put a
draft in front of the operator's assistant, to be approved and sent from
the operator's mailbox. The server logs a startup warning in that state.
For a private deployment, also consider `SIGNUPS_CLOSED=1`, which refuses
new registrations while existing users can still sign in.

**Approval is a workflow rule, not a server guarantee.** The server only
queues drafts; it never sends anything and cannot enforce human approval.
Approval is enforced by the assistant process polling this API: it must
show the user the exact draft and recipient, send only on explicit
approval, then complete the action. Any assistant that auto-approves
breaks the guarantee, so keep that step inviolable.

Authenticated admin calls also record presence for the `ADMIN_USER_EMAIL`
account as `Muse (admin)`, so the dashboard shows the assistant as active
while it polls.

```bash
# Pending actions for the ADMIN_USER_EMAIL account
# (id, user_email, type, payload, timestamps)
curl -H "Authorization: Bearer $ADMIN_TOKEN" https://<origin>/api/actions/pending

# After approval + sending (or rejection/failure):
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"status":"done","result":"Sent via Gmail after approval"}' \
  https://<origin>/api/actions/<id>/complete
```

`status` is one of `done`, `rejected`, `failed`. Only `pending` actions
can be completed: completing an already done/rejected/failed action
returns 409 and emits no duplicate events. Never send a queued email
without the user's explicit approval of the exact draft and recipient.
Write tools are abuse-capped: `save_note`, `queue_email`, and
`publish_event` allow 60 calls/min per client, and each user may have at
most 20 pending actions.

## Import your past (ChatGPT / Claude exports)

Signed-in users get an "Import your past" section on the dashboard:

1. Export data from ChatGPT (Settings → Data controls → Export data) or
   Claude (Settings → Privacy → Export data).
2. Upload the ZIP or its `conversations.json` (50MB cap), or paste the JSON.
   ChatGPT's split `conversations-000.json`, `conversations-001.json`, …
   files inside the ZIP are merged automatically.
3. The bridge suggests candidate memories — "About you" facts (first-person
   pattern matching on the user's own messages), projects/topics from
   conversation titles, and recent-context notes — grouped with checkboxes
   (facts and projects pre-checked, recent context unchecked).
4. Only the selected candidates are saved, into that user's notes/projects,
   skipping exact duplicates. The confirmation shows saved/skipped counts.

Limits, stated on the page too: extraction is heuristic pattern matching,
**not** AI summarisation, so candidates need human review. The raw export is
parsed in memory only and discarded — never written to disk or the database.
ZIP guards: stored/deflate entries only (no ZIP64), max 1,000 entries,
100MB total uncompressed, unsafe entry names rejected. Candidates are capped
at 100 (≤50 facts, ≤30 projects, ≤20 recent) and the review stash expires
after 30 minutes.

## Phase A live core: event log, presence, live stream

Every write is also an event in an append-only, per-user log with a
monotonic `seq`: `save_note` → `fact.asserted`/`decision.made`,
`add_project` and imported projects → `entity.updated`, `queue_email` →
`action.queued`, admin completion → `action.approved` + `action.executed`
(or `action.rejected`/`action.failed`), imported facts → `fact.asserted`
with source `import:ChatGPT|Claude`. Existing notes/projects/actions tables
and behaviour are unchanged (dual-write).

New MCP tools, on the existing scopes so connected clients need no
re-consent:

- `publish_event` (`memory:write`): `{type, summary|text, entities?,
  profile?, confidence?}` where `type` is one of `fact.asserted`,
  `fact.corrected`, `decision.made`, `task.created`, `context.captured`.
  Summary capped at 4,000 chars, max 20 entities, rate-limited to 60/min
  per client. Returns `{published:{id,seq,type}, seq, id}`.
- `get_live_context` (`memory:read`): `{profile?}` → `{seq, now, profile,
  recent_events[≤20], open_actions:{count, subjects, actions}, projects,
  presence}`. Tool description tells models to call this first and publish
  decisions/facts as they happen.
- `what_changed` (`memory:read`): `{since_seq}` → `{since_seq, seq,
  latest_seq, truncated, events[≤100, oldest first]}`. `seq` is safe to
  resume from: when `truncated` is true it is the last returned event's
  seq (call again with `since_seq` = it for the next page), while
  `latest_seq` is the newest seq overall and must not be used to resume
  past a truncated page.

Presence: any authenticated MCP call upserts `(user, client)` with the
client name and last tool; authenticated admin API calls upsert
`Muse (admin)` for the `ADMIN_USER_EMAIL` account. States are active
(<2 min), idle (<30 min), away. No heartbeat events are written to the log.

Live stream (server-sent events):

```bash
# Dashboard uses the session cookie; apps/assistants can use an OAuth
# bearer token with memory:read. Resume with ?since=<seq> or Last-Event-ID.
curl -N -H "Authorization: Bearer <access-token>" \
  "https://<origin>/api/stream?since=42"
# id: 43
# event: bridge-event
# data: {"id":"evt_…","seq":43,"type":"fact.asserted","summary":"…",…}
```

The dashboard "Live" section shows presence, open-approval count, and a
timeline that prepends new events via `EventSource` (with a pause button;
events buffer while paused).

Rate limits key on the `Fly-Client-IP` header when present (Fly sets and
strips it), falling back to the socket address — behind Fly's proxy the
socket address is the proxy, which would collapse all visitors into one
rate-limit bucket. Concurrent live streams are capped at 5 per user.

Limits: fan-out is **in-process**, so the live stream assumes a **single
server instance** — running multiple machines would need Postgres/Redis
pub-sub. A Fly trial machine that stops every 5 minutes will drop
long-lived SSE connections (clients reconnect and resume by seq, and the
dashboard timeline catches up, but "live" needs an always-on machine —
add a card). Consumer Claude/ChatGPT cannot receive pushes; they get the
latest state on their next tool call, which is near-real-time, not push.

## Before opening it to the public

- [ ] Backups of the SQLite volume (e.g. Litestream or scheduled snapshots)
- [ ] Email verification + password reset (needs a mail provider)
- [ ] Move to Postgres if you outgrow a single instance
- [ ] Privacy policy + terms pages (connector directories ask for them)
- [ ] Rate limits / abuse controls at the proxy
- [ ] Consider a managed identity provider (Auth0, WorkOS, Stytch) instead
      of the built-in authorization server as usage grows
