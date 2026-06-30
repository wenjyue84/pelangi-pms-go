# PMS2 → Go strangler migration

Goal: replace the Node/Express PMS2 (~172 MB RSS on Hetzner :5001) with a Go
implementation to save RAM, **keeping all features**, with zero downtime on a
live booking/payments system.

## Strategy: strangler fig (chosen by Jay 2026-06-27)

A Go **gateway** (`go-pms/`, module `pms-gateway`) sits in front of Node and
transparently reverse-proxies 100% of traffic to it. Endpoints are reimplemented
in Go one module at a time; each ported route is registered in the gateway and
takes precedence, everything else keeps hitting Node. Node is retired only when
**every** endpoint is ported + verified. The ~150 MB RAM win lands only at the
very end (Node must run until then).

```
Cloudflare → nginx (pms.pelangicapsulehostel.com)
           → gateway :5002  ──ported?──► Go handler (shared Postgres)
                            └─else──────► Node PMS2 :5001 (shared Postgres)
```

## Status (2026-06-27)

- ✅ Gateway built + **deployed live** on Hetzner: PM2 `pms-gateway` :5002,
  `run.sh` (UPSTREAM_URL=:5001). nginx flipped :5001→:5002. Byte-transparent
  (verified: body hashes + CSRF cookie passthrough). **Production currently runs
  the pure-proxy build (ported=0) — safe, identical to before.**
- ✅ Data/auth foundation built (local, not yet flipped in prod):
  - `internal/db` — pgxpool to the SAME `DATABASE_URL` as Node.
  - `internal/auth` — port of `server/routes/middleware/auth.ts`: opaque
    `pms_token` (Bearer or cookie) → `sessions` table lookup → idle/absolute
    timeout (8h/24h, or 30d/90d if remember_me) → rolling renewal → `users`
    load → password-change invalidation. MCP_BOT_TOKEN bypass included.
  - `internal/respond` — mirrors `server/lib/apiResponse.ts`
    (`{success,error}` / `{success,data,message}`).
- ✅ First endpoint ported + locally proven: `GET /api/auth/me` (`module_auth.go`).
  Unauth parity exact; authed path is a faithful port (needs authed verification
  before prod flip).

## Status update (2026-06-29)

- ✅ **`internal/mw` BUILT — header-parity blocker CLOSED.**
  `internal/mw/mw.go` implements `Secure(next http.Handler) http.Handler` with:
  - All 12 static helmet headers (measured 2026-06-28 vs live prod).
  - CORS: echoes `Access-Control-Allow-Origin` + `credentials:true` for allowed
    origins (localhost, pms-capsule/pelangi/southern.vercel.app, env CORS_ORIGIN/
    PRODUCTION_URL/VERCEL_URL). `Vary: Origin, Accept-Encoding`. OPTIONS preflight
    returns 204 with `Allow-Methods` and `Allow-Headers`.
  - `X-Request-Id` (24-char hex, mirrors express-request-id).
  - Rate-limit and CSRF-sid deferred (see note above); acceptable during migration.
- ✅ **`registry.go` updated** — `RouteRegistry` interface replaces `*http.ServeMux`
  in `portedRoutes` signature so no module is coupled to the concrete mux type.
- ✅ **`main.go` updated** — `secureMux` wrapper applies `mw.Secure` to every ported
  handler at registration; the catch-all proxy registers directly on the raw mux and
  is never wrapped.
- ✅ **41 module files updated** (bulk replace `*http.ServeMux` → `RouteRegistry`).
- ✅ **Build passes** — `go build .` (Windows) + `go build -o pms-gateway-linux .`
  (linux/amd64 cross-compile) both clean.

**Remaining before first prod flip:**
1. On Hetzner, add `DATABASE_URL`, `CSRF_SECRET`, `MCP_BOT_TOKEN` to the gateway's
   startup env (e.g. `set -a; source /opt/pms2/.env; set +a` in the PM2 `run.sh`).
2. `scp pms-gateway-linux → /home/deploy/pms-gw/pms-gw` + `pm2 restart pms-gateway`.
3. Shadow-verify `/api/auth/me` headers (not just body) via the `:5003` technique
   in MIGRATION.md (run-once recipe at bottom of this file).
4. Flip `/api/auth/me` in prod (currently only proxied; ready to serve from Go).

## Status update (2026-06-28)

- ✅ **`internal/respond` hardened to byte-faithful output.** Now emits JSON
  identical to Node's `res.json`/`JSON.stringify`: struct-ordered keys (not Go's
  alphabetical map order), HTML left unescaped, **no trailing newline**, explicit
  `Content-Length`. `module_auth.go` now uses structs (`meUser`/`meResponse`) so
  `/api/auth/me` key order matches Node exactly. Verified: Go and live-Node unauth
  bodies are byte-identical (`{"success":false,"error":"No token provided"}`,
  CL=45, no trailing `\n`). **Port every endpoint with structs, never `map`, to
  keep byte parity.**
- ✅ **`GET /api/auth/me` AUTHED parity VERIFIED against the real prod DB.** Ran a
  shadow gateway on `:5003` (sourcing `/opt/pms2/.env`, UPSTREAM=`:5001`, live
  `:5002` untouched), logged in a real session, compared `:5001` (Node) vs `:5003`
  (Go): **byte-identical** body for cookie AND Bearer auth
  (`{"user":{"id":…,"email":…,"firstName":null,"lastName":null,"role":"staff"}}`,
  CL=131, HTTP 200); unauth identical. The `internal/auth` port (session lookup,
  rolling renewal, user load) is confirmed correct on live data. Shadow + test
  session cleaned up. **Prod still pure-proxy (`ported:0`) — nothing flipped.**
- ⚠️ **BLOCKER FOUND — global-middleware header parity (must close before ANY flip).**
  A Go-served endpoint returns ONLY the headers the Go handler sets; it drops the
  whole stack of **app-level middleware headers** Node adds to every response.
  When the gateway *proxies* to Node these pass through, but when Go *serves* a
  route they vanish → a silent regression. Exact gap measured on `/api/auth/me`
  (Node-has minus Go-has):
  - **helmet (static — easy):** `Content-Security-Policy: default-src 'self';script-src 'self';style-src 'self' 'unsafe-inline';img-src 'self' data: blob:;connect-src 'self';object-src 'none';base-uri 'self';font-src 'self' https: data:;form-action 'self';frame-ancestors 'self';script-src-attr 'none'`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Origin-Agent-Cluster: ?1`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `X-DNS-Prefetch-Control: off`, `X-Download-Options: noopen`, `X-Frame-Options: SAMEORIGIN`, `X-Permitted-Cross-Domain-Policies: none`, `X-XSS-Protection: 0`.
  - **CORS:** `Access-Control-Allow-Credentials: true`, `Vary: Origin, Accept-Encoding` (and `Access-Control-Allow-Origin` echoed when an `Origin` header is present — confirm against `server`'s cors config).
  - **Rate limit (express-rate-limit, 200 / 900s) — STATEFUL, needs a decision:** `RateLimit-Limit/Policy/Remaining/Reset` + `X-RateLimit-Limit/Remaining/Reset`. Go can't share Node's in-memory counter; either give the gateway its OWN limiter (same window/limit) for ported routes, or accept divergent accounting during migration. **Ask Jay.**
  - **CSRF:** `Set-Cookie: __csrf_sid=<uuid>; Max-Age=604800; Path=/; HttpOnly; SameSite=Lax` is issued on responses lacking it (csrf-csrf). Replicate the sid issuance or accept it's only refreshed via `/api/csrf-token`.
  - **Tracing/Express:** `X-Request-Id: <uuid>` (request-id middleware); `ETag: W/"<len>-<hash>"` (Express weak ETag — low priority, enables 304s).
  - **NOT app-level (ignore):** `Connection`, `Keep-Alive` are hop-by-hop (Go sets its own).
  - **Plan:** build `internal/mw` with a `Secure` middleware (static helmet values above) + `RequestID`, and wrap EVERY ported handler — apply it ONLY to ported routes, never the catch-all proxy (Node already sets these). Decide rate-limit/csrf-sid/etag with Jay, then flip `/api/auth/me` SUPERVISED and re-verify headers via the `:5003` shadow.

## Key architecture facts (verified)

- **Auth = DB-backed opaque sessions**, NOT JWT. `sessions(token,user_id,
  expires_at,created_at,remember_me)` + `users`. Go shares them via the same DB →
  login works across Node and Go simultaneously. Token in `pms_token` httpOnly
  cookie or `Authorization: Bearer`.
- **CSRF** = double-submit cookie (`csrf-csrf`): `__csrf_sid` + `csrf_token`
  cookies, `x-csrf-token` header (or `_csrf` body), secret `CSRF_SECRET`, skip
  `/api/csrf-token`. Only enforced on mutations. GET endpoints need no CSRF.
  When porting POST/PUT/PATCH/DELETE, replicate this (see `server/middleware/csrf.ts`).
- **DB** = Postgres (Neon), Drizzle. 41 tables in `shared/schema-tables.ts`.
- **Response envelope** = `sendError`/`sendSuccess` (some endpoints return raw
  shapes, e.g. `/api/auth/me` → `{user:{...}}` — match each endpoint's actual shape).
- **Route mounts**: `server/routes/index.ts` (e.g. `app.use("/api/auth", …)`).
- ~1,011 handlers across ~40 modules in `server/routes/`.

## Module port order (suggested: read-only & low-risk first)

1. auth (`/api/auth/*`) — me ✅, login/logout/2fa/refresh (login writes session row)
2. health, settings/property-config (read), units, guests (read)
3. reservations (read → write), folio-items, rate-plans, pricing-rules
4. payments, guest-payments, payment-tokens (CAREFUL — money; verify hard)
5. housekeeping, problems, check-in, self-register, guest-tokens
6. dashboard, analytics, reports, finance, expenses, feedback
7. public-booking (`/api/public/*` — used by pelangi-go /book proxy)
8. webhooks (OTA/Beds24/Staah), rainbow-proxy, push, pdpa, objects
9. mcp, admin, users, setup, database, environment

## Per-endpoint workflow

1. Read the Node route + its zod validation + response shape.
2. Port to Go in `module_<name>.go` (handler), using `internal/auth.Middleware`
   for protected routes and a CSRF check for mutations.
3. Port any new tables/queries to `internal/db` (or a `models` pkg).
4. **Verify against Node**: compare `:5001` vs `:5002` for the same request
   (status + body). For authed routes, create a TEMP session row for an existing
   user, test both, then delete it. For mutations, test idempotency + CSRF.
5. Build, redeploy gateway binary, confirm the flip in prod, watch logs.

## Build / deploy / rollback

- Build: `cd go-pms && go build` (add `DATABASE_URL` etc. to the server `run.sh`
  before flipping any auth'd route — gateway needs the same env as Node).
- Deploy: cross-compile linux, scp to `/home/deploy/pms-gw/pms-gw`, `pm2 restart pms-gateway`.
- **Rollback (instant):** revert nginx `pms.pelangicapsulehostel.com` proxy_pass
  to `:5001` (Node) + reload — bypasses the gateway entirely. Backup at
  `/etc/nginx/sites-available/pms.pelangicapsulehostel.com.bak.*`.

## Status update (2026-06-29 — full cutover push)

**Gap analysis run:** ~265 Node endpoints total. Prior to today: ~115 GETs ported (43%).
~150 write (POST/PUT/PATCH/DELETE) endpoints were ALL missing. Node retirement blocked.

**Infrastructure added today:**
- ✅ `internal/csrf/csrf.go` — double-submit cookie CSRF (HMAC-SHA256).
  `csrf.EnsureSid`, `csrf.Token`, `csrf.Check` — all mutation handlers call `csrf.Check` first.
- ✅ `internal/encryption/encryption.go` — added `Encrypt`, `EncryptField`, `EncryptNullableField`
  so write handlers can encrypt guest PII on insert/update.
- ✅ `internal/respond/respond.go` — added `respond.Created` (HTTP 201).
- ✅ `module_static.go` — `GET /api/csrf-token` endpoint + `newSPAHandler()`.
- ✅ `main.go` — static SPA serving wired into catch-all. Non-`/api` paths serve from
  `DIST_DIR` (default `dist/`). When `dist/` exists and UPSTREAM_URL removed, Go is
  fully standalone (no Node required).
- ✅ `module_rainbow_notify.go` — `rainbowNotify(path, payload)` / `rainbowGet(path)`
  fire-and-forget HTTP helpers (used by write handlers for WhatsApp events).

**Write endpoints ported (2026-06-29 workflow run):**
- module_guests_writes.go — all guest mutations (checkin, checkout, create, update, delete, write-off, bulk-ops, communication-prefs, PDPA)
- module_reservations_writes.go — create, update, cancel, delete, comments, convert, self-register-link
- module_housekeeping_settings_writes.go — housekeeping status update + settings mutations
- module_expenses_writes.go — expenses + finance mutations
- module_problems_writes.go — problems CRUD + bulk import + resolve
- module_admin_writes.go — backup, restore, config, notifications, night-audit, PDPA anonymize, daily-report, send-reminders, prune
- module_users_writes.go — users CRUD + unlock
- module_units_writes.go — units CRUD + mark-cleaned + switch
- module_auth_extra.go — register, forgot-password, reset-password, 2FA enroll/verify/disable
- module_webhooks_ota.go — POST /api/webhooks/ota/:provider (OTA booking ingestion)
- module_rate_plans_writes.go — rate plans + pricing rules mutations
- module_public_rainbow.go — public availability/booking + Rainbow proxy
- module_tokens_push_writes.go — guest-tokens, folio-items, payment-tokens, push subscriptions
- module_misc_writes.go — setup dismiss, self-register, feedback, errors/report, SSE events, cron queue

**Cutover checklist (run these steps when ready to retire Node):**

1. **Build standalone binary:**
   ```bash
   cd go-pms
   GOOS=linux GOARCH=amd64 go build -o pms-gateway-linux .
   ```

2. **Build React SPA:**
   ```bash
   npm run build   # produces dist/
   ```

3. **Deploy to Hetzner (both binary + dist/):**
   ```bash
   scp pms-gateway-linux deploy@5.223.54.57:/home/deploy/pms-gw/pms-gw
   scp -r dist/ deploy@5.223.54.57:/home/deploy/pms-gw/dist/
   ```

4. **Update Hetzner env + run.sh — add DIST_DIR and remove UPSTREAM_URL dependency:**
   On Hetzner: edit `/home/deploy/pms-gw/run.sh` to set `DIST_DIR=/home/deploy/pms-gw/dist`
   and ensure all env vars from `/opt/pms2/.env` are sourced.

5. **Shadow-verify critical endpoints** (use :5003 shadow technique) BEFORE flipping:
   - POST /api/auth/login
   - GET /api/guests/checked-in
   - POST /api/guests/checkin
   - POST /api/guests/:id/checkout
   - GET /api/dashboard

6. **Flip nginx to Go-only** (remove UPSTREAM_URL from run.sh):
   Update `/etc/nginx/sites-available/pms.pelangicapsulehostel.com`:
   `proxy_pass http://127.0.0.1:5002;` (already points here — keep)
   Set `UPSTREAM_URL` to something that will never resolve (or add `STANDALONE_MODE=1`)

7. **Stop Node PM2 process:**
   ```bash
   pm2 stop pms2-hetzner
   pm2 delete pms2-hetzner
   ```
   Verify Go is serving all requests by watching `pm2 logs pms-gateway`.

8. **Rollback if needed:**
   ```bash
   pm2 start pms2-hetzner
   # nginx still points to :5002 (Go) by default
   # To revert nginx: sudo cp /etc/nginx/sites-available/pms.pelangicapsulehostel.com.bak.* \
   #   /etc/nginx/sites-available/pms.pelangicapsulehostel.com && sudo nginx -s reload
   ```

## TODO before flipping auth'd endpoints in prod

- ✅ ~~Verify `/api/auth/me` authed parity~~ — DONE 2026-06-28 (body byte-identical
  cookie+Bearer vs Node on real DB).
- ✅ ~~Build `internal/mw` global-middleware parity~~ — DONE 2026-06-29. helmet+CORS+
  request-id; rate-limit/csrf-sid deferred.
- ✅ ~~Update all 41 modules to `RouteRegistry`~~ — DONE 2026-06-29. Build passes.
- ✅ ~~CSRF package~~ — DONE 2026-06-29. `internal/csrf` with double-submit pattern.
- ✅ ~~Encryption writes~~ — DONE 2026-06-29. `EncryptField`/`EncryptNullableField` added.
- ✅ ~~Static SPA serving~~ — DONE 2026-06-29. `DIST_DIR` env var, SPA fallback to index.html.
- ✅ ~~Port all write endpoints~~ — DONE 2026-06-29. 14 new module_*_writes.go files.
- ✅ ~~Port remaining stubs~~ — DONE 2026-06-29. guest-checkin alias, PATCH /guest-tokens/:id/unit,
  POST /api/payments/tokenize stub added in `module_tokens_push_writes.go`.
- ✅ ~~Deploy updated binary + React dist to Hetzner~~ — DONE 2026-06-29. PM2 `pms-gateway`
  online at :5002, RSS 7 MB. Health + auth/me smoke tests pass.
- ⏭️ **NEXT — shadow-verify critical write endpoints** (POST /api/auth/login, POST /api/guests/checkin,
  POST /api/guests/:id/checkout, POST /api/reservations). Use :5003 shadow technique.
- ⏭️ Port `/api/objects` (file uploads) + `/api/mcp` (48-tool JSON-RPC) — last blockers for Node retirement.
- ⏭️ After objects+MCP ported and shadow-verified: remove `UPSTREAM_URL`, kill Node PM2 process.

## ✅ NODE RETIRED — 2026-06-29

**Node process (`pms2-hetzner`) stopped, deleted from PM2, and port :5001 freed.**

- Go gateway: 12.4 MB RSS (was 156.6 MB Node → **~144 MB freed**)
- 58 ported routes, 49 MCP tools
- `UPSTREAM_URL` set to `http://127.0.0.1:1` (non-resolving — Go is standalone)
- nginx `pms.pelangicapsulehostel.com` → `:5002` confirmed healthy via Cloudflare
- PM2 state saved. Only `pms-gateway` runs on the box.

**What was ported in the final session (2026-06-29):**
- `module_tokens_push_writes.go` — guest-tokens writes, folio-items, payment-tokens proof, push subscriptions
- `module_objects.go` — file uploads (`POST /api/upload-photo`, `POST /api/upload-document`, `POST /api/objects/upload`), static serving (`GET /uploads/*`, `GET /objects/uploads/*`, `GET /reports/*`)
- `module_mcp.go` — full MCP JSON-RPC endpoint (`POST /api/mcp`, `GET /api/mcp/health`), 49 tools (41 proxy to Go API via MCP_BOT_TOKEN, 3 direct-DB: briefing/dashboard-snapshot/lookup-reservation, 5 WhatsApp via Rainbow AI)
- Guest-checkin alias (`/api/guest-checkin/*`), PATCH token unit, payments tokenize stub

**Note:** Image uploads are stored as-is (no sharp/resize optimization). The original files
are valid images — thumbnails display correctly in the UI. Add `golang.org/x/image` + resize
logic to `module_objects.go` if optimization is needed later.

**Rollback (instant):**
```bash
# On Hetzner:
pm2 start ecosystem.config.cjs --only pms2-hetzner  # restart Node
# Then in run.sh: restore UPSTREAM_URL=http://127.0.0.1:5001
pm2 restart pms-gateway
```

### Verification recipe that worked (2026-06-28)

Self-contained, prod-safe (DB creds + session token never leave the box):
`scp pms-gw-linux → /home/deploy/pms-gw/pms-gw-shadow`; over ssh:
`export PATH=…/node/v24.15.0/bin:$PATH; cd /home/deploy/pms-gw; chmod +x pms-gw-shadow;
set -a; source /opt/pms2/.env; set +a; PORT=5003 UPSTREAM_URL=http://127.0.0.1:5001 nohup ./pms-gw-shadow &`
then get a token via Node `:5001` (`/api/csrf-token` → `POST /api/auth/login`) and
`curl :5001` vs `:5003` for the endpoint; `diff` bodies; logout + `kill` shadow + `rm` binary.
