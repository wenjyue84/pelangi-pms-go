# pelangi-pms-go

Go backend for the Pelangi Capsule Hostel **Property Management System** (PMS2).

This is the Go rewrite of the PMS2 server (originally Node.js + Express + Drizzle).
It serves the React SPA, connects directly to PostgreSQL, and exposes the full PMS
API surface: guests, reservations, payments, housekeeping, finance, analytics,
admin, and an MCP (Model Context Protocol) endpoint. Ported from the Node codebase
with Claude Code.

- **Stack:** Go 1.25, `net/http` (stdlib), `jackc/pgx/v5` (PostgreSQL)
- **Runtime name:** `pms-gateway` (a.k.a. `pms-gw`) - live on Hetzner
- **Built with:** Claude Code (agentic, file-by-file port from Node.js)

See `MIGRATION.md` for the full port log and endpoint coverage.

## Layout
- `main.go` - server entry + route registration
- `module_*.go` - one file per API domain (guests, reservations, finance, admin, mcp, ...)
- `internal/` - auth, csrf, password, totp, encryption helpers

## Run
```sh
go build -o pms-gw .
DATABASE_URL='postgres://USER:PASS@HOST:6543/postgres' PORT=5002 ./pms-gw
```
All secrets (DB URL, keys) are read from environment variables - nothing is hardcoded.
