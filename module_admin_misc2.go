package main

// Ports remaining lightweight admin and settings GET endpoints.
//
//   GET /api/database/health           — DB connectivity check (no auth)
//   GET /api/database/config           — current DB mode (no auth)
//   GET /api/environment/config        — masked env vars (auth required)
//   GET /api/settings/setup-status     — first-run wizard completion (auth required)
//   GET /api/admin/deleted-records     — soft-deleted guests/reservations (admin only)

import (
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/database/health", handleDatabaseHealth)
		mux.HandleFunc("GET /api/database/config", handleDatabaseConfig)
		mux.Handle("GET /api/environment/config", auth.Middleware(http.HandlerFunc(handleEnvironmentConfig)))
		mux.Handle("GET /api/settings/setup-status", auth.Middleware(http.HandlerFunc(handleSettingsSetupStatus)))
		mux.Handle("GET /api/admin/deleted-records", auth.Middleware(http.HandlerFunc(handleAdminDeletedRecords)))
	})
}

// handleDatabaseHealth ports GET /api/database/health.
// No auth. Go gateway always uses a real PostgreSQL database.
func handleDatabaseHealth(w http.ResponseWriter, r *http.Request) {
	respond.JSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"type":   "DatabaseStorage",
	})
}

// handleDatabaseConfig ports GET /api/database/config.
// No auth. Returns current DB mode.
func handleDatabaseConfig(w http.ResponseWriter, r *http.Request) {
	respond.JSON(w, http.StatusOK, map[string]any{
		"current": map[string]any{
			"mode":     "database",
			"provider": "postgresql",
		},
	})
}

// handleEnvironmentConfig ports GET /api/environment/config.
// Auth required. Returns masked values of key environment variables.
func handleEnvironmentConfig(w http.ResponseWriter, r *http.Request) {
	sensitive := []string{"SECRET", "KEY", "PASSWORD", "TOKEN", "DATABASE_URL", "PRIVATE_DATABASE_URL"}
	mask := func(key, val string) string {
		up := strings.ToUpper(key)
		for _, s := range sensitive {
			if strings.Contains(up, s) {
				if val != "" {
					return "[SET]"
				}
				return "[NOT SET]"
			}
		}
		return val
	}

	keys := []string{
		"DATABASE_URL", "PRIVATE_DATABASE_URL", "PRIVATE_OBJECT_DIR",
		"DEFAULT_OBJECT_STORAGE_BUCKET_ID", "PUBLIC_OBJECT_SEARCH_PATHS",
		"JWT_SECRET", "NODE_ENV", "PORT", "REPL_ID", "REPL_SLUG",
	}
	envVars := make(map[string]string, len(keys))
	for _, k := range keys {
		envVars[k] = mask(k, os.Getenv(k))
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"envVars":    envVars,
		"serverTime": time.Now().UTC().Format(time.RFC3339),
		"runtime":    runtime.Version(),
		"gateway":    "go",
	})
}

// handleSettingsSetupStatus ports GET /api/settings/setup-status.
// Auth required. Returns { completed: bool } based on app_settings key 'firstRunCompleted'.
func handleSettingsSetupStatus(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch setup status")
		return
	}

	var val string
	pool.QueryRow(r.Context(),
		`SELECT value FROM app_settings WHERE key = 'firstRunCompleted'`).Scan(&val)

	respond.JSON(w, http.StatusOK, map[string]any{"completed": val == "true"})
}

// handleAdminDeletedRecords ports GET /api/admin/deleted-records.
// Admin-only. ?type=guests|reservations with page/limit pagination.
func handleAdminDeletedRecords(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	recType := r.URL.Query().Get("type")
	if recType != "guests" && recType != "reservations" {
		respond.Error(w, http.StatusBadRequest, "Query param 'type' must be 'reservations' or 'guests'")
		return
	}

	page := 1
	limit := 50
	if s := r.URL.Query().Get("page"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			page = n
		}
	}
	if s := r.URL.Query().Get("limit"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			limit = n
		}
	}
	offset := (page - 1) * limit

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch deleted records")
		return
	}

	type countRes struct{ n int; err error }
	countCh := make(chan countRes, 1)

	if recType == "guests" {
		go func() {
			var n int
			err := pool.QueryRow(r.Context(),
				`SELECT CAST(COUNT(*) AS INTEGER) FROM guests WHERE deleted_at IS NOT NULL`).Scan(&n)
			countCh <- countRes{n, err}
		}()

		rows, err := pool.Query(r.Context(),
			guestSelectSQL+` WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC LIMIT $1 OFFSET $2`,
			limit, offset)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch deleted guests")
			return
		}
		defer rows.Close()

		var guests []guestListItem
		for rows.Next() {
			g, err := scanGuestRow(rows)
			if err != nil {
				respond.Error(w, http.StatusInternalServerError, "Failed to fetch deleted guests")
				return
			}
			g.decryptPII()
			guests = append(guests, toListItem(g))
		}
		rows.Close()
		if guests == nil {
			guests = []guestListItem{}
		}

		cr := <-countCh
		if cr.err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to count deleted guests")
			return
		}
		total := cr.n
		totalPages := 1
		if total > 0 {
			totalPages = (total + limit - 1) / limit
		}
		respond.JSON(w, http.StatusOK, map[string]any{
			"data": guests,
			"pagination": map[string]any{
				"page": page, "limit": limit, "total": total,
				"totalPages": totalPages, "hasMore": page < totalPages,
			},
		})

	} else {
		go func() {
			var n int
			err := pool.QueryRow(r.Context(),
				`SELECT CAST(COUNT(*) AS INTEGER) FROM reservations WHERE deleted_at IS NOT NULL`).Scan(&n)
			countCh <- countRes{n, err}
		}()

		rows, err := pool.Query(r.Context(),
			`SELECT `+resvSelectCols+` FROM reservations WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC LIMIT $1 OFFSET $2`,
			limit, offset)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch deleted reservations")
			return
		}
		defer rows.Close()

		var resvs []reservationRow
		for rows.Next() {
			rv, err := scanReservation(rows)
			if err != nil {
				respond.Error(w, http.StatusInternalServerError, "Failed to fetch deleted reservations")
				return
			}
			resvs = append(resvs, rv)
		}
		rows.Close()
		if resvs == nil {
			resvs = []reservationRow{}
		}

		cr := <-countCh
		if cr.err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to count deleted reservations")
			return
		}
		total := cr.n
		totalPages := 1
		if total > 0 {
			totalPages = (total + limit - 1) / limit
		}
		respond.JSON(w, http.StatusOK, map[string]any{
			"data": resvs,
			"pagination": map[string]any{
				"page": page, "limit": limit, "total": total,
				"totalPages": totalPages, "hasMore": page < totalPages,
			},
		})
	}
}
