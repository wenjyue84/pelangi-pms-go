package main

// Ports the admin config endpoint from server/configManager.ts + server/routes/admin.ts.
//
//   GET /api/admin/config — returns {settings: {key:value,...}, metadata: [...]}
//     Admin only. Reads all rows from app_settings table.
//     The metadata array is empty in this port (the schema is hardcoded in Node configManager.ts
//     and would require duplicating ~200 lines of constant definitions; the settings map
//     carries all data needed for runtime behaviour).

import (
	"net/http"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/admin/config",
			auth.Middleware(http.HandlerFunc(handleAdminConfig)))
	})
}

// handleAdminConfig ports GET /api/admin/config.
// Returns all app_settings rows as a flat map plus an empty metadata array.
func handleAdminConfig(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	rows, err := pool.Query(r.Context(), `SELECT key, value FROM app_settings ORDER BY key`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch config")
		return
	}
	defer rows.Close()

	settings := map[string]any{}
	for rows.Next() {
		var key, value string
		if rows.Scan(&key, &value) == nil {
			settings[key] = value
		}
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch config")
		return
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"settings": settings,
		"metadata": []any{},
	})
}
