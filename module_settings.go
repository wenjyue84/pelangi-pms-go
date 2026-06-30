package main

// Ports GET /api/settings from server/routes/settings.ts.
//
// Node fetches all rows from app_settings, then transforms the
// [{key, value}...] array into a flat object with type coercion:
//   "true"/"false"  → boolean
//   numeric strings → number (float64)
//   everything else → string
//
// The response is a plain res.json(flat object) — no sendSuccess envelope.
// Mutation endpoint (PATCH /) remains on Node.

import (
	"net/http"
	"strconv"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/settings", auth.Middleware(http.HandlerFunc(handleSettingsGet)))
	})
}

func handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch settings")
		return
	}

	rows, err := pool.Query(r.Context(), `SELECT key, value FROM app_settings`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch settings")
		return
	}
	defer rows.Close()

	// Build flat map with the same bool/number coercion as Node
	settings := map[string]any{}
	for rows.Next() {
		var key, raw string
		if err := rows.Scan(&key, &raw); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch settings")
			return
		}
		switch raw {
		case "true":
			settings[key] = true
		case "false":
			settings[key] = false
		default:
			if n, err := strconv.ParseFloat(raw, 64); err == nil && raw != "" {
				settings[key] = n
			} else {
				settings[key] = raw
			}
		}
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch settings")
		return
	}

	respond.JSON(w, http.StatusOK, settings)
}
