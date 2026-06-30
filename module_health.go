package main

// Ports GET /api/health and GET /api/health/ready from server/routes/health.ts.
//
// The Node version reports heap memory, nodeVersion, schema_status, lastAuditAt,
// and backupStatus. The Go port substitutes Go equivalents where Node-specific
// fields don't apply (goVersion instead of nodeVersion, no schema_status/backupStatus)
// while keeping the same top-level field names that monitoring tools and the
// frontend's health panel rely on (status, db, responseTime, version, uptime).

import (
	"net/http"
	"runtime"
	"time"

	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

// gatewayStartTime is set at process start; used to compute uptime seconds.
var gatewayStartTime = time.Now()

// appVersion is embedded at build time via -ldflags; defaults to "go-dev".
var appVersion = "go-dev"

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/health", handleHealth)
		mux.HandleFunc("GET /api/health/ready", handleHealthReady)
	})
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	dbStatus := "connected"
	var lastAuditAt *time.Time

	pool, poolErr := db.Pool(r.Context())
	if poolErr != nil {
		dbStatus = "error"
	} else {
		// Lightweight DB ping via a tiny query
		if _, err := pool.Exec(r.Context(), "SELECT 1"); err != nil {
			dbStatus = "error"
		} else {
			// Best-effort: fetch last audit log timestamp
			var t time.Time
			if err := pool.QueryRow(r.Context(),
				`SELECT created_at FROM audit_logs ORDER BY created_at DESC LIMIT 1`,
			).Scan(&t); err == nil {
				lastAuditAt = &t
			}
		}
	}

	responseTime := int(time.Since(start).Milliseconds())

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	status := "ok"
	httpStatus := http.StatusOK
	if dbStatus == "error" {
		status = "degraded"
		httpStatus = http.StatusServiceUnavailable
	}

	respond.JSON(w, httpStatus, map[string]any{
		"status":      status,
		"db":          dbStatus,
		"responseTime": responseTime,
		"version":     appVersion,
		"uptime":      int(time.Since(gatewayStartTime).Seconds()),
		"memory": map[string]any{
			"heapUsedMB":  int(ms.HeapInuse / 1024 / 1024),
			"heapTotalMB": int(ms.HeapSys / 1024 / 1024),
			"rssMB":       int(ms.Sys / 1024 / 1024),
		},
		"goVersion":   runtime.Version(),
		"lastAuditAt": lastAuditAt,
	})
}

func handleHealthReady(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.JSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":    "not-ready",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"error":     "Database connection failed",
		})
		return
	}
	if _, err := pool.Exec(r.Context(), "SELECT 1"); err != nil {
		respond.JSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":    "not-ready",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"error":     "Database connection failed",
		})
		return
	}
	respond.JSON(w, http.StatusOK, map[string]any{
		"status":    "ready",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}
