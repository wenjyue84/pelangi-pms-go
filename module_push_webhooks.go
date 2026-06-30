package main

// Ports push notification and webhook failure GET endpoints.
//
//   GET /api/push/vapid-key    — VAPID public key for client registration (no auth)
//   GET /api/push/stats        — push subscription counts (no auth)
//   GET /api/webhooks/failures — latest 50 webhook failure records (auth required)

import (
	"encoding/json"
	"net/http"
	"os"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/push/vapid-key", handlePushVapidKey)
		mux.HandleFunc("GET /api/push/stats", handlePushStats)
		mux.Handle("GET /api/webhooks/failures", auth.Middleware(http.HandlerFunc(handleWebhookFailures)))
	})
}

// handlePushVapidKey ports GET /api/push/vapid-key.
// No auth. Returns the VAPID_PUBLIC_KEY env var.
func handlePushVapidKey(w http.ResponseWriter, r *http.Request) {
	publicKey := os.Getenv("VAPID_PUBLIC_KEY")
	respond.JSON(w, http.StatusOK, map[string]any{"publicKey": publicKey})
}

// handlePushStats ports GET /api/push/stats.
// No auth. Returns total subscriptions, activeToday count, and per-date creation counts.
func handlePushStats(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get statistics")
		return
	}

	var total int
	_ = pool.QueryRow(r.Context(),
		`SELECT CAST(COUNT(*) AS INTEGER) FROM push_subscriptions`).Scan(&total)

	var activeToday int
	_ = pool.QueryRow(r.Context(),
		`SELECT CAST(COUNT(*) AS INTEGER) FROM push_subscriptions
		 WHERE DATE(COALESCE(last_used, created_at) AT TIME ZONE 'UTC') = CURRENT_DATE`).Scan(&activeToday)

	// Group by creation date (ISO string) for sparkline/history display.
	dateRows, err := pool.Query(r.Context(),
		`SELECT DATE(created_at AT TIME ZONE 'UTC')::text, CAST(COUNT(*) AS INTEGER)
		 FROM push_subscriptions GROUP BY 1 ORDER BY 1`)
	byDate := map[string]int{}
	if err == nil {
		defer dateRows.Close()
		for dateRows.Next() {
			var dt string
			var cnt int
			if dateRows.Scan(&dt, &cnt) == nil {
				byDate[dt] = cnt
			}
		}
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"totalSubscriptions": total,
		"activeToday":        activeToday,
		"byCreationDate":     byDate,
	})
}

// webhookFailureEntry mirrors one webhook_failures row.
type webhookFailureEntry struct {
	ID           string          `json:"id"`
	Provider     string          `json:"provider"`
	EventType    string          `json:"eventType"`
	Payload      json.RawMessage `json:"payload"`
	ErrorMessage string          `json:"errorMessage"`
	RetryCount   int             `json:"retryCount"`
	CreatedAt    time.Time       `json:"createdAt"`
}

// handleWebhookFailures ports GET /api/webhooks/failures.
// Auth required. Returns the latest 50 webhook failure records.
func handleWebhookFailures(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch webhook failures")
		return
	}

	rows, err := pool.Query(r.Context(),
		`SELECT id, provider, event_type, payload, error_message, retry_count, created_at
		 FROM webhook_failures ORDER BY created_at DESC LIMIT 50`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch webhook failures")
		return
	}
	defer rows.Close()

	var failures []webhookFailureEntry
	for rows.Next() {
		var e webhookFailureEntry
		var payloadBytes []byte
		if err := rows.Scan(&e.ID, &e.Provider, &e.EventType, &payloadBytes,
			&e.ErrorMessage, &e.RetryCount, &e.CreatedAt); err != nil {
			continue
		}
		if payloadBytes != nil {
			e.Payload = json.RawMessage(payloadBytes)
		} else {
			e.Payload = json.RawMessage("null")
		}
		failures = append(failures, e)
	}
	if failures == nil {
		failures = []webhookFailureEntry{}
	}

	respond.JSON(w, http.StatusOK, failures)
}
