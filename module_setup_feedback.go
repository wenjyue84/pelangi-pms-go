package main

// Ports setup wizard and guest feedback GET endpoints.
//
//   GET /api/setup/checklist      — first-run checklist status (auth required)
//   GET /api/setup/dismiss-status — whether checklist has been dismissed
//   GET /api/feedback/{token}     — check NPS survey token validity (public)
//   GET /api/admin/feedback       — aggregate NPS stats for admin (auth required)

import (
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/setup/checklist", auth.Middleware(http.HandlerFunc(handleSetupChecklist)))
		mux.Handle("GET /api/setup/dismiss-status", auth.Middleware(http.HandlerFunc(handleSetupDismissStatus)))
		mux.HandleFunc("GET /api/feedback/{token}", handleFeedbackToken)
		mux.Handle("GET /api/admin/feedback", auth.Middleware(http.HandlerFunc(handleAdminFeedback)))
	})
}

// checklistItem is one item in the first-run setup checklist.
type checklistItem struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Completed bool   `json:"completed"`
	Href      string `json:"href"`
}

// handleSetupChecklist ports GET /api/setup/checklist.
// Auth required. Reads app_settings + units count to build a 3-item checklist.
func handleSetupChecklist(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch setup checklist")
		return
	}

	// Load all settings into a map.
	settingsRows, err := pool.Query(r.Context(), `SELECT key, value FROM app_settings`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch setup checklist")
		return
	}
	settings := map[string]string{}
	for settingsRows.Next() {
		var k, v string
		if settingsRows.Scan(&k, &v) == nil {
			settings[k] = v
		}
	}
	settingsRows.Close()

	// Count units.
	var unitCount int
	_ = pool.QueryRow(r.Context(), `SELECT CAST(COUNT(*) AS INTEGER) FROM units`).Scan(&unitCount)

	items := []checklistItem{
		{
			ID:        "propertyName",
			Label:     "Set your property name",
			Completed: settings["appTitle"] != "",
			Href:      "/settings?tab=general",
		},
		{
			ID:        "terminology",
			Label:     "Choose accommodation terminology",
			Completed: settings["accommodationType"] != "",
			Href:      "/settings?tab=general",
		},
		{
			ID:        "units",
			Label:     "Add your first unit",
			Completed: unitCount > 0,
			Href:      "/settings?tab=units",
		},
	}

	completedCount := 0
	for _, it := range items {
		if it.Completed {
			completedCount++
		}
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"items":          items,
		"completedCount": completedCount,
		"totalCount":     len(items),
	})
}

// handleSetupDismissStatus ports GET /api/setup/dismiss-status.
// Auth required. Returns { dismissed: bool } from app_settings.
func handleSetupDismissStatus(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch dismiss status")
		return
	}

	var val string
	_ = pool.QueryRow(r.Context(),
		`SELECT value FROM app_settings WHERE key = 'setupChecklistDismissed'`).Scan(&val)

	respond.JSON(w, http.StatusOK, map[string]any{"dismissed": val == "true"})
}

// handleFeedbackToken ports GET /api/feedback/{token}.
// Public endpoint (no auth). Checks token validity and expiry (7 days from created_at).
func handleFeedbackToken(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		respond.Error(w, http.StatusBadRequest, "Token is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	var id, guestID string
	var submittedAt *time.Time
	var createdAt time.Time

	err = pool.QueryRow(r.Context(),
		`SELECT id, guest_id, submitted_at, created_at
		 FROM guest_feedback WHERE token = $1 LIMIT 1`, token).
		Scan(&id, &guestID, &submittedAt, &createdAt)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Survey link not found")
		return
	}

	// 7-day expiry.
	if time.Since(createdAt) > 7*24*time.Hour {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		w.Write([]byte(`{"message":"This survey link has expired."}`)) //nolint:errcheck
		return
	}

	// Read propertyName from app_settings (BUSINESS_NAME env var fallback).
	var propertyName string
	_ = pool.QueryRow(r.Context(),
		`SELECT value FROM app_settings WHERE key = 'appTitle'`).Scan(&propertyName)
	if propertyName == "" {
		propertyName = "Pelangi Capsule Hostel"
	}

	respond.Success(w, map[string]any{
		"alreadySubmitted": submittedAt != nil,
		"propertyName":     propertyName,
	}, "")
}

// guestFeedbackEntry is one submitted feedback record for the admin view.
type guestFeedbackEntry struct {
	ID            string     `json:"id"`
	Rating        int        `json:"rating"`
	Comment       *string    `json:"comment"`
	SubmittedAt   *time.Time `json:"submittedAt"`
	GuestID       string     `json:"guestId"`
	ReservationID *string    `json:"reservationId"`
}

// handleAdminFeedback ports GET /api/admin/feedback.
// Auth required. Returns aggregate stats + individual submitted entries.
// Optional ?from=&to= (ISO date strings) to filter by submission date.
func handleAdminFeedback(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch feedback")
		return
	}

	q := r.URL.Query()
	conditions := []string{"submitted_at IS NOT NULL"}
	var args []any
	n := 1

	if v := q.Get("from"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			conditions = append(conditions, "submitted_at >= $"+string(rune('0'+n)))
			args = append(args, t)
			n++
		}
	}
	if v := q.Get("to"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			end := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999000000, t.Location())
			conditions = append(conditions, "submitted_at <= $"+string(rune('0'+n)))
			args = append(args, end)
			n++
		}
	}

	where := "WHERE " + join(conditions, " AND ")

	rows, err := pool.Query(r.Context(),
		"SELECT id, rating, comment, submitted_at, guest_id, reservation_id "+
			"FROM guest_feedback "+where+" ORDER BY submitted_at DESC",
		args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch feedback")
		return
	}
	defer rows.Close()

	var entries []guestFeedbackEntry
	var ratingSum float64
	for rows.Next() {
		var e guestFeedbackEntry
		if err := rows.Scan(&e.ID, &e.Rating, &e.Comment, &e.SubmittedAt,
			&e.GuestID, &e.ReservationID); err != nil {
			continue
		}
		entries = append(entries, e)
		ratingSum += float64(e.Rating)
	}

	var avgRating *float64
	if len(entries) > 0 {
		v := float64(int(ratingSum/float64(len(entries))*100)) / 100.0
		avgRating = &v
	}
	if entries == nil {
		entries = []guestFeedbackEntry{}
	}

	respond.Success(w, map[string]any{
		"averageRating":  avgRating,
		"totalResponses": len(entries),
		"entries":        entries,
	}, "")
}

// join concatenates strings with a separator (avoids importing strings just for Join).
func join(parts []string, sep string) string {
	if len(parts) == 0 {
		return ""
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += sep + p
	}
	return out
}
