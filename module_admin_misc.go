package main

// Ports miscellaneous admin GET endpoints from server/routes/admin.ts.
// All require auth + admin role.
//
//   GET /api/admin/errors         — paginated client-side error reports (30-day window)
//   GET /api/admin/guests/archived — paginated soft-deleted / archived guests

import (
	"net/http"
	"strconv"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/admin/errors", auth.Middleware(http.HandlerFunc(handleAdminErrors)))
		mux.Handle("GET /api/admin/guests/archived", auth.Middleware(http.HandlerFunc(handleAdminGuestsArchived)))
	})
}

// ─── /api/admin/errors ────────────────────────────────────────────────────

type errorReportRow struct {
	ID             string     `json:"id"`
	ErrorID        string     `json:"errorId"`
	Message        string     `json:"message"`
	ComponentStack *string    `json:"componentStack"`
	UserAgent      *string    `json:"userAgent"`
	URL            *string    `json:"url"`
	UserID         *string    `json:"userId"`
	RequestID      *string    `json:"requestId"`
	CreatedAt      time.Time  `json:"createdAt"`
}

// handleAdminErrors ports GET /api/admin/errors.
// Admin-only. Returns error_reports created in the last 30 days, ordered newest-first.
// Params: ?limit=50&offset=0 (note: uses offset-based pagination, not page/limit).
func handleAdminErrors(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	limit := 50
	offset := 0
	if s := r.URL.Query().Get("limit"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			limit = n
		}
	}
	if s := r.URL.Query().Get("offset"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			offset = n
		}
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch error reports")
		return
	}

	thirtyDaysAgo := time.Now().AddDate(0, 0, -30)
	rows, err := pool.Query(r.Context(),
		`SELECT id, error_id, message, component_stack, user_agent, url, user_id, request_id, created_at
		 FROM error_reports
		 WHERE created_at >= $1
		 ORDER BY created_at DESC
		 LIMIT $2 OFFSET $3`,
		thirtyDaysAgo, limit, offset)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch error reports")
		return
	}
	defer rows.Close()

	var errors []errorReportRow
	for rows.Next() {
		var e errorReportRow
		if err := rows.Scan(&e.ID, &e.ErrorID, &e.Message, &e.ComponentStack,
			&e.UserAgent, &e.URL, &e.UserID, &e.RequestID, &e.CreatedAt); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch error reports")
			return
		}
		errors = append(errors, e)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch error reports")
		return
	}
	if errors == nil {
		errors = []errorReportRow{}
	}
	respond.Success(w, map[string]any{"errors": errors, "limit": limit, "offset": offset}, "")
}

// ─── /api/admin/guests/archived ────────────────────────────────────────────

// handleAdminGuestsArchived ports GET /api/admin/guests/archived.
// Admin-only. Returns archived guests (is_archived=true), paginated in-memory.
// Guests are decrypted and returned in the redacted list shape.
func handleAdminGuestsArchived(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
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

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch archived guests")
		return
	}

	rows, err := pool.Query(r.Context(),
		guestSelectSQL+` WHERE is_archived = true ORDER BY archived_at DESC`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch archived guests")
		return
	}
	defer rows.Close()

	var all []guestListItem
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch archived guests")
			return
		}
		g.decryptPII()
		all = append(all, toListItem(g))
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch archived guests")
		return
	}
	if all == nil {
		all = []guestListItem{}
	}

	// In-memory pagination matching Node's paginate() helper.
	total := len(all)
	totalPages := 1
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}
	start := (page - 1) * limit
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	respond.JSON(w, http.StatusOK, map[string]any{
		"data": all[start:end],
		"pagination": map[string]any{
			"page":       page,
			"limit":      limit,
			"total":      total,
			"totalPages": totalPages,
			"hasMore":    page < totalPages,
		},
	})
}
