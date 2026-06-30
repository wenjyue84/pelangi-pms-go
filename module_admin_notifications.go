package main

// Ports two admin notification GET endpoints from server/routes/admin.ts.
// Both require auth + admin role. Both apply the same graceful fallback if
// admin_notifications table does not yet exist.
//
//   GET /api/admin/notifications        — all notifications, paginated
//   GET /api/admin/notifications/unread — unread only, paginated

import (
	"net/http"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// /unread must be registered before the parent path to avoid ambiguity.
		mux.Handle("GET /api/admin/notifications/unread", auth.Middleware(http.HandlerFunc(handleAdminNotificationsUnread)))
		mux.Handle("GET /api/admin/notifications", auth.Middleware(http.HandlerFunc(handleAdminNotifications)))
	})
}

// adminNotifRow mirrors the admin_notifications table columns.
type adminNotifRow struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Title      string     `json:"title"`
	Message    string     `json:"message"`
	GuestID    *string    `json:"guestId"`
	UnitNumber *string    `json:"unitNumber"`
	IsRead     bool       `json:"isRead"`
	CreatedAt  time.Time  `json:"createdAt"`
}

// notifPagMeta matches Node's PaginatedResponse pagination sub-object.
type notifPagMeta struct {
	Page       int  `json:"page"`
	Limit      int  `json:"limit"`
	Total      int  `json:"total"`
	TotalPages int  `json:"totalPages"`
	HasMore    bool `json:"hasMore"`
}

// paginateNotifs replicates Node's paginate() helper (in-memory slice).
func paginateNotifs(items []adminNotifRow, page, limit int) map[string]any {
	total := len(items)
	if limit <= 0 {
		limit = total
		if limit == 0 {
			limit = 1
		}
	}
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
	slice := items[start:end]
	if slice == nil {
		slice = []adminNotifRow{}
	}
	return map[string]any{
		"data": slice,
		"pagination": notifPagMeta{
			Page:       page,
			Limit:      limit,
			Total:      total,
			TotalPages: totalPages,
			HasMore:    page < totalPages,
		},
	}
}

// emptyNotifResponse is the graceful fallback when admin_notifications table is absent.
func emptyNotifResponse() map[string]any {
	return map[string]any{
		"data": []adminNotifRow{},
		"pagination": notifPagMeta{Page: 1, Limit: 20, Total: 0, TotalPages: 1, HasMore: false},
	}
}

// requireAdminRole writes 403 and returns false if the request user is not admin.
func requireAdminRole(w http.ResponseWriter, r *http.Request) bool {
	u, ok := auth.UserFromContext(r.Context())
	if !ok || u.Role != "admin" {
		respond.Error(w, http.StatusForbidden, "Admin access required")
		return false
	}
	return true
}

// queryAdminNotifications fetches notification rows with an optional WHERE clause.
func queryAdminNotifications(r *http.Request, where string, args ...any) ([]adminNotifRow, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return nil, err
	}
	q := `SELECT id, type, title, message, guest_id, unit_number, is_read, created_at
	      FROM admin_notifications`
	if where != "" {
		q += " WHERE " + where
	}
	q += " ORDER BY created_at"

	rows, err := pool.Query(r.Context(), q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []adminNotifRow
	for rows.Next() {
		var n adminNotifRow
		if err := rows.Scan(&n.ID, &n.Type, &n.Title, &n.Message,
			&n.GuestID, &n.UnitNumber, &n.IsRead, &n.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, n)
	}
	return items, rows.Err()
}

// isNotifTableMissing returns true when the error is a "table does not exist" error
// for admin_notifications — same check as in Node's catch handler.
func isNotifTableMissing(err error) bool {
	s := err.Error()
	return strings.Contains(s, "admin_notifications") || strings.Contains(s, "does not exist")
}

// notifPageParams parses ?page and ?limit query params with sensible defaults.
func notifPageParams(r *http.Request) (page, limit int) {
	page, limit = 1, 20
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
	return
}

// handleAdminNotifications ports GET /api/admin/notifications.
// Admin-only. Returns all notifications, paginated.
func handleAdminNotifications(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	page, limit := notifPageParams(r)
	items, err := queryAdminNotifications(r, "")
	if err != nil {
		if isNotifTableMissing(err) {
			respond.JSON(w, http.StatusOK, emptyNotifResponse())
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to get notifications")
		return
	}
	if items == nil {
		items = []adminNotifRow{}
	}
	respond.JSON(w, http.StatusOK, paginateNotifs(items, page, limit))
}

// handleAdminNotificationsUnread ports GET /api/admin/notifications/unread.
// Admin-only. Returns unread notifications, paginated.
func handleAdminNotificationsUnread(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	page, limit := notifPageParams(r)
	items, err := queryAdminNotifications(r, "is_read = false")
	if err != nil {
		if isNotifTableMissing(err) {
			respond.JSON(w, http.StatusOK, emptyNotifResponse())
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to get notifications")
		return
	}
	if items == nil {
		items = []adminNotifRow{}
	}
	respond.JSON(w, http.StatusOK, paginateNotifs(items, page, limit))
}
