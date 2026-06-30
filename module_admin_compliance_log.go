package main

// Ports the immutable financial compliance audit log endpoint.
//
//   GET /api/admin/audit-log — cursor-based pagination of the audit_log table (not audit_logs)

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/admin/audit-log", auth.Middleware(http.HandlerFunc(handleAdminComplianceAuditLog)))
	})
}

// complianceAuditEntry mirrors the projected columns from the audit_log table.
type complianceAuditEntry struct {
	ID        string          `json:"id"`
	Timestamp time.Time       `json:"timestamp"`
	Action    string          `json:"action"`
	Actor     *string         `json:"actor"`
	Property  string          `json:"property"`
	Details   json.RawMessage `json:"details"`
	Hash      string          `json:"hash"`
}

// handleAdminComplianceAuditLog ports GET /api/admin/audit-log.
// Admin-only. Cursor-based pagination; queries the immutable audit_log table.
// Params: ?property, ?action, ?dateStart, ?dateEnd (YYYY-MM-DD), ?limit, ?cursor.
func handleAdminComplianceAuditLog(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch compliance audit log")
		return
	}

	q := r.URL.Query()

	property := q.Get("property")
	if property == "" {
		property = os.Getenv("ACCOMMODATION_TYPE")
		if property == "" || property == "capsule" {
			property = "pelangi"
		}
	}

	limit := 50
	if s := q.Get("limit"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			if n > 500 {
				n = 500
			}
			limit = n
		}
	}

	conditions := []string{"property_name = $1"}
	args := []any{property}
	n := 2

	if v := q.Get("action"); v != "" {
		conditions = append(conditions, fmt.Sprintf("action = $%d", n))
		args = append(args, v)
		n++
	}
	if v := q.Get("dateStart"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			conditions = append(conditions, fmt.Sprintf("timestamp >= $%d", n))
			args = append(args, t)
			n++
		}
	}
	if v := q.Get("dateEnd"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			end := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999000000, t.Location())
			conditions = append(conditions, fmt.Sprintf("timestamp <= $%d", n))
			args = append(args, end)
			n++
		}
	}
	if cursor := q.Get("cursor"); cursor != "" {
		var cursorTs time.Time
		if err := pool.QueryRow(r.Context(),
			`SELECT timestamp FROM audit_log WHERE id = $1`, cursor).Scan(&cursorTs); err == nil {
			conditions = append(conditions, fmt.Sprintf("timestamp < $%d", n))
			args = append(args, cursorTs)
			n++
		}
	}

	where := "WHERE " + strings.Join(conditions, " AND ")

	var totalCount int
	_ = pool.QueryRow(r.Context(),
		fmt.Sprintf(`SELECT CAST(COUNT(*) AS INTEGER) FROM audit_log %s`, where),
		args...).Scan(&totalCount)

	// Fetch limit+1 rows to determine hasMore.
	rows, err := pool.Query(r.Context(),
		fmt.Sprintf(`SELECT id, timestamp, action, actor_id, property_name, details, hash
		             FROM audit_log %s ORDER BY timestamp DESC LIMIT %d`, where, limit+1),
		args...)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			respond.Error(w, http.StatusServiceUnavailable, "Audit log table not yet created. Run: npm run db:push")
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch compliance audit log")
		return
	}
	defer rows.Close()

	var items []complianceAuditEntry
	for rows.Next() {
		var e complianceAuditEntry
		var detailsBytes []byte
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Action, &e.Actor,
			&e.Property, &detailsBytes, &e.Hash); err != nil {
			continue
		}
		if detailsBytes != nil {
			e.Details = json.RawMessage(detailsBytes)
		} else {
			e.Details = json.RawMessage("null")
		}
		items = append(items, e)
	}

	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}

	var nextCursor *string
	if hasMore && len(items) > 0 {
		s := items[len(items)-1].ID
		nextCursor = &s
	}
	if items == nil {
		items = []complianceAuditEntry{}
	}

	respond.Success(w, map[string]any{
		"items":      items,
		"totalCount": totalCount,
		"nextCursor": nextCursor,
		"hasMore":    hasMore,
	}, "")
}
