package main

// Ports GET /api/admin/audit-logs from server/routes/admin.ts.
// Admin-only. Paginated, filterable audit log with LEFT JOIN to users.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/admin/audit-logs", auth.Middleware(http.HandlerFunc(handleAdminAuditLogs)))
	})
}

type auditLogRow struct {
	ID           string          `json:"id"`
	UserID       *string         `json:"userId"`
	UserName     *string         `json:"userName"`
	UserEmail    *string         `json:"userEmail"`
	Action       string          `json:"action"`
	ResourceType *string         `json:"resourceType"`
	ResourceID   *string         `json:"resourceId"`
	Changes      json.RawMessage `json:"changes"`
	IPAddress    *string         `json:"ipAddress"`
	Timestamp    time.Time       `json:"timestamp"`
}

// handleAdminAuditLogs ports GET /api/admin/audit-logs.
// Supports ?page, ?limit, ?userId, ?resourceType, ?action, ?from/?dateFrom, ?to/?dateTo.
func handleAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	q := r.URL.Query()
	page := 1
	limit := 50
	if s := q.Get("page"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			page = n
		}
	}
	if s := q.Get("limit"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	offset := (page - 1) * limit

	// Build dynamic WHERE clause.
	var clauses []string
	var args []any
	argN := 1

	addArg := func(clause string, v any) {
		clauses = append(clauses, fmt.Sprintf(clause, argN))
		args = append(args, v)
		argN++
	}

	if v := q.Get("userId"); v != "" {
		addArg("al.user_id = $%d", v)
	}
	if v := q.Get("resourceType"); v != "" {
		addArg("al.resource_type = $%d", v)
	}
	if v := q.Get("action"); v != "" {
		addArg("al.action = $%d", v)
	}
	from := q.Get("from")
	if from == "" {
		from = q.Get("dateFrom")
	}
	if from != "" {
		if t, err := time.Parse("2006-01-02", from); err == nil {
			addArg("al.timestamp >= $%d", t)
		}
	}
	to := q.Get("to")
	if to == "" {
		to = q.Get("dateTo")
	}
	if to != "" {
		if t, err := time.Parse("2006-01-02", to); err == nil {
			end := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999000000, t.Location())
			addArg("al.timestamp <= $%d", end)
		}
	}

	where := ""
	if len(clauses) > 0 {
		where = "WHERE " + strings.Join(clauses, " AND ")
	}

	dataSQL := fmt.Sprintf(`
		SELECT al.id, al.user_id, u.username, u.email,
		       al.action, al.resource_type, al.resource_id,
		       al.changes, al.ip_address, al.timestamp
		FROM audit_logs al
		LEFT JOIN users u ON al.user_id = u.id
		%s
		ORDER BY al.timestamp DESC
		LIMIT %d OFFSET %d`, where, limit, offset)

	countSQL := fmt.Sprintf(`
		SELECT CAST(COUNT(*) AS INTEGER) FROM audit_logs al %s`, where)

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch audit logs")
		return
	}

	type countRes struct {
		n   int
		err error
	}
	countCh := make(chan countRes, 1)
	go func() {
		var n int
		if err := pool.QueryRow(r.Context(), countSQL, args...).Scan(&n); err != nil {
			countCh <- countRes{err: err}
			return
		}
		countCh <- countRes{n: n}
	}()

	rows, err := pool.Query(r.Context(), dataSQL, args...)
	if err != nil {
		if strings.Contains(err.Error(), "audit_logs") && strings.Contains(err.Error(), "does not exist") {
			respond.Error(w, http.StatusServiceUnavailable, "Audit log table not yet created. Run: npm run db:push")
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch audit logs")
		return
	}
	defer rows.Close()

	var data []auditLogRow
	for rows.Next() {
		var a auditLogRow
		var changesBytes []byte
		if err := rows.Scan(&a.ID, &a.UserID, &a.UserName, &a.UserEmail,
			&a.Action, &a.ResourceType, &a.ResourceID,
			&changesBytes, &a.IPAddress, &a.Timestamp); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch audit logs")
			return
		}
		if changesBytes != nil {
			a.Changes = json.RawMessage(changesBytes)
		} else {
			a.Changes = json.RawMessage("null")
		}
		data = append(data, a)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch audit logs")
		return
	}
	if data == nil {
		data = []auditLogRow{}
	}

	cr := <-countCh
	if cr.err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to count audit logs")
		return
	}

	total := cr.n
	totalPages := 1
	if total > 0 && limit > 0 {
		totalPages = (total + limit - 1) / limit
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"data":       data,
		"total":      total,
		"page":       page,
		"totalPages": totalPages,
	})
}
