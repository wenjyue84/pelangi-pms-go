package main

// Ports admin request-tracing and soft-delete audit GET endpoints.
//
//   GET /api/admin/trace/{request_id}   — parallel audit_logs + error_reports lookup
//   GET /api/admin/delete-audit         — soft-delete audit violations with optional filters
//   GET /api/admin/notification-status  — in-memory stats (zeros in Go — no cron state)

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
		mux.Handle("GET /api/admin/trace/{request_id}", auth.Middleware(http.HandlerFunc(handleAdminTrace)))
		mux.Handle("GET /api/admin/delete-audit", auth.Middleware(http.HandlerFunc(handleAdminDeleteAudit)))
		mux.Handle("GET /api/admin/notification-status", auth.Middleware(http.HandlerFunc(handleAdminNotificationStatus)))
	})
}

// handleAdminTrace ports GET /api/admin/trace/{request_id}.
// Admin-only. Parallel queries on audit_logs and error_reports by request_id.
// Uses row_to_json to avoid coupling to the full column list.
func handleAdminTrace(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	requestID := strings.TrimSpace(r.PathValue("request_id"))
	if requestID == "" {
		respond.Error(w, http.StatusBadRequest, "request_id parameter is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch trace")
		return
	}

	scanJSONRows := func(sqlStr string) []json.RawMessage {
		rows, err := pool.Query(r.Context(), sqlStr, requestID)
		if err != nil {
			return nil
		}
		defer rows.Close()
		var out []json.RawMessage
		for rows.Next() {
			var b []byte
			if rows.Scan(&b) == nil {
				out = append(out, json.RawMessage(b))
			}
		}
		return out
	}

	type result struct{ data []json.RawMessage }
	ch := make(chan result, 1)
	go func() {
		ch <- result{scanJSONRows(
			`SELECT row_to_json(t) FROM (SELECT * FROM audit_logs WHERE request_id = $1 ORDER BY timestamp DESC) t`,
		)}
	}()

	errData := scanJSONRows(
		`SELECT row_to_json(t) FROM (SELECT * FROM error_reports WHERE request_id = $1 ORDER BY created_at DESC) t`,
	)
	auditData := (<-ch).data

	if auditData == nil {
		auditData = []json.RawMessage{}
	}
	if errData == nil {
		errData = []json.RawMessage{}
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"request_id":    requestID,
		"audit_logs":    auditData,
		"error_reports": errData,
		"total_events":  len(auditData) + len(errData),
	})
}

// deleteAuditViolation mirrors the delete_audit_violations table row shape.
type deleteAuditViolation struct {
	ID                string     `json:"id"`
	QueryType         string     `json:"queryType"`
	ExpectedCount     int        `json:"expectedCount"`
	ActualCount       int        `json:"actualCount"`
	ViolationSeverity string     `json:"violationSeverity"`
	CreatedAt         time.Time  `json:"createdAt"`
	ReviewedAt        *time.Time `json:"reviewedAt"`
	ReviewerNote      *string    `json:"reviewerNote"`
}

// handleAdminDeleteAudit ports GET /api/admin/delete-audit.
// Admin-only. Optional filters: dateFrom, dateTo (YYYY-MM-DD), queryType.
func handleAdminDeleteAudit(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch delete audit violations")
		return
	}

	q := r.URL.Query()
	var clauses []string
	var args []any
	n := 1

	if v := q.Get("dateFrom"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			clauses = append(clauses, fmt.Sprintf("created_at >= $%d", n))
			args = append(args, t)
			n++
		}
	}
	if v := q.Get("dateTo"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			end := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999000000, t.Location())
			clauses = append(clauses, fmt.Sprintf("created_at <= $%d", n))
			args = append(args, end)
			n++
		}
	}
	if v := q.Get("queryType"); v == "occupancy" || v == "revenue" || v == "guest_count" {
		clauses = append(clauses, fmt.Sprintf("query_type = $%d", n))
		args = append(args, v)
		n++
	}

	where := ""
	if len(clauses) > 0 {
		where = "WHERE " + strings.Join(clauses, " AND ")
	}

	rows, err := pool.Query(r.Context(),
		fmt.Sprintf(`SELECT id, query_type, expected_count, actual_count,
		             violation_severity, created_at, reviewed_at, reviewer_note
		             FROM delete_audit_violations %s ORDER BY created_at DESC`, where),
		args...)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			respond.Error(w, http.StatusServiceUnavailable, "Delete audit violations table not yet created. Run: npm run db:push")
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch delete audit violations")
		return
	}
	defer rows.Close()

	var violations []deleteAuditViolation
	for rows.Next() {
		var v deleteAuditViolation
		if err := rows.Scan(&v.ID, &v.QueryType, &v.ExpectedCount, &v.ActualCount,
			&v.ViolationSeverity, &v.CreatedAt, &v.ReviewedAt, &v.ReviewerNote); err != nil {
			continue
		}
		violations = append(violations, v)
	}
	if violations == nil {
		violations = []deleteAuditViolation{}
	}

	respond.Success(w, map[string]any{"violations": violations, "count": len(violations)}, "")
}

// handleAdminNotificationStatus ports GET /api/admin/notification-status.
// The Node implementation reads in-memory counters. Go has no cron state, so returns zeros.
func handleAdminNotificationStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	respond.Success(w, map[string]any{
		"total":       0,
		"success":     0,
		"failed":      0,
		"lastSuccess": nil,
		"lastFailure": nil,
	}, "")
}
