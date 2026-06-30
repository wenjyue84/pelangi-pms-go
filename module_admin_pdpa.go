package main

// Ports PDPA and webhook delivery admin GET endpoints.
//
//   GET /api/admin/pdpa-status              — cron health check (static in Go)
//   GET /api/admin/reminder-status          — reminder job health (static in Go)
//   GET /api/admin/pdpa-audit-trail         — pdpa_audit_log with property + date filter
//   GET /api/admin/webhooks/delivery-status — webhook_logs with provider/since/limit filters
//   GET /api/admin/pdpa-compliance-report   — audit_logs filtered for PDPA action types by month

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
		mux.Handle("GET /api/admin/pdpa-status", auth.Middleware(http.HandlerFunc(handleAdminPDPAStatus)))
		mux.Handle("GET /api/admin/reminder-status", auth.Middleware(http.HandlerFunc(handleAdminReminderStatus)))
		mux.Handle("GET /api/admin/pdpa-audit-trail", auth.Middleware(http.HandlerFunc(handleAdminPDPAAuditTrail)))
		mux.Handle("GET /api/admin/webhooks/delivery-status", auth.Middleware(http.HandlerFunc(handleAdminWebhooksDeliveryStatus)))
		mux.Handle("GET /api/admin/pdpa-compliance-report", auth.Middleware(http.HandlerFunc(handleAdminPDPAComplianceReport)))
	})
}

// handleAdminPDPAStatus ports GET /api/admin/pdpa-status.
// The Node reads in-memory cron job state. Go has no cron — return static not-running.
func handleAdminPDPAStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	respond.Success(w, map[string]any{"running": false, "lastRun": nil}, "")
}

// handleAdminReminderStatus ports GET /api/admin/reminder-status.
func handleAdminReminderStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	respond.Success(w, map[string]any{"running": false, "lastRun": nil, "count": 0}, "")
}

// pdpaAuditRecord mirrors one pdpa_audit_log row.
type pdpaAuditRecord struct {
	ID               string    `json:"id"`
	DeletedAt        time.Time `json:"deleted_at"`
	GuestID          string    `json:"guest_id"`
	PropertyID       string    `json:"property_id"`
	TriggerType      string    `json:"trigger_type"`
	DeletedByAdminID *string   `json:"deleted_by_admin_id"`
}

// handleAdminPDPAAuditTrail ports GET /api/admin/pdpa-audit-trail.
// Admin-only. Filters by current property + optional start_date / end_date.
func handleAdminPDPAAuditTrail(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to retrieve PDPA audit trail")
		return
	}

	prop := os.Getenv("ACCOMMODATION_TYPE")
	if prop == "" || prop == "capsule" {
		prop = "pelangi"
	}

	q := r.URL.Query()
	conditions := []string{"property_id = $1"}
	args := []any{prop}
	n := 2

	if v := q.Get("start_date"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			conditions = append(conditions, fmt.Sprintf("deleted_at >= $%d", n))
			args = append(args, t)
			n++
		}
	}
	if v := q.Get("end_date"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			end := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999000000, t.Location())
			conditions = append(conditions, fmt.Sprintf("deleted_at <= $%d", n))
			args = append(args, end)
			n++
		}
	}

	rows, err := pool.Query(r.Context(),
		`SELECT id, deleted_at, guest_id, property_id, trigger_type, deleted_by_admin_id
		 FROM pdpa_audit_log WHERE `+strings.Join(conditions, " AND ")+
			` ORDER BY deleted_at DESC`, args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to retrieve PDPA audit trail")
		return
	}
	defer rows.Close()

	var records []pdpaAuditRecord
	for rows.Next() {
		var rec pdpaAuditRecord
		if err := rows.Scan(&rec.ID, &rec.DeletedAt, &rec.GuestID, &rec.PropertyID,
			&rec.TriggerType, &rec.DeletedByAdminID); err != nil {
			continue
		}
		records = append(records, rec)
	}
	if records == nil {
		records = []pdpaAuditRecord{}
	}

	respond.Success(w, records, "PDPA audit trail retrieved")
}

// webhookLogEntry mirrors one webhook_logs row (formatted for the frontend).
type webhookLogEntry struct {
	ID           string  `json:"id"`
	Provider     string  `json:"provider"`
	Timestamp    string  `json:"timestamp"`
	Status       string  `json:"status"`
	RetryCount   int     `json:"retryCount"`
	RequestBody  *string `json:"requestBody"`
	ResponseCode *int    `json:"responseCode"`
	ResponseBody *string `json:"responseBody"`
	NextRetryAt  *string `json:"nextRetryAt"`
}

// handleAdminWebhooksDeliveryStatus ports GET /api/admin/webhooks/delivery-status.
// Admin-only. Supports ?provider, ?since (ISO), ?limit (max 500).
func handleAdminWebhooksDeliveryStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch webhook delivery status")
		return
	}

	q := r.URL.Query()
	limit := 50
	if s := q.Get("limit"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			if n > 500 {
				n = 500
			}
			limit = n
		}
	}

	var clauses []string
	var args []any
	n := 1

	if v := q.Get("provider"); v != "" {
		clauses = append(clauses, fmt.Sprintf("provider = $%d", n))
		args = append(args, v)
		n++
	}
	if v := q.Get("since"); v != "" {
		var t time.Time
		var parseErr error
		if t, parseErr = time.Parse(time.RFC3339, v); parseErr != nil {
			t, parseErr = time.Parse("2006-01-02", v)
		}
		if parseErr == nil {
			clauses = append(clauses, fmt.Sprintf("timestamp >= $%d", n))
			args = append(args, t)
			n++
		}
	}

	where := ""
	if len(clauses) > 0 {
		where = "WHERE " + strings.Join(clauses, " AND ")
	}

	rows, err := pool.Query(r.Context(),
		fmt.Sprintf(`SELECT id, provider, timestamp, status, retry_count,
		             request_body, response_code, response_body, next_retry_at
		             FROM webhook_logs %s ORDER BY timestamp DESC LIMIT %d`, where, limit),
		args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch webhook delivery status")
		return
	}
	defer rows.Close()

	var logs []webhookLogEntry
	for rows.Next() {
		var e webhookLogEntry
		var ts time.Time
		var nextRetry *time.Time
		if err := rows.Scan(&e.ID, &e.Provider, &ts, &e.Status, &e.RetryCount,
			&e.RequestBody, &e.ResponseCode, &e.ResponseBody, &nextRetry); err != nil {
			continue
		}
		e.Timestamp = ts.UTC().Format(time.RFC3339)
		if nextRetry != nil {
			s := nextRetry.UTC().Format(time.RFC3339)
			e.NextRetryAt = &s
		}
		logs = append(logs, e)
	}
	if logs == nil {
		logs = []webhookLogEntry{}
	}

	respond.Success(w, logs, "")
}

// pdpaActionCategories maps audit_logs action strings to PDPA categories.
var pdpaActionCategories = map[string]string{
	"guest_anonymized":  "anonymized",
	"GUEST_DATA_EXPORT": "exported",
	"guest:anonymized":  "anonymized",
	"guest:deleted":     "deleted",
	"guest:exported":    "exported",
}

// pdpaComplianceEvent is one PDPA-relevant audit event in the compliance report.
type pdpaComplianceEvent struct {
	ID           string          `json:"id"`
	Timestamp    string          `json:"timestamp"`
	Requester    string          `json:"requester"`
	RequesterID  *string         `json:"requesterId"`
	Action       string          `json:"action"`
	ResourceType *string         `json:"resourceType"`
	ResourceID   *string         `json:"resourceId"`
	IPAddress    *string         `json:"ipAddress"`
	Changes      json.RawMessage `json:"changes"`
}

// handleAdminPDPAComplianceReport ports GET /api/admin/pdpa-compliance-report.
// Admin-only. ?month=YYYY-MM. Queries audit_logs for PDPA action types.
func handleAdminPDPAComplianceReport(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to generate PDPA compliance report")
		return
	}

	month := r.URL.Query().Get("month")
	if month == "" {
		month = time.Now().UTC().Format("2006-01")
	}

	var year, monthNum int
	if _, err := fmt.Sscanf(month, "%d-%02d", &year, &monthNum); err != nil || monthNum < 1 || monthNum > 12 {
		respond.Error(w, http.StatusBadRequest, "Month must be in YYYY-MM format (e.g., 2026-04)")
		return
	}

	startDate := time.Date(year, time.Month(monthNum), 1, 0, 0, 0, 0, time.UTC)
	endDate := time.Date(year, time.Month(monthNum), 1, 0, 0, 0, 0, time.UTC).
		AddDate(0, 1, 0).Add(-time.Millisecond)

	rows, err := pool.Query(r.Context(),
		`SELECT al.id, al.user_id, u.username, u.email,
		        al.action, al.resource_type, al.resource_id,
		        al.timestamp, al.ip_address, al.changes
		 FROM audit_logs al
		 LEFT JOIN users u ON al.user_id = u.id
		 WHERE al.timestamp >= $1 AND al.timestamp <= $2
		 ORDER BY al.timestamp DESC`, startDate, endDate)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			respond.Error(w, http.StatusServiceUnavailable, "Audit log table not yet created. Run: npm run db:push")
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to generate PDPA compliance report")
		return
	}
	defer rows.Close()

	type rawEvent struct {
		event  pdpaComplianceEvent
		action string
	}
	var allEvents []rawEvent

	for rows.Next() {
		var id string
		var userID, userName, userEmail *string
		var action string
		var resourceType, resourceID, ipAddr *string
		var ts time.Time
		var changesBytes []byte
		if err := rows.Scan(&id, &userID, &userName, &userEmail,
			&action, &resourceType, &resourceID, &ts, &ipAddr, &changesBytes); err != nil {
			continue
		}
		var changes json.RawMessage
		if changesBytes != nil {
			changes = json.RawMessage(changesBytes)
		} else {
			changes = json.RawMessage("null")
		}
		requester := "unknown"
		if userEmail != nil && *userEmail != "" {
			requester = *userEmail
		} else if userName != nil && *userName != "" {
			requester = *userName
		} else if userID != nil {
			requester = *userID
		}
		allEvents = append(allEvents, rawEvent{
			event: pdpaComplianceEvent{
				ID: id, Timestamp: ts.UTC().Format(time.RFC3339),
				Requester: requester, RequesterID: userID,
				Action: action, ResourceType: resourceType,
				ResourceID: resourceID, IPAddress: ipAddr, Changes: changes,
			},
			action: action,
		})
	}

	var filtered []pdpaComplianceEvent
	anonymizedCount, exportedCount, deletedCount := 0, 0, 0
	for _, e := range allEvents {
		cat, ok := pdpaActionCategories[e.action]
		if !ok {
			continue
		}
		filtered = append(filtered, e.event)
		switch cat {
		case "anonymized":
			anonymizedCount++
		case "exported":
			exportedCount++
		case "deleted":
			deletedCount++
		}
	}
	if filtered == nil {
		filtered = []pdpaComplianceEvent{}
	}

	respond.Success(w, map[string]any{
		"month":           month,
		"anonymizedCount": anonymizedCount,
		"exportedCount":   exportedCount,
		"deletedCount":    deletedCount,
		"auditEvents":     filtered,
	}, "")
}
