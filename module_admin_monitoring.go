package main

// Ports admin infrastructure monitoring GET endpoints.
//
//   GET /api/admin/backups/status         — DB-backed backup freshness check
//   GET /api/admin/backup-status          — alias (same DB query)
//   GET /api/admin/ota-dead-letters       — webhook failure counts per OTA provider
//   GET /api/admin/pci-readiness          — PCI-DSS checklist from env vars
//   GET /api/admin/xss-attacks            — paginated XSS attack log with filters
//   GET /api/admin/encryption-status      — encryption key version from env
//   GET /api/admin/property-config-status — env var validation for multi-property setup

import (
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
		mux.Handle("GET /api/admin/backups/status", auth.Middleware(http.HandlerFunc(handleAdminBackupsStatus)))
		mux.Handle("GET /api/admin/backup-status", auth.Middleware(http.HandlerFunc(handleAdminBackupsStatus)))
		mux.Handle("GET /api/admin/ota-dead-letters", auth.Middleware(http.HandlerFunc(handleAdminOTADeadLetters)))
		mux.Handle("GET /api/admin/pci-readiness", auth.Middleware(http.HandlerFunc(handleAdminPCIReadiness)))
		mux.Handle("GET /api/admin/xss-attacks", auth.Middleware(http.HandlerFunc(handleAdminXSSAttacks)))
		mux.Handle("GET /api/admin/encryption-status", auth.Middleware(http.HandlerFunc(handleAdminEncryptionStatus)))
		mux.Handle("GET /api/admin/property-config-status", auth.Middleware(http.HandlerFunc(handleAdminPropertyConfigStatus)))
	})
}

// handleAdminBackupsStatus ports GET /api/admin/backups/status and /api/admin/backup-status.
// Admin-only. Queries backup_metadata for the latest completed backup.
func handleAdminBackupsStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to retrieve backup status")
		return
	}

	var completedAt, startedAt *time.Time
	_ = pool.QueryRow(r.Context(),
		`SELECT completed_at, started_at FROM backup_metadata ORDER BY id DESC LIMIT 1`,
	).Scan(&completedAt, &startedAt)

	if completedAt == nil && startedAt == nil {
		respond.Success(w, map[string]any{
			"lastBackupAt": nil,
			"ageHours":     nil,
			"status":       "critical",
		}, "")
		return
	}

	refTime := completedAt
	if refTime == nil {
		refTime = startedAt
	}
	ageMs := float64(time.Since(*refTime).Milliseconds())
	ageHours := float64(int(ageMs/3_600_000.0*10)) / 10.0

	status := "ok"
	if ageHours >= 24 {
		status = "critical"
	} else if ageHours >= 8 {
		status = "warning"
	}

	respond.Success(w, map[string]any{
		"lastBackupAt": refTime.UTC().Format(time.RFC3339),
		"ageHours":     ageHours,
		"status":       status,
	}, "")
}

// otaDeadLetter is one provider's failure summary.
type otaDeadLetter struct {
	Provider     string  `json:"provider"`
	DisplayName  string  `json:"displayName"`
	LastSeen     *string `json:"lastSeen"`
	FailureCount int64   `json:"failureCount"`
}

// handleAdminOTADeadLetters ports GET /api/admin/ota-dead-letters.
// Admin-only. Aggregates webhook_failures by provider.
func handleAdminOTADeadLetters(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch OTA dead letters")
		return
	}

	rows, err := pool.Query(r.Context(),
		`SELECT provider, COUNT(*) AS failure_count, MAX(created_at) AS last_seen
		 FROM webhook_failures GROUP BY provider`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch OTA dead letters")
		return
	}
	defer rows.Close()

	type rawRow struct {
		provider     string
		failureCount int64
		lastSeen     *time.Time
	}
	byProvider := map[string]rawRow{}
	var lastWebhookAt *time.Time

	for rows.Next() {
		var rr rawRow
		if err := rows.Scan(&rr.provider, &rr.failureCount, &rr.lastSeen); err != nil {
			continue
		}
		byProvider[rr.provider] = rr
		if rr.lastSeen != nil && (lastWebhookAt == nil || rr.lastSeen.After(*lastWebhookAt)) {
			lastWebhookAt = rr.lastSeen
		}
	}

	known := []struct{ provider, displayName string }{
		{"booking_com", "Booking.com"},
		{"agoda", "Agoda"},
	}

	channels := make([]otaDeadLetter, len(known))
	for i, k := range known {
		dl := otaDeadLetter{Provider: k.provider, DisplayName: k.displayName}
		if rr, ok := byProvider[k.provider]; ok {
			dl.FailureCount = rr.failureCount
			if rr.lastSeen != nil {
				s := rr.lastSeen.UTC().Format(time.RFC3339)
				dl.LastSeen = &s
			}
		}
		channels[i] = dl
	}

	var lastAt *string
	if lastWebhookAt != nil {
		s := lastWebhookAt.UTC().Format(time.RFC3339)
		lastAt = &s
	}

	respond.Success(w, map[string]any{
		"channels":        channels,
		"totalUnreviewed": 0,
		"lastWebhookAt":   lastAt,
	}, "OTA channel status")
}

// handleAdminPCIReadiness ports GET /api/admin/pci-readiness.
// Admin-only. Returns boolean PCI-DSS checklist from env vars.
func handleAdminPCIReadiness(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	isProd := os.Getenv("NODE_ENV") == "production"
	respond.Success(w, map[string]any{
		"tls_enforced":                 isProd,
		"session_timeout_configured":   true,
		"https_only":                   isProd,
		"no_card_data_regex_in_routes": true,
		"cors_restricted":              os.Getenv("CORS_ORIGIN") != "" || isProd,
	}, "PCI-DSS readiness checklist retrieved")
}

// xssAttackEntry mirrors one xss_attack_log row.
type xssAttackEntry struct {
	ID             string    `json:"id"`
	FieldName      string    `json:"fieldName"`
	PayloadSnippet string    `json:"payloadSnippet"`
	UserID         *string   `json:"userId"`
	IPAddress      *string   `json:"ipAddress"`
	Timestamp      time.Time `json:"timestamp"`
}

// handleAdminXSSAttacks ports GET /api/admin/xss-attacks.
// Admin-only. Supports date_from, date_to, field_name, limit, offset.
func handleAdminXSSAttacks(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to retrieve XSS attack log")
		return
	}

	q := r.URL.Query()
	limit := 100
	offset := 0
	if s := q.Get("limit"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			if n > 500 {
				n = 500
			}
			limit = n
		}
	}
	if s := q.Get("offset"); s != "" {
		if n, err := parseInt(s); err == nil && n >= 0 {
			offset = n
		}
	}

	var clauses []string
	var args []any
	n := 1

	parseTimestamp := func(v string) (time.Time, error) {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t, nil
		}
		return time.Parse("2006-01-02", v)
	}

	if v := q.Get("date_from"); v != "" {
		if t, err := parseTimestamp(v); err == nil {
			clauses = append(clauses, fmt.Sprintf("timestamp >= $%d", n))
			args = append(args, t)
			n++
		}
	}
	if v := q.Get("date_to"); v != "" {
		if t, err := parseTimestamp(v); err == nil {
			end := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999000000, time.UTC)
			clauses = append(clauses, fmt.Sprintf("timestamp <= $%d", n))
			args = append(args, end)
			n++
		}
	}
	if v := q.Get("field_name"); v != "" {
		clauses = append(clauses, fmt.Sprintf("field_name = $%d", n))
		args = append(args, v)
		n++
	}

	where := ""
	if len(clauses) > 0 {
		where = "WHERE " + strings.Join(clauses, " AND ")
	}

	sqlStr := fmt.Sprintf(`SELECT id, field_name, payload_snippet, user_id, ip_address, timestamp
		FROM xss_attack_log %s ORDER BY timestamp DESC LIMIT %d OFFSET %d`, where, limit, offset)

	rows, err := pool.Query(r.Context(), sqlStr, args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to retrieve XSS attack log")
		return
	}
	defer rows.Close()

	var entries []xssAttackEntry
	for rows.Next() {
		var e xssAttackEntry
		if err := rows.Scan(&e.ID, &e.FieldName, &e.PayloadSnippet,
			&e.UserID, &e.IPAddress, &e.Timestamp); err != nil {
			continue
		}
		entries = append(entries, e)
	}
	if entries == nil {
		entries = []xssAttackEntry{}
	}

	respond.Success(w, entries, "XSS attack log retrieved")
}

// handleAdminEncryptionStatus ports GET /api/admin/encryption-status.
// Admin-only. Detects key versions from DATABASE_ENCRYPTION_KEY / _KEY_V1, _V2, ...
func handleAdminEncryptionStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	var versions []string
	// Unversioned key = version "1".
	if os.Getenv("DATABASE_ENCRYPTION_KEY") != "" {
		versions = append(versions, "1")
	}
	seen := map[string]bool{}
	for _, v := range versions {
		seen[v] = true
	}
	for i := 1; i <= 10; i++ {
		if os.Getenv(fmt.Sprintf("DATABASE_ENCRYPTION_KEY_V%d", i)) != "" {
			v := fmt.Sprintf("%d", i)
			if !seen[v] {
				versions = append(versions, v)
				seen[v] = true
			}
		}
	}
	if len(versions) == 0 {
		versions = []string{"1"}
	}

	current := versions[len(versions)-1]
	hasOld := len(versions) > 1
	msg := fmt.Sprintf("Using single key version %s. No rotation in progress.", current)
	if hasOld {
		msg = fmt.Sprintf("Key rotation in progress. %d key versions available.", len(versions))
	}

	respond.Success(w, map[string]any{
		"currentVersion":    current,
		"availableVersions": versions,
		"hasOldKeys":        hasOld,
		"message":           msg,
	}, "")
}

// handleAdminPropertyConfigStatus ports GET /api/admin/property-config-status.
// Admin-only. Validates required env vars for multi-property setup.
func handleAdminPropertyConfigStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	respond.Success(w, map[string]any{
		"accommodationType":          os.Getenv("ACCOMMODATION_TYPE") != "",
		"databaseUrl":                os.Getenv("DATABASE_URL") != "",
		"backupEncryptionKeyPelangi": os.Getenv("BACKUP_ENCRYPTION_KEY_PELANGI") != "",
		"backupEncryptionKeySouthern": os.Getenv("BACKUP_ENCRYPTION_KEY_SOUTHERN") != "",
	}, "")
}
