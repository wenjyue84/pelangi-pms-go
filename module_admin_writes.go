package main

// Ports all admin write (POST/PUT/PATCH/DELETE) endpoints from server/routes/admin.ts.
//
//   PUT  /api/admin/config                    — UPSERT config keys in app_settings
//   POST /api/admin/config/reset              — DELETE all app_settings rows (reset to defaults)
//   PATCH /api/admin/notifications/read-all   — mark all admin_notifications read
//   PATCH /api/admin/notifications/{id}/read  — mark one notification read
//   POST /api/admin/backup                    — AES-256-GCM encrypt a backup payload
//   POST /api/admin/restore                   — AES-256-GCM decrypt a backup payload
//   POST /api/admin/night-audit               — nightly reconciliation (no-shows, auto-checkout)
//   POST /api/admin/pdpa-anonymize            — batch anonymize guests past retention window
//   POST /api/admin/guests/{id}/anonymize     — anonymize one guest's PII (PDPA right-to-erasure)
//   POST /api/admin/restore/{type}/{id}       — restore a soft-deleted guest or reservation
//   PATCH /api/admin/delete-audit/{id}/review — mark a soft-delete audit violation as reviewed
//   POST /api/admin/daily-report              — build + send daily summary via Rainbow AI
//   POST /api/admin/send-reminders            — trigger check-in reminder emails
//   POST /api/admin/audit-logs/prune          — delete audit log entries older than retention window

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Config writes
		mux.Handle("PUT /api/admin/config",
			auth.Middleware(http.HandlerFunc(handleAdminConfigUpdate)))
		mux.Handle("POST /api/admin/config/reset",
			auth.Middleware(http.HandlerFunc(handleAdminConfigReset)))

		// Notification writes — static path must come before wildcard
		mux.Handle("PATCH /api/admin/notifications/read-all",
			auth.Middleware(http.HandlerFunc(handleAdminNotificationsReadAll)))
		mux.Handle("PATCH /api/admin/notifications/{id}/read",
			auth.Middleware(http.HandlerFunc(handleAdminNotificationRead)))

		// Backup / restore (encrypt/decrypt payloads)
		mux.Handle("POST /api/admin/backup",
			auth.Middleware(http.HandlerFunc(handleAdminBackup)))
		mux.Handle("POST /api/admin/restore",
			auth.Middleware(http.HandlerFunc(handleAdminRestore)))

		// Operational jobs
		mux.Handle("POST /api/admin/night-audit",
			auth.Middleware(http.HandlerFunc(handleAdminNightAudit)))
		mux.Handle("POST /api/admin/pdpa-anonymize",
			auth.Middleware(http.HandlerFunc(handleAdminPDPAAnonymizeBatch)))
		mux.Handle("POST /api/admin/guests/{id}/anonymize",
			auth.Middleware(http.HandlerFunc(handleAdminGuestAnonymize)))

		// Restore soft-deleted record — must be registered AFTER exact /restore path
		mux.Handle("POST /api/admin/restore/{type}/{id}",
			auth.Middleware(http.HandlerFunc(handleAdminRestoreRecord)))

		// Delete-audit violation review
		mux.Handle("PATCH /api/admin/delete-audit/{id}/review",
			auth.Middleware(http.HandlerFunc(handleAdminDeleteAuditReview)))

		// Daily report: dual auth — cron secret bypasses auth.Middleware
		mux.HandleFunc("POST /api/admin/daily-report", func(w http.ResponseWriter, r *http.Request) {
			cronSecret := os.Getenv("CRON_SECRET")
			if cronSecret != "" && r.Header.Get("x-cron-secret") == cronSecret {
				handleAdminDailyReport(w, r)
				return
			}
			auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !requireAdminRole(w, r) {
					return
				}
				handleAdminDailyReport(w, r)
			})).ServeHTTP(w, r)
		})

		mux.Handle("POST /api/admin/send-reminders",
			auth.Middleware(http.HandlerFunc(handleAdminSendReminders)))
		mux.Handle("POST /api/admin/audit-logs/prune",
			auth.Middleware(http.HandlerFunc(handleAdminAuditLogsPrune)))
	})
}

// ─── Backup encryption helpers ────────────────────────────────────────────────

// backupKey returns the 32-byte AES key for the current property, or nil if
// the env var is not set / invalid. Returns nil → passthrough (no encryption).
func backupKey() []byte {
	var envKey string
	businessName := strings.ToLower(os.Getenv("BUSINESS_NAME"))
	accomType := strings.ToLower(os.Getenv("ACCOMMODATION_TYPE"))
	if strings.Contains(businessName, "southern") || accomType == "room" {
		envKey = os.Getenv("BACKUP_ENCRYPTION_KEY_SOUTHERN")
	} else {
		envKey = os.Getenv("BACKUP_ENCRYPTION_KEY_PELANGI")
	}
	if len(envKey) != 64 {
		return nil
	}
	key, err := hex.DecodeString(envKey)
	if err != nil || len(key) != 32 {
		return nil
	}
	return key
}

// currentBackupProperty mirrors Node's getCurrentProperty().
func currentBackupProperty() string {
	if strings.Contains(strings.ToLower(os.Getenv("BUSINESS_NAME")), "southern") {
		return "southern"
	}
	return "pelangi"
}

// encryptBackupContent encrypts plaintext using AES-256-GCM.
// Format: hex(iv):hex(authTag):hex(ciphertext)
// Returns plaintext unchanged when no backup key is configured.
func encryptBackupContent(plaintext string) (string, error) {
	key := backupKey()
	if key == nil {
		return plaintext, nil
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	iv := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}

	// Seal appends ciphertext||authTag
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	tagSize := gcm.Overhead()
	ciphertext := sealed[:len(sealed)-tagSize]
	authTag := sealed[len(sealed)-tagSize:]

	return hex.EncodeToString(iv) + ":" + hex.EncodeToString(authTag) + ":" + hex.EncodeToString(ciphertext), nil
}

// decryptBackupContent decrypts a string produced by encryptBackupContent.
// Returns (decrypted, true) on success, ("", false) on failure.
// Returns (encrypted, true) unchanged when no backup key is configured (passthrough).
func decryptBackupContent(encrypted string) (string, bool) {
	key := backupKey()
	if key == nil {
		return encrypted, true
	}

	parts := strings.SplitN(encrypted, ":", 3)
	if len(parts) != 3 {
		return "", false
	}
	iv, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	authTag, err := hex.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	ciphertext, err := hex.DecodeString(parts[2])
	if err != nil {
		return "", false
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", false
	}

	// GCM.Open expects ciphertext||authTag
	plain, err := gcm.Open(nil, iv, append(ciphertext, authTag...), nil)
	if err != nil {
		return "", false
	}
	return string(plain), true
}

// ─── Handlers ─────────────────────────────────────────────────────────────────

// handleAdminConfigUpdate ports PUT /api/admin/config.
// Accepts a JSON object of key:value pairs and UPSERTs each into app_settings.
func handleAdminConfigUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	var updates map[string]any
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if len(updates) == 0 {
		respond.Error(w, http.StatusBadRequest, "No configuration updates provided")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	for key, val := range updates {
		var strVal string
		switch v := val.(type) {
		case string:
			strVal = v
		case bool:
			if v {
				strVal = "true"
			} else {
				strVal = "false"
			}
		case float64:
			strVal = fmt.Sprintf("%g", v)
		default:
			b, _ := json.Marshal(val)
			strVal = string(b)
		}
		if _, err := pool.Exec(r.Context(),
			`INSERT INTO app_settings (key, value) VALUES ($1, $2)
			 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
			key, strVal,
		); err != nil {
			log.Printf("[admin/config] upsert %q: %v", key, err)
			respond.Error(w, http.StatusInternalServerError, "Failed to update configuration")
			return
		}
	}

	respond.Success(w, nil, "Configuration updated successfully")
}

// handleAdminConfigReset ports POST /api/admin/config/reset.
// Deletes all rows from app_settings, restoring runtime defaults.
func handleAdminConfigReset(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	if _, err := pool.Exec(r.Context(), `DELETE FROM app_settings`); err != nil {
		log.Printf("[admin/config/reset] delete: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to reset configuration")
		return
	}

	respond.Success(w, nil, "Configuration reset to defaults successfully")
}

// handleAdminNotificationRead ports PATCH /api/admin/notifications/{id}/read.
func handleAdminNotificationRead(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		respond.Error(w, http.StatusBadRequest, "Notification ID is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(),
		`UPDATE admin_notifications SET is_read = true WHERE id = $1`, id)
	if err != nil {
		if isNotifTableMissing(err) {
			respond.Error(w, http.StatusNotFound, "Notification not found")
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to mark notification as read")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Notification not found")
		return
	}

	respond.Success(w, nil, "Notification marked as read")
}

// handleAdminNotificationsReadAll ports PATCH /api/admin/notifications/read-all.
func handleAdminNotificationsReadAll(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(),
		`UPDATE admin_notifications SET is_read = true WHERE is_read = false`)
	if err != nil {
		if isNotifTableMissing(err) {
			respond.Success(w, map[string]any{"count": 0}, "0 notifications marked as read")
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to mark all notifications as read")
		return
	}

	n := int(tag.RowsAffected())
	respond.Success(w, map[string]any{"count": n},
		fmt.Sprintf("%d notifications marked as read", n))
}

// handleAdminBackup ports POST /api/admin/backup.
// Body: { "content": "<string>", "name": "<optional>" }
// Encrypts content with the current property's BACKUP_ENCRYPTION_KEY_* and returns
// the encrypted payload plus a SHA-256 checksum of the encrypted value.
func handleAdminBackup(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	var body struct {
		Content string  `json:"content"`
		Name    *string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Content == "" {
		respond.Error(w, http.StatusBadRequest, "Backup content is required (string)")
		return
	}

	encrypted, err := encryptBackupContent(body.Content)
	if err != nil {
		log.Printf("[admin/backup] encrypt: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to encrypt backup")
		return
	}

	sum := sha256.Sum256([]byte(encrypted))
	checksum := hex.EncodeToString(sum[:])

	backupName := fmt.Sprintf("backup-%d", time.Now().UnixMilli())
	if body.Name != nil && *body.Name != "" {
		backupName = *body.Name
	}

	respond.Success(w, map[string]any{
		"encrypted_backup": encrypted,
		"property":         currentBackupProperty(),
		"checksum":         checksum,
		"timestamp":        time.Now().UTC().Format(time.RFC3339),
		"backup_name":      backupName,
	}, "Backup encrypted successfully")
}

// handleAdminRestore ports POST /api/admin/restore.
// Body: { "encrypted_backup": "<string>", "checksum": "<optional sha256 hex>" }
// Decrypts the backup using the current property key. Returns 403 if decryption fails
// (wrong key), 400 if checksum mismatches.
func handleAdminRestore(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	var body struct {
		EncryptedBackup string  `json:"encrypted_backup"`
		Checksum        *string `json:"checksum"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.EncryptedBackup == "" {
		respond.Error(w, http.StatusBadRequest, "Encrypted backup content is required (string)")
		return
	}

	// Optional checksum integrity check
	if body.Checksum != nil && *body.Checksum != "" {
		sum := sha256.Sum256([]byte(body.EncryptedBackup))
		computed := hex.EncodeToString(sum[:])
		if computed != *body.Checksum {
			respond.Error(w, http.StatusBadRequest, "Backup checksum mismatch — file may be corrupted")
			return
		}
	}

	decrypted, ok := decryptBackupContent(body.EncryptedBackup)
	if !ok {
		respond.Error(w, http.StatusForbidden,
			"Failed to decrypt backup — backup may be encrypted with a different property key")
		return
	}

	respond.Success(w, map[string]any{
		"decrypted_content": decrypted,
		"property":          currentBackupProperty(),
		"timestamp":         time.Now().UTC().Format(time.RFC3339),
	}, "Backup decrypted successfully")
}

// handleAdminNightAudit ports POST /api/admin/night-audit.
// Marks overdue confirmed/pending reservations as no_show and auto-checks-out
// guests whose expected checkout date was yesterday or earlier.
func handleAdminNightAudit(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	today := time.Now().Format("2006-01-02")
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")

	// 1. Mark past confirmed/pending reservations as no_show
	noShowTag, err := pool.Exec(r.Context(),
		`UPDATE reservations
		 SET status = 'no_show'
		 WHERE status IN ('confirmed', 'pending')
		 AND check_in_date < $1
		 AND deleted_at IS NULL`,
		today)
	noShowCount := 0
	if err != nil {
		log.Printf("[night-audit] no_show update: %v", err)
	} else {
		noShowCount = int(noShowTag.RowsAffected())
	}

	// 2. Auto-checkout guests whose expected checkout date was yesterday or earlier
	checkoutTag, err := pool.Exec(r.Context(),
		`UPDATE guests
		 SET is_checked_in = false,
		     checkout_time  = NOW()
		 WHERE is_checked_in = true
		 AND expected_checkout_date < $1
		 AND deleted_at IS NULL`,
		yesterday)
	autoCheckedOut := 0
	if err != nil {
		log.Printf("[night-audit] auto-checkout: %v", err)
	} else {
		autoCheckedOut = int(checkoutTag.RowsAffected())
	}

	// 3. Count still checked-in guests
	var checkedInCount int
	pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM guests WHERE is_checked_in = true AND deleted_at IS NULL`,
	).Scan(&checkedInCount)

	summary := map[string]any{
		"checked_in":       checkedInCount,
		"auto_checked_out": autoCheckedOut,
		"no_shows":         noShowCount,
		"charges_posted":   0, // nightly charge posting not implemented in Go gateway
		"audit_date":       today,
	}

	respond.Success(w, summary, "Night audit completed successfully")
}

// handleAdminPDPAAnonymizeBatch ports POST /api/admin/pdpa-anonymize.
// Anonymizes guests who checked out more than 2 years ago (all retention
// periods — passport 2 yr, email/phone 0.5–1 yr — have expired).
func handleAdminPDPAAnonymizeBatch(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// All retention periods have expired after 2 years post-checkout
	cutoff := time.Now().AddDate(-2, 0, 0)

	rows, err := pool.Query(r.Context(),
		`SELECT id FROM guests
		 WHERE is_anonymized = false
		 AND is_checked_in   = false
		 AND checkout_time IS NOT NULL
		 AND checkout_time   < $1
		 AND deleted_at IS NULL`,
		cutoff)
	if err != nil {
		log.Printf("[pdpa-anonymize] query: %v", err)
		respond.Error(w, http.StatusInternalServerError, "PDPA anonymization failed")
		return
	}
	defer rows.Close()

	var candidates []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			candidates = append(candidates, id)
		}
	}
	rows.Close()

	if len(candidates) == 0 {
		respond.Success(w, map[string]any{"count": 0, "guestIds": []string{}}, "PDPA anonymization completed")
		return
	}

	var anonymizedIDs []string
	for _, id := range candidates {
		tag, err := pool.Exec(r.Context(),
			`UPDATE guests SET
			 phone_number      = NULL,
			 email             = NULL,
			 id_number         = NULL,
			 emergency_phone   = NULL,
			 emergency_contact = NULL,
			 is_anonymized     = true,
			 anonymized_at     = NOW()
			 WHERE id = $1 AND is_anonymized = false`,
			id)
		if err != nil {
			log.Printf("[pdpa-anonymize] update %s: %v", id, err)
			continue
		}
		if tag.RowsAffected() > 0 {
			anonymizedIDs = append(anonymizedIDs, id)
		}
	}

	if anonymizedIDs == nil {
		anonymizedIDs = []string{}
	}
	respond.Success(w,
		map[string]any{"count": len(anonymizedIDs), "guestIds": anonymizedIDs},
		"PDPA anonymization completed")
}

// handleAdminGuestAnonymize ports POST /api/admin/guests/{id}/anonymize.
// Replaces a specific guest's PII with anonymized placeholders (PDPA right-to-erasure).
func handleAdminGuestAnonymize(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		respond.Error(w, http.StatusBadRequest, "Guest ID is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Check guest exists and get is_anonymized status
	var isAnonymized bool
	err = pool.QueryRow(r.Context(),
		`SELECT is_anonymized FROM guests WHERE id = $1 AND deleted_at IS NULL`, id,
	).Scan(&isAnonymized)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	if isAnonymized {
		respond.Error(w, http.StatusConflict, "Guest is already anonymized")
		return
	}

	anonName := "ANONYMIZED-" + id
	anonEmail := "anon-" + id + "@deleted.invalid"

	if _, err := pool.Exec(r.Context(),
		`UPDATE guests SET
		 name              = $1,
		 id_number         = 'REDACTED',
		 phone_number      = '000-0000',
		 email             = $2,
		 nationality       = 'REDACTED',
		 emergency_contact = NULL,
		 emergency_phone   = NULL,
		 profile_photo_url = NULL,
		 is_anonymized     = true,
		 anonymized_at     = NOW()
		 WHERE id = $3`,
		anonName, anonEmail, id,
	); err != nil {
		log.Printf("[guest/anonymize] update %s: %v", id, err)
		respond.Error(w, http.StatusInternalServerError, "Failed to anonymize guest data")
		return
	}

	// Audit log — fire-and-forget (ignore error)
	u, _ := auth.UserFromContext(r.Context())
	userID := ""
	if u != nil {
		userID = u.ID
	}
	pool.Exec(r.Context(),
		`INSERT INTO audit_logs (action, user_id, resource_type, resource_id, changes)
		 VALUES ($1, $2, $3, $4, $5)`,
		"guest_anonymized", userID, "guest", id,
		fmt.Sprintf(`{"anonymizedBy":%q,"anonymizedAt":%q}`,
			userID, time.Now().UTC().Format(time.RFC3339)),
	)

	respond.Success(w, map[string]any{"id": id, "anonymized": true}, "Guest data anonymized successfully")
}

// handleAdminRestoreRecord ports POST /api/admin/restore/{type}/{id}.
// Restores a soft-deleted (deleted_at IS NOT NULL) guest or reservation.
func handleAdminRestoreRecord(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	recType := r.PathValue("type")
	id := r.PathValue("id")

	if recType != "reservations" && recType != "guests" {
		respond.Error(w, http.StatusBadRequest, "URL param 'type' must be 'reservations' or 'guests'")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	var tag interface{ RowsAffected() int64 }
	var execErr error

	if recType == "reservations" {
		t, e := pool.Exec(r.Context(),
			`UPDATE reservations SET deleted_at = NULL
			 WHERE id = $1 AND deleted_at IS NOT NULL`, id)
		tag, execErr = t, e
	} else {
		t, e := pool.Exec(r.Context(),
			`UPDATE guests
			 SET deleted_at = NULL, is_archived = false, archived_at = NULL
			 WHERE id = $1 AND deleted_at IS NOT NULL`, id)
		tag, execErr = t, e
	}

	if execErr != nil {
		log.Printf("[admin/restore] %s %s: %v", recType, id, execErr)
		respond.Error(w, http.StatusInternalServerError, "Failed to restore record")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound,
			strings.Title(recType[:len(recType)-1])+" not found or not soft-deleted")
		return
	}

	successMsg := strings.Title(recType[:len(recType)-1]) + " restored successfully"
	respond.Success(w, map[string]any{"id": id, "type": recType[:len(recType)-1]}, successMsg)
}

// deleteAuditViolationRow mirrors columns returned by the RETURNING clause below.
type deleteAuditViolationRow struct {
	ID                string     `json:"id"`
	QueryType         string     `json:"queryType"`
	ExpectedCount     int        `json:"expectedCount"`
	ActualCount       int        `json:"actualCount"`
	ViolationSeverity string     `json:"violationSeverity"`
	CreatedAt         time.Time  `json:"createdAt"`
	ReviewedAt        *time.Time `json:"reviewedAt"`
	ReviewerNote      *string    `json:"reviewerNote"`
}

// handleAdminDeleteAuditReview ports PATCH /api/admin/delete-audit/{id}/review.
func handleAdminDeleteAuditReview(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		respond.Error(w, http.StatusBadRequest, "violation id is required")
		return
	}

	var body struct {
		ReviewerNote *string `json:"reviewerNote"`
	}
	json.NewDecoder(r.Body).Decode(&body) // optional body — ignore decode error

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	rows, err := pool.Query(r.Context(),
		`UPDATE delete_audit_violations
		 SET reviewed_at   = NOW(),
		     reviewer_note = $1
		 WHERE id = $2
		 RETURNING id, query_type, expected_count, actual_count,
		           violation_severity, created_at, reviewed_at, reviewer_note`,
		body.ReviewerNote, id)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			respond.Error(w, http.StatusServiceUnavailable, "Delete audit violations table not yet created. Run: npm run db:push")
			return
		}
		respond.Error(w, http.StatusInternalServerError, "Failed to update violation")
		return
	}
	defer rows.Close()

	if !rows.Next() {
		respond.Error(w, http.StatusNotFound, "Violation not found")
		return
	}

	var row deleteAuditViolationRow
	if err := rows.Scan(
		&row.ID, &row.QueryType, &row.ExpectedCount, &row.ActualCount,
		&row.ViolationSeverity, &row.CreatedAt, &row.ReviewedAt, &row.ReviewerNote,
	); err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to update violation")
		return
	}
	rows.Close()

	respond.Success(w, row, "Violation marked as reviewed")
}

// handleAdminDailyReport ports POST /api/admin/daily-report.
// Dual auth: x-cron-secret header (checked in the init wrapper) OR admin session.
// Queries DB for basic occupancy/check-in metrics, formats a WhatsApp message,
// and fires it at Rainbow AI.
func handleAdminDailyReport(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	today := time.Now().Format("2006-01-02")
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")

	var checkedInCount int
	pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM guests WHERE is_checked_in = true AND deleted_at IS NULL`,
	).Scan(&checkedInCount)

	var todayCheckins int
	pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM guests
		 WHERE DATE(checkin_time) = $1 AND deleted_at IS NULL`, today,
	).Scan(&todayCheckins)

	var todayCheckouts int
	pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM guests
		 WHERE DATE(checkout_time) = $1 AND deleted_at IS NULL`, today,
	).Scan(&todayCheckouts)

	var overdueGuests int
	pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM guests
		 WHERE is_checked_in = true
		 AND expected_checkout_date < $1
		 AND deleted_at IS NULL`, yesterday,
	).Scan(&overdueGuests)

	var totalUnits, occupiedUnits int
	pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM units`).Scan(&totalUnits)
	pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM units WHERE is_available = false`).Scan(&occupiedUnits)

	occupancyRate := 0
	if totalUnits > 0 {
		occupancyRate = occupiedUnits * 100 / totalUnits
	}

	summary := map[string]any{
		"date": today,
		"occupancy": map[string]any{
			"occupied": occupiedUnits,
			"total":    totalUnits,
			"rate":     occupancyRate,
		},
		"todayCheckins":  todayCheckins,
		"todayCheckouts": todayCheckouts,
		"overdueGuests":  overdueGuests,
	}

	businessName := os.Getenv("BUSINESS_NAME")
	if businessName == "" {
		businessName = "Pelangi Capsule Hostel"
	}
	msg := fmt.Sprintf(
		"📊 *%s — Daily Report*\n📅 _%s_\n\n🏨 *Occupancy:* %d/%d units (%d%%)\n\n📥 *Check-ins today:* %d\n📤 *Checkouts today:* %d\n⚠️ *Overdue guests:* %d",
		businessName, today,
		occupiedUnits, totalUnits, occupancyRate,
		todayCheckins, todayCheckouts, overdueGuests,
	)

	rainbowNotify("/api/rainbow/whatsapp/send", map[string]any{
		"phone":   "operator",
		"message": msg,
	})

	respond.Success(w, map[string]any{"sent": true, "summary": summary}, "")
}

// handleAdminSendReminders ports POST /api/admin/send-reminders.
// Triggers check-in reminder emails via Rainbow AI for arriving guests.
// Optional body: { "date": "YYYY-MM-DD" } to target a specific arrival date.
func handleAdminSendReminders(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	var body struct {
		Date *string `json:"date"`
	}
	json.NewDecoder(r.Body).Decode(&body)

	targetDate := ""
	if body.Date != nil && *body.Date != "" {
		if _, err := time.Parse("2006-01-02", *body.Date); err != nil {
			respond.Error(w, http.StatusBadRequest, "Invalid date format. Use YYYY-MM-DD")
			return
		}
		targetDate = *body.Date
	}

	rainbowNotify("/api/rainbow/reminders/check-in", map[string]any{
		"targetDate": targetDate,
	})

	respond.Success(w,
		map[string]any{"count": 0, "reservationIds": []string{}},
		"Check-in reminders sent")
}

// handleAdminAuditLogsPrune ports POST /api/admin/audit-logs/prune.
// Deletes audit_logs entries older than AUDIT_LOG_RETENTION_DAYS (default 90).
func handleAdminAuditLogsPrune(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusServiceUnavailable, "Database not available")
		return
	}

	retentionDays := 90
	if v := os.Getenv("AUDIT_LOG_RETENTION_DAYS"); v != "" {
		if n, err := parseInt(v); err == nil && n > 0 {
			retentionDays = n
		}
	}

	cutoff := time.Now().AddDate(0, 0, -retentionDays)

	tag, err := pool.Exec(r.Context(),
		`DELETE FROM audit_logs WHERE timestamp < $1`, cutoff)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			respond.Error(w, http.StatusServiceUnavailable,
				"Audit log table not yet created. Run: npm run db:push")
			return
		}
		log.Printf("[audit-logs/prune] delete: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to prune audit logs")
		return
	}
	deletedCount := int(tag.RowsAffected())

	// Find oldest remaining timestamp
	var oldestStr *string
	var oldest time.Time
	if err := pool.QueryRow(r.Context(),
		`SELECT MIN(timestamp) FROM audit_logs`).Scan(&oldest); err == nil && !oldest.IsZero() {
		s := oldest.UTC().Format(time.RFC3339)
		oldestStr = &s
	}

	respond.Success(w,
		map[string]any{
			"deletedCount":      deletedCount,
			"oldestRemainingAt": oldestStr,
		},
		fmt.Sprintf("Pruned audit logs older than %d days", retentionDays),
	)
}
