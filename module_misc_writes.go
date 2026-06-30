package main

// module_misc_writes.go — ports write (mutation) endpoints for setup, self-registration,
// feedback, error reporting, SSE, and notification cron.
//
//   POST /api/setup/dismiss                        — mark setup item dismissed (auth)
//   POST /api/reservations/{id}/self-register-link — generate self-reg link (auth)
//   POST /api/self-register/{token}                — guest submits pre-arrival details (public)
//   POST /api/feedback/{token}                     — guest submits NPS rating (public)
//   POST /api/errors/report                        — report client-side error (public, async insert)
//   GET  /api/events/availability                  — SSE stream for availability (public)
//   GET  /api/cron/process-notification-queue      — send pending notifications (cron secret)

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/encryption"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("POST /api/setup/dismiss", auth.Middleware(http.HandlerFunc(handleSetupDismiss)))
		mux.Handle("POST /api/reservations/{id}/self-register-link", auth.Middleware(http.HandlerFunc(handleSelfRegisterLinkCreate)))
		mux.HandleFunc("POST /api/self-register/{token}", handleSelfRegisterSubmit)
		mux.HandleFunc("POST /api/feedback/{token}", handleFeedbackSubmit)
		mux.HandleFunc("POST /api/errors/report", handleErrorReport)
		mux.HandleFunc("GET /api/events/availability", handleSSEAvailability)
		mux.HandleFunc("GET /api/cron/process-notification-queue", handleCronNotificationQueue)
	})
}

// handleSetupDismiss ports POST /api/setup/dismiss.
// Auth required. Upserts "setup_dismissed_<key>" = "true" in app_settings.
func handleSetupDismiss(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Key == "" {
		respond.Error(w, http.StatusBadRequest, "key is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to save dismiss status")
		return
	}

	settingKey := "setup_dismissed_" + body.Key
	_, err = pool.Exec(r.Context(),
		`INSERT INTO app_settings (key, value, description)
		 VALUES ($1, 'true', 'Setup item dismissed')
		 ON CONFLICT (key) DO UPDATE SET value = 'true', updated_at = NOW()`,
		settingKey)
	if err != nil {
		log.Printf("[setup] dismiss: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to save dismiss status")
		return
	}

	respond.Success(w, nil, "Setup item dismissed")
}

// randHex generates n random bytes and returns them as a hex string (2n chars).
func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// buildSelfRegURL constructs the full self-registration URL for a token.
func buildSelfRegURL(token string) string {
	base := os.Getenv("PUBLIC_URL")
	if base == "" {
		base = "http://localhost:3000"
	}
	return base + "/self-register/" + token
}

// handleSelfRegisterLinkCreate ports POST /api/reservations/{id}/self-register-link.
// Auth required. Generates (or reuses) a self-registration token for the reservation,
// returning a deep-link URL the guest can use to pre-fill their passport details.
// QR code SVG generation is not supported in the Go gateway; qr_code_svg is always "".
func handleSelfRegisterLinkCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	reservationID := r.PathValue("id")
	if reservationID == "" {
		respond.Error(w, http.StatusBadRequest, "Reservation ID is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Verify the reservation exists and is in a valid state.
	var status, checkInDate string
	err = pool.QueryRow(r.Context(),
		`SELECT status, check_in_date
		 FROM reservations WHERE id = $1 AND deleted_at IS NULL LIMIT 1`,
		reservationID).Scan(&status, &checkInDate)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}
	if status != "confirmed" && status != "pending" {
		respond.Error(w, http.StatusBadRequest,
			"Cannot generate self-registration link for reservation with status '"+status+"'")
		return
	}

	// Check for an existing unexpired, unused token for this reservation.
	var existingToken string
	var existingExpiresAt time.Time
	var existingUsedAt *time.Time
	err = pool.QueryRow(r.Context(),
		`SELECT token, expires_at, used_at
		 FROM self_register_tokens WHERE reservation_id = $1 LIMIT 1`,
		reservationID).Scan(&existingToken, &existingExpiresAt, &existingUsedAt)
	if err == nil && existingUsedAt == nil && time.Now().Before(existingExpiresAt) {
		// Reuse the existing valid token.
		respond.Success(w, map[string]any{
			"url":         buildSelfRegURL(existingToken),
			"qr_code_svg": "",
			"expires_at":  existingExpiresAt.UTC().Format(time.RFC3339),
			"token":       existingToken,
		}, "")
		return
	}

	// Generate a new 64-char hex token (32 random bytes, matches Node randomBytes(32).toString("hex")).
	token, err := randHex(32)
	if err != nil {
		log.Printf("[self-register] randHex: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to generate token")
		return
	}

	// Expiry: 72 hours after the reservation check-in date (matches Node computeExpiry).
	checkIn, parseErr := time.Parse("2006-01-02", checkInDate)
	if parseErr != nil {
		checkIn = time.Now()
	}
	expiresAt := checkIn.UTC().Add(72 * time.Hour)

	_, err = pool.Exec(r.Context(),
		`INSERT INTO self_register_tokens (token, reservation_id, expires_at)
		 VALUES ($1, $2, $3)`,
		token, reservationID, expiresAt)
	if err != nil {
		log.Printf("[self-register] insert token: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to generate self-registration link")
		return
	}

	respond.Created(w, map[string]any{
		"url":         buildSelfRegURL(token),
		"qr_code_svg": "",
		"expires_at":  expiresAt.UTC().Format(time.RFC3339),
		"token":       token,
	})
}

// handleSelfRegisterSubmit ports POST /api/self-register/{token}.
// Public endpoint. Validates the token and updates the linked reservation and guest
// record with the submitted pre-arrival details. Encrypts guest PII fields at rest.
func handleSelfRegisterSubmit(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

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

	// Look up and validate the token record.
	var reservationID string
	var expiresAt time.Time
	var usedAt *time.Time
	err = pool.QueryRow(r.Context(),
		`SELECT reservation_id, expires_at, used_at
		 FROM self_register_tokens WHERE token = $1 LIMIT 1`, token).
		Scan(&reservationID, &expiresAt, &usedAt)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Registration link not found")
		return
	}
	if time.Now().After(expiresAt) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"error":"Registration link has expired"}`))
		return
	}

	// Parse the submitted body.
	var body struct {
		PassportNumber   *string `json:"passportNumber"`
		Phone            *string `json:"phone"`
		Email            *string `json:"email"`
		EmergencyContact *string `json:"emergencyContact"`
		SpecialRequests  *string `json:"specialRequests"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	// Update reservation-level fields (phone, email, special_requests — not encrypted).
	var resClauses []string
	var resArgs []any
	n := 1
	if body.Phone != nil {
		resClauses = append(resClauses, fmt.Sprintf("guest_phone = $%d", n))
		resArgs = append(resArgs, *body.Phone)
		n++
	}
	if body.Email != nil {
		resClauses = append(resClauses, fmt.Sprintf("guest_email = $%d", n))
		resArgs = append(resArgs, *body.Email)
		n++
	}
	if body.SpecialRequests != nil {
		resClauses = append(resClauses, fmt.Sprintf("special_requests = $%d", n))
		resArgs = append(resArgs, *body.SpecialRequests)
		n++
	}
	if len(resClauses) > 0 {
		resArgs = append(resArgs, reservationID)
		_, _ = pool.Exec(r.Context(),
			"UPDATE reservations SET "+join(resClauses, ", ")+
				fmt.Sprintf(" WHERE id = $%d", n),
			resArgs...)
	}

	// Fetch the reservation's guest_id and confirmation_number.
	var guestID *string
	var confirmationNumber *string
	_ = pool.QueryRow(r.Context(),
		`SELECT guest_id, confirmation_number FROM reservations WHERE id = $1 LIMIT 1`,
		reservationID).Scan(&guestID, &confirmationNumber)

	// If a linked guest record exists, update PII fields with encryption.
	if guestID != nil && *guestID != "" {
		var gClauses []string
		var gArgs []any
		g := 1
		if body.PassportNumber != nil && *body.PassportNumber != "" {
			gClauses = append(gClauses, fmt.Sprintf("id_number = $%d", g))
			gArgs = append(gArgs, encryption.EncryptField(*body.PassportNumber))
			g++
		}
		if body.Phone != nil && *body.Phone != "" {
			gClauses = append(gClauses, fmt.Sprintf("phone_number = $%d", g))
			gArgs = append(gArgs, encryption.EncryptField(*body.Phone))
			g++
		}
		if body.Email != nil && *body.Email != "" {
			gClauses = append(gClauses, fmt.Sprintf("email = $%d", g))
			gArgs = append(gArgs, encryption.EncryptField(*body.Email))
			g++
		}
		if body.EmergencyContact != nil && *body.EmergencyContact != "" {
			// emergency_contact is not in the PII encryption list.
			gClauses = append(gClauses, fmt.Sprintf("emergency_contact = $%d", g))
			gArgs = append(gArgs, *body.EmergencyContact)
			g++
		}
		if len(gClauses) > 0 {
			gArgs = append(gArgs, *guestID)
			_, _ = pool.Exec(r.Context(),
				"UPDATE guests SET "+join(gClauses, ", ")+
					fmt.Sprintf(" WHERE id = $%d", g),
				gArgs...)
		}
	}

	// Mark token as used on first submission (idempotent — re-submissions are allowed).
	if usedAt == nil {
		_, _ = pool.Exec(r.Context(),
			`UPDATE self_register_tokens SET used_at = NOW() WHERE token = $1`, token)
		_, _ = pool.Exec(r.Context(),
			`UPDATE reservations SET pre_registered_at = NOW() WHERE id = $1`, reservationID)
	}

	respond.Success(w, map[string]any{
		"message":            "Pre-registration submitted successfully. See you at check-in!",
		"confirmationNumber": confirmationNumber,
	}, "")
}

// handleFeedbackSubmit ports POST /api/feedback/{token}.
// Public endpoint. Validates the token, checks 7-day expiry and idempotency,
// then records the guest's NPS rating and optional comment.
func handleFeedbackSubmit(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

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

	// Look up the feedback record for the token.
	var id string
	var submittedAt *time.Time
	var createdAt time.Time
	err = pool.QueryRow(r.Context(),
		`SELECT id, submitted_at, created_at
		 FROM guest_feedback WHERE token = $1 LIMIT 1`, token).
		Scan(&id, &submittedAt, &createdAt)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Survey link not found")
		return
	}

	// 7-day expiry from row creation.
	if time.Since(createdAt) > 7*24*time.Hour {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"message":"This survey link has expired."}`))
		return
	}

	// Reject duplicate submissions.
	if submittedAt != nil {
		respond.Error(w, http.StatusConflict, "Feedback already submitted")
		return
	}

	// Parse and validate the body.
	var body struct {
		Rating  int     `json:"rating"`
		Comment *string `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid input")
		return
	}
	if body.Rating < 1 || body.Rating > 5 {
		respond.Error(w, http.StatusBadRequest, "Rating must be between 1 and 5")
		return
	}

	_, err = pool.Exec(r.Context(),
		`UPDATE guest_feedback
		 SET rating = $1, comment = $2, submitted_at = NOW()
		 WHERE token = $3`,
		body.Rating, body.Comment, token)
	if err != nil {
		log.Printf("[feedback] submit: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Internal server error")
		return
	}

	respond.Success(w, nil, "Thank you for your feedback!")
}

// handleErrorReport ports POST /api/errors/report.
// Public endpoint (no auth). Responds immediately with success and inserts the
// error report into the database asynchronously (fire-and-forget).
func handleErrorReport(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body struct {
		ErrorID        string  `json:"errorId"`
		Message        string  `json:"message"`
		ComponentStack *string `json:"componentStack"`
		UserAgent      *string `json:"userAgent"`
		URL            *string `json:"url"`
		UserID         *string `json:"userId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.ErrorID == "" || body.Message == "" {
		respond.Error(w, http.StatusBadRequest, "errorId and message are required")
		return
	}

	// Respond immediately — do not wait for the DB insert.
	respond.Success(w, nil, "Error report received")

	// Insert asynchronously using a detached context so the goroutine outlives the request.
	go func() {
		pool, err := db.Pool(context.Background())
		if err != nil {
			log.Printf("[error-report] db pool: %v", err)
			return
		}
		_, err = pool.Exec(context.Background(),
			`INSERT INTO error_reports
			   (error_id, message, component_stack, user_agent, url, user_id)
			 VALUES ($1, $2, $3, $4, $5, $6)`,
			body.ErrorID, body.Message, body.ComponentStack,
			body.UserAgent, body.URL, body.UserID)
		if err != nil {
			log.Printf("[error-report] insert: %v", err)
		}
	}()
}

// handleSSEAvailability ports GET /api/events/availability.
// Streams server-sent events so the dashboard can receive real-time availability
// updates. Sends a keepalive comment every 30 s to prevent proxy timeouts.
// The "no-transform" Cache-Control directive asks Cloudflare not to buffer the stream.
func handleSSEAvailability(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	// Send retry directive so the browser reconnects automatically after 5 s.
	fmt.Fprintf(w, "retry: 5000\n\n")
	fmt.Fprintf(w, "data: {\"connected\":true}\n\n")
	if canFlush {
		flusher.Flush()
	}

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			fmt.Fprintf(w, ": keepalive\n\n")
			if canFlush {
				flusher.Flush()
			}
		}
	}
}

// handleCronNotificationQueue ports GET /api/cron/process-notification-queue.
// Validates the x-cron-secret header, then fetches all pending notification_queue
// rows (scheduled_at <= NOW, sent_at IS NULL) and sends each via Rainbow AI WhatsApp.
// Each row is marked sent regardless of outcome to prevent infinite retry loops.
func handleCronNotificationQueue(w http.ResponseWriter, r *http.Request) {
	secret := os.Getenv("CRON_SECRET")
	if secret == "" || r.Header.Get("x-cron-secret") != secret {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"Unauthorized"}`))
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.JSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Database not available"})
		return
	}

	// Check whether WhatsApp notifications are globally enabled.
	var whatsappEnabled string
	_ = pool.QueryRow(r.Context(),
		`SELECT value FROM app_settings WHERE key = 'whatsapp_notifications_enabled'`).
		Scan(&whatsappEnabled)
	if whatsappEnabled == "false" {
		respond.JSON(w, http.StatusOK, map[string]any{
			"processed": 0,
			"failed":    0,
			"skipped":   "notifications_disabled",
		})
		return
	}

	// Fetch all pending items whose scheduled time has passed.
	rows, err := pool.Query(r.Context(),
		`SELECT id, payload
		 FROM notification_queue
		 WHERE sent_at IS NULL AND scheduled_at <= NOW()`)
	if err != nil {
		log.Printf("[notification-queue] query: %v", err)
		respond.JSON(w, http.StatusInternalServerError,
			map[string]string{"error": "Failed to process notification queue"})
		return
	}

	type queueItem struct {
		ID      string
		Payload []byte
	}
	var items []queueItem
	for rows.Next() {
		var item queueItem
		if scanErr := rows.Scan(&item.ID, &item.Payload); scanErr == nil {
			items = append(items, item)
		}
	}
	rows.Close()

	processed, failed := 0, 0
	for _, item := range items {
		var payload struct {
			Phone   string `json:"phone"`
			Message string `json:"message"`
		}
		if jsonErr := json.Unmarshal(item.Payload, &payload); jsonErr != nil ||
			payload.Phone == "" || payload.Message == "" {
			log.Printf("[notification-queue] skipping item %s: missing phone/message", item.ID)
			failed++
		} else {
			rainbowNotify("/api/rainbow/whatsapp/send", map[string]string{
				"phone":   payload.Phone,
				"message": payload.Message,
			})
			processed++
		}

		// Mark sent regardless of outcome to prevent infinite retry loops.
		_, _ = pool.Exec(r.Context(),
			`UPDATE notification_queue SET sent_at = NOW() WHERE id = $1`, item.ID)
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"processed": processed,
		"failed":    failed,
		"total":     len(items),
	})
}
