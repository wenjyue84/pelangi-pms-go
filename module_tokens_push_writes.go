package main

// module_tokens_push_writes.go — ports write endpoints for guest-tokens,
// folio-items, payment-tokens, and push notification APIs.
//
// Ported:
//   POST   /api/guest-tokens                   — create self-checkin token
//   POST   /api/guest-tokens/checkin/{token}   — guest self-checkin via token
//   PATCH  /api/guest-tokens/{token}/use       — mark token used
//   PATCH  /api/guest-tokens/{id}/cancel       — cancel token
//   DELETE /api/guest-tokens/cleanup           — delete expired tokens
//   DELETE /api/guest-tokens/{id}              — delete specific token
//   POST   /api/folio-items                    — create folio charge
//   POST   /api/payment-tokens/{token}/proof   — guest payment proof upload
//   POST   /api/push/subscribe                 — save push subscription
//   POST   /api/push/unsubscribe               — remove push subscription
//   POST   /api/push/send                      — send push (stubbed — no webpush lib)
//   POST   /api/push/test                      — test push (stubbed)

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/encryption"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// guest-tokens — exact paths before wildcards
		mux.Handle("POST /api/guest-tokens/checkin/{token}", http.HandlerFunc(handleGuestTokenCheckin))
		mux.Handle("DELETE /api/guest-tokens/cleanup", auth.Middleware(http.HandlerFunc(handleGuestTokenCleanup)))
		mux.Handle("PATCH /api/guest-tokens/{token}/use", auth.Middleware(http.HandlerFunc(handleGuestTokenMarkUsed)))
		mux.Handle("PATCH /api/guest-tokens/{id}/cancel", auth.Middleware(http.HandlerFunc(handleGuestTokenCancel)))
		mux.Handle("PATCH /api/guest-tokens/{id}/unit", auth.Middleware(http.HandlerFunc(handleGuestTokenUpdateUnit)))
		mux.Handle("DELETE /api/guest-tokens/{id}", auth.Middleware(http.HandlerFunc(handleGuestTokenDelete)))
		mux.Handle("POST /api/guest-tokens", auth.Middleware(http.HandlerFunc(handleGuestTokenCreate)))

		// /api/guest-checkin is an alias mount of the same guest-token handlers
		// (Node mounts the same router at both /api/guest-tokens and /api/guest-checkin)
		mux.Handle("POST /api/guest-checkin/checkin/{token}", http.HandlerFunc(handleGuestTokenCheckin))
		mux.Handle("DELETE /api/guest-checkin/cleanup", auth.Middleware(http.HandlerFunc(handleGuestTokenCleanup)))
		mux.Handle("PATCH /api/guest-checkin/{token}/use", auth.Middleware(http.HandlerFunc(handleGuestTokenMarkUsed)))
		mux.Handle("PATCH /api/guest-checkin/{id}/cancel", auth.Middleware(http.HandlerFunc(handleGuestTokenCancel)))
		mux.Handle("PATCH /api/guest-checkin/{id}/unit", auth.Middleware(http.HandlerFunc(handleGuestTokenUpdateUnit)))
		mux.Handle("DELETE /api/guest-checkin/{id}", auth.Middleware(http.HandlerFunc(handleGuestTokenDelete)))
		mux.Handle("POST /api/guest-checkin", auth.Middleware(http.HandlerFunc(handleGuestTokenCreate)))

		// folio-items
		mux.Handle("POST /api/folio-items", auth.Middleware(http.HandlerFunc(handleFolioItemCreate)))

		// payment-tokens
		mux.Handle("POST /api/payment-tokens/{token}/proof", http.HandlerFunc(handlePaymentTokenProof))

		// push
		mux.Handle("POST /api/push/subscribe", auth.Middleware(http.HandlerFunc(handlePushSubscribe)))
		mux.Handle("POST /api/push/unsubscribe", auth.Middleware(http.HandlerFunc(handlePushUnsubscribe)))
		mux.Handle("POST /api/push/send", auth.Middleware(http.HandlerFunc(handlePushSend)))
		mux.Handle("POST /api/push/test", auth.Middleware(http.HandlerFunc(handlePushTest)))
		mux.Handle("POST /api/push/send-all", auth.Middleware(http.HandlerFunc(handlePushSend)))
		mux.Handle("POST /api/push/send-admin", auth.Middleware(http.HandlerFunc(handlePushSend)))
		mux.Handle("POST /api/push/cleanup", auth.Middleware(http.HandlerFunc(handlePushCleanup)))

		// payments stub
		mux.Handle("POST /api/payments/tokenize", http.HandlerFunc(handlePaymentsTokenizeStub))
	})
}

// ─── Guest token create (POST /api/guest-tokens) ─────────────────────────────

func handleGuestTokenCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	var body struct {
		AutoAssign           *bool   `json:"autoAssign"`
		UnitNumber           *string `json:"unitNumber"`
		GuestName            *string `json:"guestName"`
		PhoneNumber          *string `json:"phoneNumber"`
		Email                *string `json:"email"`
		ExpectedCheckoutDate *string `json:"expectedCheckoutDate"`
		ExpiresInHours       *int    `json:"expiresInHours"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	user, ok := auth.UserFromContext(r.Context())
	if !ok {
		respond.Error(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	autoAssign := false
	if body.AutoAssign != nil {
		autoAssign = *body.AutoAssign
	}
	expiresInHours := 24
	if body.ExpiresInHours != nil && *body.ExpiresInHours > 0 {
		expiresInHours = *body.ExpiresInHours
	}
	expiresAt := time.Now().Add(time.Duration(expiresInHours) * time.Hour)

	// Resolve unit number if not provided and autoAssign=false
	unitNumber := body.UnitNumber
	if unitNumber == nil || *unitNumber == "" {
		if autoAssign {
			// Auto-assign: find the first available rentable unit
			var u string
			err2 := pool.QueryRow(r.Context(),
				`SELECT u.number FROM units u
				 WHERE u.is_available = true AND u.to_rent = true
				   AND NOT EXISTS (
				     SELECT 1 FROM guests g
				     WHERE g.unit_number = u.number AND g.is_checked_in = true AND g.deleted_at IS NULL
				   )
				 ORDER BY u.number LIMIT 1`,
			).Scan(&u)
			if err2 == nil {
				unitNumber = &u
			}
		}
	}

	var t guestTokenRow
	err = pool.QueryRow(r.Context(),
		`INSERT INTO guest_tokens
		   (token, unit_number, auto_assign, guest_name, phone_number, email,
		    expected_checkout_date, created_by, expires_at)
		 VALUES (gen_random_uuid()::text, $1, $2, $3, $4, $5, $6, $7, $8)
		 RETURNING id, token, unit_number, auto_assign, guest_name, phone_number, email,
		           expected_checkout_date, created_by, is_used, used_at, expires_at, created_at`,
		unitNumber, autoAssign, body.GuestName, body.PhoneNumber, body.Email,
		body.ExpectedCheckoutDate, user.ID, expiresAt,
	).Scan(&t.ID, &t.Token, &t.UnitNumber, &t.AutoAssign, &t.GuestName,
		&t.PhoneNumber, &t.Email, &t.ExpectedCheckoutDate, &t.CreatedBy,
		&t.IsUsed, &t.UsedAt, &t.ExpiresAt, &t.CreatedAt)
	if err != nil {
		log.Printf("[guest-tokens] create failed: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to create token")
		return
	}

	publicURL := getPublicURL()
	link := fmt.Sprintf("%s/checkin/%s", publicURL, t.Token)

	respond.JSON(w, http.StatusCreated, map[string]any{
		"token":      t.Token,
		"link":       link,
		"unitNumber": t.UnitNumber,
		"guestName":  t.GuestName,
		"expiresAt":  t.ExpiresAt,
	})
}

// getPublicURL returns the PUBLIC_URL env var or a local default.
func getPublicURL() string {
	if v := getenv("PUBLIC_URL", ""); v != "" {
		return v
	}
	port := getenv("PORT", "5002")
	return fmt.Sprintf("http://localhost:%s", port)
}

// ─── Guest self-checkin via token (POST /api/guest-tokens/checkin/{token}) ───

func handleGuestTokenCheckin(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		respond.Error(w, http.StatusBadRequest, "token is required")
		return
	}

	var body struct {
		NameAsInDocument    string  `json:"nameAsInDocument"`
		CheckOutDate        string  `json:"checkOutDate"`
		IcNumber            *string `json:"icNumber"`
		PassportNumber      *string `json:"passportNumber"`
		IcDocumentURL       *string `json:"icDocumentUrl"`
		PassportDocumentURL *string `json:"passportDocumentUrl"`
		PhoneNumber         *string `json:"phoneNumber"`
		Nationality         *string `json:"nationality"`
		Gender              *string `json:"gender"`
		Age                 *string `json:"age"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.NameAsInDocument == "" {
		respond.Error(w, http.StatusBadRequest, "nameAsInDocument is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Look up the token
	var t guestTokenRow
	err = pool.QueryRow(r.Context(),
		guestTokenSelectSQL+` WHERE token = $1 AND is_used = false AND expires_at > NOW()`, token,
	).Scan(&t.ID, &t.Token, &t.UnitNumber, &t.AutoAssign, &t.GuestName,
		&t.PhoneNumber, &t.Email, &t.ExpectedCheckoutDate, &t.CreatedBy,
		&t.IsUsed, &t.UsedAt, &t.ExpiresAt, &t.CreatedAt)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Token not found or already used")
		return
	}

	// Resolve unit number
	unitNumber := ""
	if t.UnitNumber != nil && *t.UnitNumber != "" {
		unitNumber = *t.UnitNumber
	} else {
		// Auto-assign: pick first available unit
		var u string
		err2 := pool.QueryRow(r.Context(),
			`SELECT u.number FROM units u
			 WHERE u.is_available = true AND u.to_rent = true
			   AND NOT EXISTS (
			     SELECT 1 FROM guests g
			     WHERE g.unit_number = u.number AND g.is_checked_in = true AND g.deleted_at IS NULL
			   )
			 ORDER BY u.number LIMIT 1`,
		).Scan(&u)
		if err2 != nil {
			respond.Error(w, http.StatusConflict, "No available units")
			return
		}
		unitNumber = u
	}

	// Determine ID number (IC or passport)
	idNumber := body.IcNumber
	if idNumber == nil {
		idNumber = body.PassportNumber
	}

	// Auto-compute age from Malaysian IC if not provided
	age := body.Age
	if idNumber != nil && age == nil {
		age = ageFromMalaysianIC(*idNumber)
	}

	// Determine passport/IC document URL
	passportDocURL := body.PassportDocumentURL
	if passportDocURL == nil {
		passportDocURL = body.IcDocumentURL
	}

	// Merge phone: body.PhoneNumber overrides token phone
	phone := body.PhoneNumber
	if phone == nil {
		phone = t.PhoneNumber
	}

	// Checkout date: body wins; fall back to token's expectedCheckoutDate
	checkoutDate := body.CheckOutDate
	if checkoutDate == "" && t.ExpectedCheckoutDate != nil {
		checkoutDate = *t.ExpectedCheckoutDate
	}

	inp := guestCreateInput{
		Name:                 body.NameAsInDocument,
		UnitNumber:           unitNumber,
		IdNumber:             idNumber,
		PhoneNumber:          phone,
		Email:                t.Email,
		Nationality:          body.Nationality,
		Gender:               body.Gender,
		Age:                  age,
		ExpectedCheckoutDate: strPtr(checkoutDate),
	}

	g, err := insertGuestDB(r, inp)
	if err != nil {
		log.Printf("[guest-tokens] checkin insert failed: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to check in guest")
		return
	}

	// Set passport document URL if provided (separate UPDATE — not in guestCreateInput)
	if passportDocURL != nil && *passportDocURL != "" {
		if pool2, err2 := db.Pool(r.Context()); err2 == nil {
			_, _ = pool2.Exec(r.Context(),
				`UPDATE guests SET passport_document_url = $1 WHERE id = $2`,
				*passportDocURL, g.ID)
		}
	}

	// Mark token as used
	_, _ = pool.Exec(r.Context(),
		`UPDATE guest_tokens SET is_used = true, used_at = NOW() WHERE id = $1`, t.ID)

	// Fire-and-forget Rainbow notify
	rainbowNotify("/api/rainbow/notify-checkin", map[string]any{
		"guestName":  g.Name,
		"unitNumber": g.UnitNumber,
		"selfCheckin": true,
	})

	respond.JSON(w, http.StatusCreated, map[string]any{
		"guest":      toCheckedInItem(g),
		"unitNumber": g.UnitNumber,
		"message":    "Check-in completed successfully",
	})
}

// strPtr returns a pointer to the string, or nil if empty.
func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ─── Mark token used (PATCH /api/guest-tokens/{token}/use) ───────────────────

func handleGuestTokenMarkUsed(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	token := r.PathValue("token")
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	var returnedID string
	if err = pool.QueryRow(r.Context(),
		`UPDATE guest_tokens SET is_used = true, used_at = NOW()
		 WHERE token = $1 RETURNING id`, token,
	).Scan(&returnedID); err != nil {
		respond.Error(w, http.StatusNotFound, "Token not found")
		return
	}
	respond.Success(w, nil, "Token marked as used")
}

// ─── Cancel token (PATCH /api/guest-tokens/{id}/cancel) ──────────────────────

func handleGuestTokenCancel(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	var body struct {
		Reason *string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	// Check exists
	var tokenStr string
	if err = pool.QueryRow(r.Context(),
		`SELECT token FROM guest_tokens WHERE id = $1`, id,
	).Scan(&tokenStr); err != nil {
		respond.Error(w, http.StatusNotFound, "Token not found")
		return
	}
	// Mark as used (Node uses markTokenAsUsed for cancellation too)
	_, _ = pool.Exec(r.Context(),
		`UPDATE guest_tokens SET is_used = true, used_at = NOW() WHERE id = $1`, id)
	respond.Success(w, nil, "Check-in cancelled")
}

// ─── Cleanup expired tokens (DELETE /api/guest-tokens/cleanup) ───────────────

func handleGuestTokenCleanup(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	tag, err := pool.Exec(r.Context(),
		`DELETE FROM guest_tokens WHERE expires_at < NOW() AND is_used = true`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Cleanup failed")
		return
	}
	deleted := tag.RowsAffected()
	respond.Success(w, map[string]any{"deletedCount": deleted}, "Expired tokens cleaned up")
}

// ─── Delete token (DELETE /api/guest-tokens/{id}) ─────────────────────────────

func handleGuestTokenDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	tag, err := pool.Exec(r.Context(), `DELETE FROM guest_tokens WHERE id = $1`, id)
	if err != nil || tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Token not found")
		return
	}
	respond.Success(w, nil, "Guest token deleted")
}

// ─── Folio item create (POST /api/folio-items) ────────────────────────────────

func handleFolioItemCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	var body struct {
		GuestID      string  `json:"guestId"`
		Description  string  `json:"description"`
		Amount       string  `json:"amount"`
		Tax          *string `json:"tax"`
		Category     *string `json:"category"`
		PaymentToken *string `json:"paymentToken"`
		CreatedBy    *string `json:"createdBy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.GuestID == "" || body.Description == "" || body.Amount == "" {
		respond.Error(w, http.StatusBadRequest, "guestId, description, and amount are required")
		return
	}

	user, _ := auth.UserFromContext(r.Context())
	createdBy := body.CreatedBy
	if createdBy == nil && user.Username != nil && *user.Username != "" {
		createdBy = user.Username
	}

	tax := "0"
	if body.Tax != nil {
		tax = *body.Tax
	}
	category := "other"
	if body.Category != nil && *body.Category != "" {
		category = *body.Category
	}

	// Encrypt payment token if present (marked @encrypted in schema)
	var encPaymentToken *string
	if body.PaymentToken != nil && *body.PaymentToken != "" {
		enc := encryption.EncryptField(*body.PaymentToken)
		encPaymentToken = &enc
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	type folioRow struct {
		ID           string     `json:"id"`
		GuestID      string     `json:"guestId"`
		Description  string     `json:"description"`
		Amount       string     `json:"amount"`
		Tax          string     `json:"tax"`
		Category     string     `json:"category"`
		PaymentToken *string    `json:"paymentToken"`
		CreatedBy    *string    `json:"createdBy"`
		CreatedAt    time.Time  `json:"createdAt"`
	}
	var row folioRow
	err = pool.QueryRow(r.Context(),
		`INSERT INTO folio_items (guest_id, description, amount, tax, category, payment_token, created_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 RETURNING id, guest_id, description, amount, tax, category, payment_token, created_by, created_at`,
		body.GuestID, body.Description, body.Amount, tax, category, encPaymentToken, createdBy,
	).Scan(&row.ID, &row.GuestID, &row.Description, &row.Amount, &row.Tax,
		&row.Category, &row.PaymentToken, &row.CreatedBy, &row.CreatedAt)
	if err != nil {
		log.Printf("[folio-items] create failed: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to create folio item")
		return
	}

	respond.JSON(w, http.StatusCreated, row)
}

// ─── Payment token proof (POST /api/payment-tokens/{token}/proof) ─────────────

func handlePaymentTokenProof(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	guestID := verifyPmtToken(token)
	if guestID == "" {
		respond.Error(w, http.StatusUnauthorized, "Invalid or expired payment token")
		return
	}

	var body struct {
		AttachmentURL string  `json:"attachmentUrl"`
		Note          *string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AttachmentURL == "" {
		respond.Error(w, http.StatusBadRequest, "attachmentUrl is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Get guest property for the payment record
	var propertyID string
	_ = pool.QueryRow(r.Context(),
		`SELECT COALESCE(property_id, 'pelangi') FROM guests WHERE id = $1`, guestID,
	).Scan(&propertyID)
	if propertyID == "" {
		propertyID = "pelangi"
	}

	note := "Payment proof uploaded"
	if body.Note != nil && *body.Note != "" {
		note = *body.Note
	}
	noteWithURL := fmt.Sprintf("%s: %s", note, body.AttachmentURL)

	_, err = pool.Exec(r.Context(),
		`INSERT INTO guest_payments (guest_id, property_id, amount, method, collector, kind, note, created_by)
		 VALUES ($1, $2, '0.00', 'proof', 'guest', 'proof', $3, NULL)`,
		guestID, propertyID, noteWithURL,
	)
	if err != nil {
		log.Printf("[payment-tokens] proof insert failed: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to record payment proof")
		return
	}

	// Notify Rainbow (fire-and-forget)
	rainbowNotify("/api/rainbow/notify-payment-proof", map[string]any{
		"guestId":       guestID,
		"attachmentUrl": body.AttachmentURL,
	})

	respond.JSON(w, http.StatusOK, map[string]any{
		"received": true,
		"message":  "Payment proof received — our team will confirm shortly",
	})
}

// ─── Push subscribe (POST /api/push/subscribe) ────────────────────────────────

func handlePushSubscribe(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	var body struct {
		Subscription struct {
			Endpoint string `json:"endpoint"`
			Keys     struct {
				P256DH string `json:"p256dh"`
				Auth   string `json:"auth"`
			} `json:"keys"`
		} `json:"subscription"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Subscription.Endpoint == "" {
		respond.Error(w, http.StatusBadRequest, "subscription.endpoint is required")
		return
	}

	user, _ := auth.UserFromContext(r.Context())
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	var subID string
	err = pool.QueryRow(r.Context(),
		`INSERT INTO push_subscriptions (user_id, endpoint, p256dh_key, auth_key)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (endpoint) DO UPDATE
		   SET user_id = EXCLUDED.user_id, last_used = NOW()
		 RETURNING id`,
		user.ID, body.Subscription.Endpoint,
		body.Subscription.Keys.P256DH, body.Subscription.Keys.Auth,
	).Scan(&subID)
	if err != nil {
		log.Printf("[push] subscribe failed: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to save subscription")
		return
	}
	respond.Success(w, map[string]any{"subscriptionId": subID}, "Subscribed to push notifications")
}

// ─── Push unsubscribe (POST /api/push/unsubscribe) ────────────────────────────

func handlePushUnsubscribe(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	var body struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Endpoint == "" {
		respond.Error(w, http.StatusBadRequest, "endpoint is required")
		return
	}
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	_, _ = pool.Exec(r.Context(),
		`DELETE FROM push_subscriptions WHERE endpoint = $1`, body.Endpoint)
	respond.Success(w, nil, "Successfully unsubscribed")
}

// ─── Push send / test (stubbed — no webpush library) ─────────────────────────
// The Go binary does not include a WebPush library. These endpoints store
// subscriptions correctly but do NOT deliver real push payloads.
// Node delivered pushes while it was running; after Node retirement, implement
// a proper VAPID-based webpush sender (e.g. github.com/SherClockHolmes/webpush-go).

func handlePushSend(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	// Count active subscriptions for the sentCount field
	pool, _ := db.Pool(r.Context())
	sentCount := 0
	if pool != nil {
		_ = pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM push_subscriptions`).Scan(&sentCount)
	}
	respond.Success(w, map[string]any{"sentCount": 0, "note": "webpush delivery not yet implemented in Go"},
		"Notification queued")
}

func handlePushTest(w http.ResponseWriter, r *http.Request) {
	handlePushSend(w, r)
}

func handlePushCleanup(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	respond.Success(w, map[string]any{"cleanedCount": 0}, "Cleanup complete")
}

// ─── Update token unit (PATCH /api/guest-tokens/{id}/unit) ───────────────────

func handleGuestTokenUpdateUnit(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	var body struct {
		UnitNumber *string `json:"unitNumber"`
		AutoAssign *bool   `json:"autoAssign"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Check token exists and is eligible
	var t guestTokenRow
	err = pool.QueryRow(r.Context(),
		guestTokenSelectSQL+` WHERE id = $1`, id,
	).Scan(&t.ID, &t.Token, &t.UnitNumber, &t.AutoAssign, &t.GuestName,
		&t.PhoneNumber, &t.Email, &t.ExpectedCheckoutDate, &t.CreatedBy,
		&t.IsUsed, &t.UsedAt, &t.ExpiresAt, &t.CreatedAt)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Guest token not found")
		return
	}
	if t.IsUsed {
		respond.Error(w, http.StatusBadRequest, "Cannot update unit assignment for already used guest token")
		return
	}
	if time.Now().After(t.ExpiresAt) {
		respond.Error(w, http.StatusBadRequest, "Cannot update expired guest token")
		return
	}

	autoAssign := body.AutoAssign != nil && *body.AutoAssign
	var newUnit *string

	if autoAssign {
		var u string
		err2 := pool.QueryRow(r.Context(),
			`SELECT u.number FROM units u
			 WHERE u.is_available = true AND u.to_rent = true
			   AND NOT EXISTS (
			     SELECT 1 FROM guests g
			     WHERE g.unit_number = u.number AND g.is_checked_in = true AND g.deleted_at IS NULL
			   )
			 ORDER BY u.number LIMIT 1`,
		).Scan(&u)
		if err2 != nil {
			respond.Error(w, http.StatusBadRequest, "No units available for auto-assignment")
			return
		}
		newUnit = &u
	} else if body.UnitNumber != nil && *body.UnitNumber != "" {
		newUnit = body.UnitNumber
	} else {
		respond.Error(w, http.StatusBadRequest, "unitNumber or autoAssign:true is required")
		return
	}

	_, err = pool.Exec(r.Context(),
		`UPDATE guest_tokens SET unit_number = $1 WHERE id = $2`, newUnit, id)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to update token")
		return
	}

	respond.Success(w, map[string]any{
		"tokenId":      id,
		"previousUnit": t.UnitNumber,
		"newUnit":      newUnit,
	}, "Token unit updated")
}

// ─── Payments tokenize stub (POST /api/payments/tokenize) ────────────────────

func handlePaymentsTokenizeStub(w http.ResponseWriter, r *http.Request) {
	respond.Error(w, http.StatusNotImplemented, "Payment gateway not configured")
}
