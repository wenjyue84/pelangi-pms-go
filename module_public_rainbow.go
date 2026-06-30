package main

// Ports public booking and Rainbow AI proxy endpoints.
//
//   GET  /api/public/availability                      — check available beds (no auth)
//   POST /api/public/booking                           — create pending reservation (no auth)
//   GET  /api/rainbow-status                           — proxies RAINBOW_URL/health (no auth)
//   POST /api/rainbow-proxy/chat/{profileId}/message   — proxies to Rainbow AI chat
//   GET  /api/rainbow-proxy/conversations/{phone}      — proxies to Rainbow AI conversations

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Public — no auth, no CSRF
		mux.HandleFunc("GET /api/public/availability", handlePublicAvailability)
		mux.HandleFunc("POST /api/public/booking", handlePublicBooking)

		// Rainbow status proxy — no auth (mirrors Node: no auth middleware in rainbow-status.ts)
		mux.HandleFunc("GET /api/rainbow-status", handleRainbowStatus)

		// Rainbow proxy — no auth (mirrors Node: no auth middleware in rainbow-proxy.ts)
		mux.HandleFunc("POST /api/rainbow-proxy/chat/{profileId}/message", handleRainbowProxyChatMessage)
		mux.HandleFunc("GET /api/rainbow-proxy/conversations/{phone}", handleRainbowProxyConversations)
	})
}

// ─── helpers ─────────────────────────────────────────────────────────────────

// parseDate parses a YYYY-MM-DD string as UTC midnight.
func parseDate(s string) (time.Time, bool) {
	t, err := time.ParseInLocation("2006-01-02", s, time.UTC)
	return t, err == nil
}

// nightsBetween returns the number of nights between two dates (ceil of hours/24).
func nightsBetween(checkIn, checkOut time.Time) int {
	diff := checkOut.Sub(checkIn)
	h := int(diff.Hours())
	nights := h / 24
	if h%24 > 0 {
		nights++
	}
	return nights
}

// stripNonDigits removes every non-digit character from s.
func stripNonDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// availableBedCount counts units that have no conflicting reservation in [checkIn, checkOut).
func availableBedCount(ctx context.Context, checkIn, checkOut time.Time) (int, error) {
	pool, err := db.Pool(ctx)
	if err != nil {
		return 0, err
	}
	// Mirrors Node getAvailableBedCount: units that are active and have zero
	// reservations overlapping the requested window (standard overlap test:
	// check_in_date < $checkOut AND check_out_date > $checkIn).
	checkInStr := checkIn.Format("2006-01-02")
	checkOutStr := checkOut.Format("2006-01-02")
	var count int
	err = pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM units
		WHERE is_active = true
		  AND id NOT IN (
		        SELECT unit_id FROM reservations
		        WHERE check_in_date < $2
		          AND check_out_date > $1
		          AND status != 'cancelled'
		      )`,
		checkInStr, checkOutStr,
	).Scan(&count)
	return count, err
}

// pricePerNight fetches the setting 'pricePerNight', defaulting to 35.
func pricePerNight(ctx context.Context) (float64, error) {
	pool, err := db.Pool(ctx)
	if err != nil {
		return 35, nil // fall back silently
	}
	var val string
	if err := pool.QueryRow(ctx,
		`SELECT value FROM app_settings WHERE key = 'pricePerNight' LIMIT 1`,
	).Scan(&val); err != nil {
		return 35, nil // key not found → default
	}
	var price float64
	if _, err := fmt.Sscanf(val, "%f", &price); err != nil || price <= 0 {
		return 35, nil
	}
	return price, nil
}

// generateConfirmationNumber returns a PLG-YYYYMMDD-NNN style number.
func generateConfirmationNumber(ctx context.Context) (string, error) {
	pool, err := db.Pool(ctx)
	if err != nil {
		return "", err
	}
	dateStr := time.Now().UTC().Format("20060102")
	prefix := "PLG-" + dateStr + "-%"
	var cnt int
	_ = pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM reservations WHERE confirmation_number LIKE $1`, prefix,
	).Scan(&cnt)
	return fmt.Sprintf("PLG-%s-%03d", dateStr, cnt+1), nil
}

// rainbowFetch performs a synchronous GET or POST to Rainbow AI with the given
// timeout and returns (statusCode, body, error).  Used by proxy handlers.
func rainbowFetch(ctx context.Context, method, path string, body io.Reader, contentType string) (int, []byte, error) {
	rainbowURL := os.Getenv("RAINBOW_URL")
	if rainbowURL == "" {
		return 0, nil, fmt.Errorf("RAINBOW_URL not set")
	}
	req, err := http.NewRequestWithContext(ctx, method, rainbowURL+path, body)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// ─── GET /api/public/availability ────────────────────────────────────────────

func handlePublicAvailability(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	checkInStr := q.Get("checkIn")
	checkOutStr := q.Get("checkOut")

	if checkInStr == "" || checkOutStr == "" {
		respond.Error(w, http.StatusBadRequest, "checkIn and checkOut are required")
		return
	}

	checkIn, ok1 := parseDate(checkInStr)
	checkOut, ok2 := parseDate(checkOutStr)
	if !ok1 || !ok2 {
		respond.Error(w, http.StatusBadRequest, "Invalid date format — use YYYY-MM-DD")
		return
	}
	if !checkOut.After(checkIn) {
		respond.Error(w, http.StatusBadRequest, "Check-out must be after check-in")
		return
	}

	today := time.Now().UTC().Truncate(24 * time.Hour)
	if checkIn.Before(today) {
		respond.Error(w, http.StatusBadRequest, "Check-in date cannot be in the past")
		return
	}

	guestsCount := 1
	if s := q.Get("guests"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			guestsCount = n
		}
	}

	nights := nightsBetween(checkIn, checkOut)

	avail, err := availableBedCount(r.Context(), checkIn, checkOut)
	if err != nil {
		log.Printf("[public/availability] bed count: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to check availability")
		return
	}

	price, _ := pricePerNight(r.Context())

	respond.Success(w, map[string]any{
		"available":      avail >= guestsCount,
		"availableCount": avail,
		"nights":         nights,
		"pricePerNight":  price,
		"totalPrice":     price * float64(nights) * float64(guestsCount),
		"currency":       "MYR",
	}, "")
}

// ─── POST /api/public/booking ─────────────────────────────────────────────────

func handlePublicBooking(w http.ResponseWriter, r *http.Request) {
	// Decode body
	var body struct {
		GuestName       string  `json:"guestName"`
		GuestEmail      string  `json:"guestEmail"`
		GuestPhone      string  `json:"guestPhone"`
		GuestNationality string `json:"guestNationality"`
		NumberOfGuests  int     `json:"numberOfGuests"`
		CheckInDate     string  `json:"checkInDate"`
		CheckOutDate    string  `json:"checkOutDate"`
		SpecialRequests *string `json:"specialRequests"`
		Website         string  `json:"website"` // honeypot
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	// Honeypot — silently reject bots that fill the hidden field
	if body.Website != "" {
		respond.Error(w, http.StatusBadRequest, "Invalid request")
		return
	}

	// Basic field validation
	if len(body.GuestName) < 2 || len(body.GuestName) > 100 {
		respond.Error(w, http.StatusBadRequest, "guestName must be 2–100 characters")
		return
	}
	if body.GuestEmail == "" || !strings.Contains(body.GuestEmail, "@") {
		respond.Error(w, http.StatusBadRequest, "Valid guestEmail is required")
		return
	}
	if len(body.GuestPhone) < 7 || len(body.GuestPhone) > 20 {
		respond.Error(w, http.StatusBadRequest, "guestPhone must be 7–20 characters")
		return
	}
	if len(body.GuestNationality) < 2 || len(body.GuestNationality) > 50 {
		respond.Error(w, http.StatusBadRequest, "guestNationality must be 2–50 characters")
		return
	}
	if body.NumberOfGuests < 1 {
		body.NumberOfGuests = 1
	}
	if body.NumberOfGuests > 10 {
		respond.Error(w, http.StatusBadRequest, "Maximum 10 guests per booking")
		return
	}

	// Date validation
	checkIn, ok1 := parseDate(body.CheckInDate)
	checkOut, ok2 := parseDate(body.CheckOutDate)
	if !ok1 || !ok2 {
		respond.Error(w, http.StatusBadRequest, "Use YYYY-MM-DD format for dates")
		return
	}
	if !checkOut.After(checkIn) {
		respond.Error(w, http.StatusBadRequest, "Check-out must be after check-in")
		return
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	if checkIn.Before(today) {
		respond.Error(w, http.StatusBadRequest, "Check-in date cannot be in the past")
		return
	}
	nights := nightsBetween(checkIn, checkOut)
	if nights > 30 {
		respond.Error(w, http.StatusBadRequest, "Maximum stay is 30 nights")
		return
	}
	maxFuture := today.AddDate(0, 0, 365)
	if checkIn.After(maxFuture) {
		respond.Error(w, http.StatusBadRequest, "Check-in date cannot be more than 365 days in the future")
		return
	}

	// Availability check
	avail, err := availableBedCount(r.Context(), checkIn, checkOut)
	if err != nil {
		log.Printf("[public/booking] bed count: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to check availability")
		return
	}
	if avail < body.NumberOfGuests {
		respond.Error(w, http.StatusConflict,
			fmt.Sprintf("Only %d bed(s) available for the selected dates", avail))
		return
	}

	// Generate confirmation number + price
	confirmationNumber, err := generateConfirmationNumber(r.Context())
	if err != nil {
		log.Printf("[public/booking] confirmation number: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to generate confirmation number")
		return
	}
	price, _ := pricePerNight(r.Context())
	totalAmount := fmt.Sprintf("%.2f", price*float64(nights)*float64(body.NumberOfGuests))

	// Create reservation
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	_, err = pool.Exec(r.Context(), `
		INSERT INTO reservations
		  (confirmation_number, guest_name, guest_phone, guest_email, guest_nationality,
		   number_of_guests, check_in_date, check_out_date, number_of_nights,
		   total_amount, status, source, special_requests, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		confirmationNumber,
		body.GuestName,
		body.GuestPhone,
		body.GuestEmail,
		body.GuestNationality,
		body.NumberOfGuests,
		body.CheckInDate,
		body.CheckOutDate,
		nights,
		totalAmount,
		"pending",
		"online",
		body.SpecialRequests,
		nil, // createdBy
	)
	if err != nil {
		log.Printf("[public/booking] insert reservation: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to create booking")
		return
	}

	// Generate self-check-in token (non-blocking — best-effort, same as Node)
	var checkInLink *string
	go func() {
		port := os.Getenv("PORT")
		if port == "" {
			port = "5000"
		}
		tokenPayload, _ := json.Marshal(map[string]string{
			"guestName":            body.GuestName,
			"phoneNumber":          body.GuestPhone,
			"expectedCheckoutDate": body.CheckOutDate,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			fmt.Sprintf("http://127.0.0.1:%s/api/guest-tokens/internal", port),
			bytes.NewReader(tokenPayload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			log.Printf("[public/booking] token gen failed (non-blocking): %v", err)
			return
		}
		defer resp.Body.Close()
		// We intentionally discard the link here — the Rainbow notification below
		// is also fire-and-forget so we cannot pass checkInLink into it anyway.
		// TODO: if token gen is needed synchronously, port POST /api/guest-tokens/internal.
	}()

	// Rainbow AI notification (fire-and-forget)
	rainbowNotify("/api/rainbow/notify-booking", map[string]any{
		"guestName":          body.GuestName,
		"phoneNumber":        body.GuestPhone,
		"confirmationNumber": confirmationNumber,
		"checkInDate":        body.CheckInDate,
		"checkOutDate":       body.CheckOutDate,
		"numberOfGuests":     body.NumberOfGuests,
		"totalAmount":        totalAmount,
		"checkInLink":        checkInLink, // nil — non-blocking token gen above
	})

	// TODO: SendGrid email confirmation (not ported — requires sendgrid client setup)
	// See server/routes/public-booking.ts buildEmailHtml for template.

	respond.Success(w, map[string]any{
		"confirmationNumber": confirmationNumber,
		"checkInDate":        body.CheckInDate,
		"checkOutDate":       body.CheckOutDate,
		"numberOfGuests":     body.NumberOfGuests,
		"nights":             nights,
		"totalAmount":        totalAmount,
		"currency":           "MYR",
		"checkInLink":        checkInLink,
		"status":             "pending",
	}, "Booking confirmed! Check your email for details.")
}

// ─── GET /api/rainbow-status ──────────────────────────────────────────────────

// handleRainbowStatus proxies to RAINBOW_URL/health (2-second timeout).
// Returns { available, whatsapp, uptime, circuit } or { available: false, circuit: "unknown" }.
// `circuit` is always "unknown" — Go gateway does not maintain a circuit breaker state.
func handleRainbowStatus(w http.ResponseWriter, r *http.Request) {
	rainbowURL := os.Getenv("RAINBOW_URL")
	if rainbowURL == "" {
		respond.JSON(w, http.StatusOK, map[string]any{"available": false, "circuit": "unknown"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rainbowURL+"/health", nil)
	if err != nil {
		respond.JSON(w, http.StatusOK, map[string]any{"available": false, "circuit": "unknown"})
		return
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		respond.JSON(w, http.StatusOK, map[string]any{"available": false, "circuit": "unknown"})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respond.JSON(w, http.StatusOK, map[string]any{"available": false, "circuit": "unknown"})
		return
	}

	var data map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		respond.JSON(w, http.StatusOK, map[string]any{"available": false, "circuit": "unknown"})
		return
	}

	result := map[string]any{
		"available": true,
		"circuit":   "unknown", // no circuit breaker in Go gateway
	}
	if wa, ok := data["whatsapp"]; ok {
		result["whatsapp"] = wa
	} else {
		result["whatsapp"] = "unknown"
	}
	if uptime, ok := data["uptime"]; ok {
		result["uptime"] = uptime
	}
	respond.JSON(w, http.StatusOK, result)
}

// ─── POST /api/rainbow-proxy/chat/{profileId}/message ────────────────────────

// handleRainbowProxyChatMessage mirrors rainbow-proxy.ts POST /chat/:profileId/message.
// Only allows profileId prefixed with "pms-".
// Forwards JSON body to Rainbow AI and relays the response status + body.
func handleRainbowProxyChatMessage(w http.ResponseWriter, r *http.Request) {
	profileID := r.PathValue("profileId")
	if !strings.HasPrefix(profileID, "pms-") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"Access denied for this profile"}`))
		return
	}

	rainbowURL := os.Getenv("RAINBOW_URL")
	if rainbowURL == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Rainbow AI offline or timed out"}`))
		return
	}

	// Read + forward body
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Failed to read request body"}`))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	upstream, err := http.NewRequestWithContext(ctx,
		http.MethodPost,
		fmt.Sprintf("%s/api/chat/%s/message", rainbowURL, profileID),
		bytes.NewReader(bodyBytes))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Rainbow AI offline or timed out"}`))
		return
	}
	upstream.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(upstream)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Rainbow AI offline or timed out"}`))
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

// ─── GET /api/rainbow-proxy/conversations/{phone} ────────────────────────────

// handleRainbowProxyConversations mirrors rainbow-proxy.ts GET /conversations/:phone.
// Strips non-digit characters from phone, then proxies to Rainbow AI.
// Returns { messages: [] } on 404 (no conversations — not an error).
func handleRainbowProxyConversations(w http.ResponseWriter, r *http.Request) {
	phone := r.PathValue("phone")
	cleanPhone := stripNonDigits(phone)
	if cleanPhone == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Invalid phone number"}`))
		return
	}

	rainbowURL := os.Getenv("RAINBOW_URL")
	if rainbowURL == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Rainbow AI offline"}`))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	upstream, err := http.NewRequestWithContext(ctx,
		http.MethodGet,
		fmt.Sprintf("%s/api/rainbow/conversations/%s", rainbowURL, cleanPhone),
		nil)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Rainbow AI offline"}`))
		return
	}

	resp, err := http.DefaultClient.Do(upstream)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Rainbow AI offline"}`))
		return
	}
	defer resp.Body.Close()

	// 404 from Rainbow → no conversations for this phone, not an error
	if resp.StatusCode == http.StatusNotFound {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"messages":[]}`))
		return
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"Rainbow AI returned an error"}`))
		return
	}

	respBody, _ := io.ReadAll(resp.Body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBody)
}
