package main

// Ports POST /api/webhooks/ota/{provider}
//
// OTA webhook ingestion for Booking.com and Agoda. Receives new bookings,
// modifications, and cancellations. CSRF-exempt (external callers).
// No auth guard — HMAC signature verification skipped for now (TODO).
//
// Routes by event_type:
//   new_booking / new_reservation         → create reservation (201)
//   booking_modified / reservation_modified → update reservation (200)
//   booking_cancelled / reservation_cancelled → cancel reservation (200)
//   anything else                           → 200 acknowledged

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

var otaDateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
var otaProviderSet = map[string]bool{"booking_com": true, "agoda": true}

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("POST /api/webhooks/ota/{provider}", handleOtaWebhook)
	})
}

// ─── Parsed data types ────────────────────────────────────────────────────────

type otaNewBookingResult struct {
	externalID      string
	guestName       string
	guestEmail      *string
	guestPhone      *string
	numberOfGuests  int
	checkInDate     string
	checkOutDate    string
	numberOfNights  int
	totalAmount     *string
	source          string
	specialRequests *string
}

type otaModResult struct {
	externalID     string
	checkOutDate   *string
	numberOfGuests *int
	totalAmount    *string
	numberOfNights *int
}

type otaCancelResult struct {
	externalID   string
	cancelReason *string
	cancelledAt  time.Time
}

// ─── Main handler ─────────────────────────────────────────────────────────────

// handleOtaWebhook ports POST /api/webhooks/ota/:provider.
// CSRF-exempt; no auth (external OTA caller).
func handleOtaWebhook(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	if !otaProviderSet[provider] {
		respond.Error(w, http.StatusBadRequest, fmt.Sprintf(
			"Unsupported OTA provider: %s. Supported: booking_com, agoda", provider))
		return
	}

	rawBody, err := io.ReadAll(r.Body)
	if err != nil || len(rawBody) == 0 {
		respond.Error(w, http.StatusBadRequest, "Request body is required")
		return
	}

	var body map[string]any
	if err := json.Unmarshal(rawBody, &body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Insert webhook log with status='received'.
	var webhookLogID string
	if scanErr := pool.QueryRow(r.Context(),
		`INSERT INTO webhook_logs (provider, status, request_body)
		 VALUES ($1, 'received', $2) RETURNING id`,
		provider, string(rawBody),
	).Scan(&webhookLogID); scanErr != nil {
		log.Printf("[ota-webhook] webhook_log insert failed: %v", scanErr)
		// Non-fatal — proceed without a log ID.
	}

	// updateLog updates the webhook_log row; errors are non-fatal.
	updateLog := func(status string, code int, msg string) {
		if webhookLogID == "" {
			return
		}
		if _, uerr := pool.Exec(r.Context(),
			`UPDATE webhook_logs SET status=$1, response_code=$2, response_body=$3 WHERE id=$4`,
			status, code, msg, webhookLogID,
		); uerr != nil {
			log.Printf("[ota-webhook] webhook_log update failed (%s): %v", webhookLogID, uerr)
		}
	}

	// Determine event type (Booking.com uses "event", Agoda uses "event_type").
	eventType := otaStr(body, "event")
	if eventType == "" {
		eventType = otaStr(body, "event_type")
	}
	if eventType == "" {
		eventType = "unknown"
	}

	isNew := eventType == "new_booking" || eventType == "new_reservation"
	isMod := eventType == "booking_modified" || eventType == "reservation_modified"
	isCancel := eventType == "booking_cancelled" || eventType == "reservation_cancelled"

	// ── Modification ──────────────────────────────────────────────────────────
	if isMod {
		var mod otaModResult
		var parseMsg string
		if provider == "booking_com" {
			mod, parseMsg = otaParseBookingComMod(body)
		} else {
			mod, parseMsg = otaParseAgodaMod(body)
		}
		if parseMsg != "" {
			updateLog("failed", http.StatusBadRequest, parseMsg)
			respond.Error(w, http.StatusBadRequest, parseMsg)
			return
		}

		var exID, exCheckOut string
		var exNumGuests, exNumNights int
		var exTotalAmount *string
		if scanErr := pool.QueryRow(r.Context(),
			`SELECT id, check_out_date::text, number_of_guests, total_amount, number_of_nights
			 FROM reservations WHERE external_id=$1 AND deleted_at IS NULL LIMIT 1`,
			mod.externalID,
		).Scan(&exID, &exCheckOut, &exNumGuests, &exTotalAmount, &exNumNights); scanErr != nil {
			updateLog("failed", http.StatusNotFound, "not found")
			respond.Error(w, http.StatusNotFound,
				fmt.Sprintf("No reservation found with externalId: %s", mod.externalID))
			return
		}

		// Build dynamic UPDATE — only fields that actually changed.
		var sets []string
		var args []any
		idx := 1
		changes := map[string]any{}

		if mod.checkOutDate != nil && *mod.checkOutDate != exCheckOut {
			sets = append(sets, fmt.Sprintf("check_out_date=$%d", idx))
			args = append(args, *mod.checkOutDate)
			changes["checkOutDate"] = *mod.checkOutDate
			idx++
		}
		if mod.numberOfGuests != nil && *mod.numberOfGuests != exNumGuests {
			sets = append(sets, fmt.Sprintf("number_of_guests=$%d", idx))
			args = append(args, *mod.numberOfGuests)
			changes["numberOfGuests"] = *mod.numberOfGuests
			idx++
		}
		if mod.totalAmount != nil {
			exTA := ""
			if exTotalAmount != nil {
				exTA = *exTotalAmount
			}
			if *mod.totalAmount != exTA {
				sets = append(sets, fmt.Sprintf("total_amount=$%d", idx))
				args = append(args, *mod.totalAmount)
				changes["totalAmount"] = *mod.totalAmount
				idx++
			}
		}
		if mod.numberOfNights != nil && *mod.numberOfNights != exNumNights {
			sets = append(sets, fmt.Sprintf("number_of_nights=$%d", idx))
			args = append(args, *mod.numberOfNights)
			changes["numberOfNights"] = *mod.numberOfNights
			idx++
		}

		if len(sets) == 0 {
			updateLog("success", http.StatusOK, "no changes")
			respond.Success(w,
				map[string]any{"reservationId": exID, "changes": 0},
				"No changes to apply")
			return
		}

		sets = append(sets, "updated_at=NOW()")
		args = append(args, exID)
		sqlStr := fmt.Sprintf("UPDATE reservations SET %s WHERE id=$%d",
			strings.Join(sets, ", "), idx)
		if _, execErr := pool.Exec(r.Context(), sqlStr, args...); execErr != nil {
			log.Printf("[ota-webhook] mod reservation %s: %v", exID, execErr)
			updateLog("failed", http.StatusInternalServerError, execErr.Error())
			respond.Error(w, http.StatusInternalServerError, "Failed to modify reservation from webhook")
			return
		}

		// Audit log — fire-and-forget.
		changesJSON, _ := json.Marshal(map[string]any{
			"provider": provider, "externalId": mod.externalID, "changes": changes,
		})
		_, _ = pool.Exec(r.Context(),
			`INSERT INTO audit_logs (action, resource_type, resource_id, changes, ip_address)
			 VALUES ('OTA_MODIFY_RESERVATION', 'reservations', $1, $2, 'webhook')`,
			exID, changesJSON)

		updateLog("success", http.StatusOK, "modified")
		respond.Success(w, map[string]any{
			"reservationId": exID,
			"externalId":    mod.externalID,
			"changes":       changes,
		}, "Reservation modified")
		return
	}

	// ── Cancellation ──────────────────────────────────────────────────────────
	if isCancel {
		cancel, parseMsg := otaParseCancel(provider, body)
		if parseMsg != "" {
			updateLog("failed", http.StatusBadRequest, parseMsg)
			respond.Error(w, http.StatusBadRequest, parseMsg)
			return
		}

		var exID, exStatus string
		if scanErr := pool.QueryRow(r.Context(),
			`SELECT id, status FROM reservations WHERE external_id=$1 AND deleted_at IS NULL LIMIT 1`,
			cancel.externalID,
		).Scan(&exID, &exStatus); scanErr != nil {
			updateLog("failed", http.StatusNotFound, "not found")
			respond.Error(w, http.StatusNotFound,
				fmt.Sprintf("No reservation found with externalId: %s", cancel.externalID))
			return
		}

		if exStatus == "cancelled" {
			updateLog("success", http.StatusOK, "already cancelled")
			respond.Success(w,
				map[string]any{"reservationId": exID, "alreadyCancelled": true},
				"Reservation already cancelled")
			return
		}

		if _, execErr := pool.Exec(r.Context(),
			`UPDATE reservations SET status='cancelled', cancelled_at=$1, cancel_reason=$2, updated_at=NOW()
			 WHERE id=$3`,
			cancel.cancelledAt, cancel.cancelReason, exID,
		); execErr != nil {
			log.Printf("[ota-webhook] cancel reservation %s: %v", exID, execErr)
			updateLog("failed", http.StatusInternalServerError, execErr.Error())
			respond.Error(w, http.StatusInternalServerError, "Failed to cancel reservation from webhook")
			return
		}

		// Audit log — fire-and-forget.
		cancelJSON, _ := json.Marshal(map[string]any{
			"provider": provider, "externalId": cancel.externalID, "newStatus": "cancelled",
		})
		_, _ = pool.Exec(r.Context(),
			`INSERT INTO audit_logs (action, resource_type, resource_id, changes, ip_address)
			 VALUES ('OTA_CANCEL_RESERVATION', 'reservations', $1, $2, 'webhook')`,
			exID, cancelJSON)

		updateLog("success", http.StatusOK, "cancelled")
		respond.Success(w, map[string]any{
			"reservationId": exID,
			"externalId":    cancel.externalID,
			"status":        "cancelled",
		}, "Reservation cancelled")
		return
	}

	// ── Non-booking events: acknowledge and return ─────────────────────────────
	if !isNew {
		updateLog("success", http.StatusOK, "acknowledged")
		respond.Success(w,
			map[string]any{"eventType": eventType, "status": "acknowledged"},
			"Event acknowledged")
		return
	}

	// ── New booking ───────────────────────────────────────────────────────────
	var parsed otaNewBookingResult
	var parseMsg string
	if provider == "booking_com" {
		parsed, parseMsg = otaParseBookingComNew(body)
	} else {
		parsed, parseMsg = otaParseAgodaNew(body)
	}
	if parseMsg != "" {
		updateLog("failed", http.StatusBadRequest, parseMsg)
		respond.Error(w, http.StatusBadRequest, parseMsg)
		return
	}

	// Idempotency check: reject if reservation already exists.
	var dupID string
	_ = pool.QueryRow(r.Context(),
		`SELECT id FROM reservations WHERE external_id=$1 AND deleted_at IS NULL LIMIT 1`,
		parsed.externalID).Scan(&dupID)
	if dupID != "" {
		updateLog("success", http.StatusConflict, "duplicate")
		respond.Error(w, http.StatusConflict,
			fmt.Sprintf("Reservation with externalId %s already exists", parsed.externalID))
		return
	}

	// Generate confirmation number PLG-YYYYMMDD-NNN.
	today := time.Now().Format("20060102")
	prefix := "PLG-" + today + "-"
	var maxSeq int
	_ = pool.QueryRow(r.Context(),
		`SELECT COALESCE(MAX(
			CASE WHEN confirmation_number ~ '^PLG-[0-9]{8}-[0-9]+$'
			     THEN CAST(SPLIT_PART(confirmation_number, '-', 3) AS INTEGER)
			     ELSE 0
			END
		), 0)
		FROM reservations
		WHERE confirmation_number LIKE $1`,
		prefix+"%",
	).Scan(&maxSeq)
	confirmationNumber := fmt.Sprintf("%s%03d", prefix, maxSeq+1)

	internalNotes := fmt.Sprintf("OTA booking via %s (ref: %s)", provider, parsed.externalID)

	var reservationID string
	if insertErr := pool.QueryRow(r.Context(),
		`INSERT INTO reservations (
			confirmation_number, guest_name, guest_phone, guest_email,
			number_of_guests, check_in_date, check_out_date, number_of_nights,
			total_amount, source, status, external_id,
			special_requests, internal_notes, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'confirmed',$11,$12,$13,NULL)
		RETURNING id`,
		confirmationNumber,
		parsed.guestName,
		parsed.guestPhone,
		parsed.guestEmail,
		parsed.numberOfGuests,
		parsed.checkInDate,
		parsed.checkOutDate,
		parsed.numberOfNights,
		parsed.totalAmount,
		parsed.source,
		parsed.externalID,
		parsed.specialRequests,
		internalNotes,
	).Scan(&reservationID); insertErr != nil {
		log.Printf("[ota-webhook] create reservation: %v", insertErr)
		updateLog("failed", http.StatusInternalServerError, insertErr.Error())
		respond.Error(w, http.StatusInternalServerError, "Failed to create reservation from webhook")
		return
	}

	updateLog("success", http.StatusCreated, "created")

	// Notify Rainbow AI — fire-and-forget.
	rainbowNotify("/api/events/new-booking", map[string]any{
		"provider":  provider,
		"guestName": parsed.guestName,
		"checkIn":   parsed.checkInDate,
		"checkOut":  parsed.checkOutDate,
	})

	respond.Created(w, map[string]any{
		"reservationId":      reservationID,
		"confirmationNumber": confirmationNumber,
		"externalId":         parsed.externalID,
	})
}

// ─── Provider-specific payload parsers ───────────────────────────────────────

// otaParseBookingComNew parses a Booking.com new_booking payload.
// Shape: { reservation_id, guest:{name,email?,phone?}, stay:{checkin,checkout,nights?,guests?},
//           price?:{total?}, special_requests? }
func otaParseBookingComNew(body map[string]any) (otaNewBookingResult, string) {
	reservationID := otaStr(body, "reservation_id")
	if reservationID == "" {
		return otaNewBookingResult{}, "Missing or invalid reservation_id"
	}

	guest, _ := body["guest"].(map[string]any)
	if guest == nil {
		return otaNewBookingResult{}, "Missing or invalid guest.name"
	}
	guestName := strings.TrimSpace(otaStr(guest, "name"))
	if guestName == "" {
		return otaNewBookingResult{}, "Missing or invalid guest.name"
	}

	stay, _ := body["stay"].(map[string]any)
	if stay == nil {
		return otaNewBookingResult{}, "Missing stay.checkin or stay.checkout"
	}
	checkin := otaAnyStr(stay["checkin"])
	checkout := otaAnyStr(stay["checkout"])
	if checkin == "" || checkout == "" {
		return otaNewBookingResult{}, "Missing stay.checkin or stay.checkout"
	}
	if !otaDateRe.MatchString(checkin) || !otaDateRe.MatchString(checkout) {
		return otaNewBookingResult{}, "Invalid date format — expected YYYY-MM-DD"
	}

	nights := otaDaysBetween(checkin, checkout)
	if n, ok := stay["nights"]; ok && n != nil {
		if ni, err := otaToInt(n); err == nil && ni > 0 {
			nights = ni
		}
	}

	numGuests := 1
	if g, ok := stay["guests"]; ok && g != nil {
		if n, err := otaToInt(g); err == nil && n > 1 {
			numGuests = n
		}
	}

	var totalAmount *string
	if price, _ := body["price"].(map[string]any); price != nil {
		if t := price["total"]; t != nil {
			s := fmt.Sprintf("%v", t)
			totalAmount = &s
		}
	}

	return otaNewBookingResult{
		externalID:      reservationID,
		guestName:       guestName,
		guestEmail:      otaNullableStr(guest, "email"),
		guestPhone:      otaNullableStr(guest, "phone"),
		numberOfGuests:  otaIntMax(1, numGuests),
		checkInDate:     checkin,
		checkOutDate:    checkout,
		numberOfNights:  otaIntMax(1, nights),
		totalAmount:     totalAmount,
		source:          "booking_com",
		specialRequests: otaNullableStr(body, "special_requests"),
	}, ""
}

// otaParseAgodaNew parses an Agoda new_reservation payload.
// Shape: { booking_id, guest_name, guest_email?, guest_phone?,
//           check_in, check_out, num_guests?, total_price?, remarks? }
func otaParseAgodaNew(body map[string]any) (otaNewBookingResult, string) {
	bookingID := otaStr(body, "booking_id")
	if bookingID == "" {
		return otaNewBookingResult{}, "Missing or invalid booking_id"
	}

	guestName := strings.TrimSpace(otaStr(body, "guest_name"))
	if guestName == "" {
		return otaNewBookingResult{}, "Missing or invalid guest_name"
	}

	checkin := otaAnyStr(body["check_in"])
	checkout := otaAnyStr(body["check_out"])
	if !otaDateRe.MatchString(checkin) || !otaDateRe.MatchString(checkout) {
		return otaNewBookingResult{}, "Invalid or missing check_in/check_out dates — expected YYYY-MM-DD"
	}

	nights := otaDaysBetween(checkin, checkout)
	numGuests := 1
	if n, ok := body["num_guests"]; ok && n != nil {
		if ni, err := otaToInt(n); err == nil && ni > 1 {
			numGuests = ni
		}
	}

	var totalAmount *string
	if tp := body["total_price"]; tp != nil {
		s := fmt.Sprintf("%v", tp)
		totalAmount = &s
	}

	return otaNewBookingResult{
		externalID:      bookingID,
		guestName:       guestName,
		guestEmail:      otaNullableStr(body, "guest_email"),
		guestPhone:      otaNullableStr(body, "guest_phone"),
		numberOfGuests:  otaIntMax(1, numGuests),
		checkInDate:     checkin,
		checkOutDate:    checkout,
		numberOfNights:  otaIntMax(1, nights),
		totalAmount:     totalAmount,
		source:          "agoda",
		specialRequests: otaNullableStr(body, "remarks"),
	}, ""
}

// otaParseBookingComMod parses a Booking.com booking_modified payload.
// Shape: { reservation_id, updated:{ checkout?, checkin?, guests?, price? } }
func otaParseBookingComMod(body map[string]any) (otaModResult, string) {
	reservationID := otaStr(body, "reservation_id")
	if reservationID == "" {
		return otaModResult{}, "Missing or invalid reservation_id"
	}

	updated, _ := body["updated"].(map[string]any)
	if updated == nil {
		return otaModResult{}, "Missing updated fields in modification payload"
	}

	result := otaModResult{externalID: reservationID}

	if v := updated["checkout"]; v != nil {
		s := otaAnyStr(v)
		if !otaDateRe.MatchString(s) {
			return otaModResult{}, "Invalid checkout date format — expected YYYY-MM-DD"
		}
		result.checkOutDate = &s
	}
	if v := updated["guests"]; v != nil {
		if n, err := otaToInt(v); err == nil {
			n = otaIntMax(1, n)
			result.numberOfGuests = &n
		}
	}
	if v := updated["price"]; v != nil {
		s := fmt.Sprintf("%v", v)
		result.totalAmount = &s
	}
	if updated["checkout"] != nil && updated["checkin"] != nil {
		nights := otaDaysBetween(otaAnyStr(updated["checkin"]), otaAnyStr(updated["checkout"]))
		result.numberOfNights = &nights
	}

	return result, ""
}

// otaParseAgodaMod parses an Agoda booking_modified payload.
// Shape: { booking_id, check_out?, check_in?, num_guests?, total_price? }
func otaParseAgodaMod(body map[string]any) (otaModResult, string) {
	bookingID := otaStr(body, "booking_id")
	if bookingID == "" {
		return otaModResult{}, "Missing or invalid booking_id"
	}

	result := otaModResult{externalID: bookingID}

	if v := body["check_out"]; v != nil {
		s := otaAnyStr(v)
		if !otaDateRe.MatchString(s) {
			return otaModResult{}, "Invalid check_out date format — expected YYYY-MM-DD"
		}
		result.checkOutDate = &s
	}
	if v := body["num_guests"]; v != nil {
		if n, err := otaToInt(v); err == nil {
			n = otaIntMax(1, n)
			result.numberOfGuests = &n
		}
	}
	if v := body["total_price"]; v != nil {
		s := fmt.Sprintf("%v", v)
		result.totalAmount = &s
	}
	if body["check_out"] != nil && body["check_in"] != nil {
		nights := otaDaysBetween(otaAnyStr(body["check_in"]), otaAnyStr(body["check_out"]))
		result.numberOfNights = &nights
	}

	return result, ""
}

// otaParseCancel parses a booking_cancelled payload for booking_com or agoda.
func otaParseCancel(provider string, body map[string]any) (otaCancelResult, string) {
	var externalID string
	if provider == "booking_com" {
		externalID = otaStr(body, "reservation_id")
		if externalID == "" {
			return otaCancelResult{}, "Missing or invalid reservation_id"
		}
	} else {
		externalID = otaStr(body, "booking_id")
		if externalID == "" {
			return otaCancelResult{}, "Missing or invalid booking_id"
		}
	}

	result := otaCancelResult{
		externalID:  externalID,
		cancelledAt: time.Now().UTC(),
	}

	if r := otaNullableStr(body, "cancellation_reason"); r != nil {
		result.cancelReason = r
	}
	if ts := otaStr(body, "cancelled_at"); ts != "" {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			result.cancelledAt = t.UTC()
		}
	}

	return result, ""
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

// otaStr extracts a string field from a JSON map; returns "" if missing or wrong type.
func otaStr(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// otaAnyStr converts any JSON value to its string representation ("" for nil).
func otaAnyStr(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// otaNullableStr returns a *string for a non-empty string field, nil otherwise.
func otaNullableStr(m map[string]any, key string) *string {
	s := otaStr(m, key)
	if s == "" {
		return nil
	}
	return &s
}

// otaToInt converts a JSON value (float64, int, int64, json.Number, or string) to int.
func otaToInt(v any) (int, error) {
	switch n := v.(type) {
	case float64:
		return int(n), nil
	case int:
		return n, nil
	case int64:
		return int(n), nil
	case json.Number:
		i, err := n.Int64()
		return int(i), err
	case string:
		return strconv.Atoi(n)
	default:
		return 0, fmt.Errorf("cannot convert %T to int", v)
	}
}

// otaDaysBetween returns the number of calendar days between two YYYY-MM-DD strings (min 1).
func otaDaysBetween(a, b string) int {
	tA, errA := time.Parse("2006-01-02", a)
	tB, errB := time.Parse("2006-01-02", b)
	if errA != nil || errB != nil {
		return 1
	}
	days := int(tB.Sub(tA).Hours() / 24)
	if days < 1 {
		return 1
	}
	return days
}

// otaIntMax returns the larger of two ints.
func otaIntMax(a, b int) int {
	if a > b {
		return a
	}
	return b
}
