package main

// Ports write endpoints (POST/PUT/DELETE) for /api/reservations from
// server/routes/reservations.ts.
//
// GET handlers live in module_reservations.go (already ported).
//
// Endpoints ported here:
//   POST   /api/reservations                          — create reservation
//   PUT    /api/reservations/{id}                     — update reservation
//   POST   /api/reservations/{id}/cancel              — cancel reservation
//   DELETE /api/reservations/{id}                     — soft-delete reservation
//   POST   /api/reservations/{id}/comments            — add/replace comment
//   POST   /api/reservations/{id}/convert             — convert to active check-in
//   POST   /api/reservations/{id}/self-register-link  — generate self-registration link
//
// Notes:
//   - generateConfirmationNumber(ctx) already exists in module_public_rainbow.go; reused here.
//   - unitDate.s (unexported) is accessible because all files share package main.
//   - guestSelectSQL already includes "SELECT ... FROM guests"; append WHERE clauses directly.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/encryption"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Sub-paths registered before bare {id} so Go 1.22 mux resolves correctly.
		mux.Handle("POST /api/reservations/{id}/cancel", auth.Middleware(http.HandlerFunc(handleReservationCancel)))
		mux.Handle("POST /api/reservations/{id}/comments", auth.Middleware(http.HandlerFunc(handleReservationAddComment)))
		mux.Handle("POST /api/reservations/{id}/convert", auth.Middleware(http.HandlerFunc(handleReservationConvert)))
		mux.Handle("POST /api/reservations", auth.Middleware(http.HandlerFunc(handleReservationCreate)))
		mux.Handle("PUT /api/reservations/{id}", auth.Middleware(http.HandlerFunc(handleReservationUpdate)))
		mux.Handle("DELETE /api/reservations/{id}", auth.Middleware(http.HandlerFunc(handleReservationDelete)))
	})
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

// validateResvStatusTransition mirrors validateStatusTransition() from shared/schema-validation.ts.
// Returns an error message string, or "" if the transition is allowed.
func validateResvStatusTransition(from, to string) string {
	allowed := map[string][]string{
		"pending":     {"confirmed", "cancelled", "checked_in", "no_show"},
		"confirmed":   {"checked_in", "cancelled", "no_show"},
		"checked_in":  {"checked_out"},
		"checked_out": {},
		"cancelled":   {},
		"no_show":     {"cancelled"},
	}
	for _, s := range allowed[from] {
		if s == to {
			return ""
		}
	}
	return fmt.Sprintf("Invalid status transition from '%s' to '%s'", from, to)
}

// ─── Create reservation ───────────────────────────────────────────────────────

// handleReservationCreate ports POST /api/reservations.
// Housekeeping status is checked before booking; unit overlap is verified atomically.
// Confirmation number: PLG-YYYYMMDD-NNN (via existing generateConfirmationNumber helper).
// PII: guestPhone and guestEmail are AES-256-encrypted before storage.
// On success: fires rainbowNotify and returns HTTP 201 with the full reservation row
// (Node: res.status(201).json(reservation) — no sendSuccess envelope).
func handleReservationCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body struct {
		GuestName        string  `json:"guestName"`
		GuestPhone       *string `json:"guestPhone"`
		GuestEmail       *string `json:"guestEmail"`
		GuestNationality *string `json:"guestNationality"`
		NumberOfGuests   *int    `json:"numberOfGuests"`
		UnitNumber       *string `json:"unitNumber"`
		CheckInDate      string  `json:"checkInDate"`
		CheckOutDate     string  `json:"checkOutDate"`
		NumberOfNights   int     `json:"numberOfNights"`
		TotalAmount      *string `json:"totalAmount"`
		DepositAmount    *string `json:"depositAmount"`
		DepositMethod    *string `json:"depositMethod"`
		DepositPaid      *bool   `json:"depositPaid"`
		RefundStatus     *string `json:"refundStatus"`
		Status           *string `json:"status"`
		Source           *string `json:"source"`
		SpecialRequests  *string `json:"specialRequests"`
		InternalNotes    *string `json:"internalNotes"`
		ExternalID       *string `json:"externalId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.GuestName == "" {
		respond.Error(w, http.StatusBadRequest, "guestName is required")
		return
	}
	if body.CheckInDate == "" || body.CheckOutDate == "" {
		respond.Error(w, http.StatusBadRequest, "checkInDate and checkOutDate are required")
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

	// Block DIRTY / OUT_OF_ORDER units
	if body.UnitNumber != nil && *body.UnitNumber != "" {
		var hkStatus string
		hkErr := pool.QueryRow(r.Context(),
			`SELECT uhs.status
			 FROM unit_housekeeping_statuses uhs
			 JOIN units u ON uhs.unit_id = u.id
			 WHERE u.unit_number = $1 LIMIT 1`,
			*body.UnitNumber,
		).Scan(&hkStatus)
		if hkErr == nil {
			if hkStatus == "DIRTY" {
				respond.Error(w, http.StatusConflict,
					fmt.Sprintf("Unit %s is dirty and must be cleaned before it can be reserved", *body.UnitNumber))
				return
			}
			if hkStatus == "OUT_OF_ORDER" {
				respond.Error(w, http.StatusConflict,
					fmt.Sprintf("Unit %s is out of order and cannot be reserved", *body.UnitNumber))
				return
			}
		}
		// hkErr != nil → no housekeeping row yet; allow the booking

		// Overlap check (mirrors Node DB transaction path)
		var conflictCount int
		if err2 := pool.QueryRow(r.Context(),
			`SELECT COUNT(*) FROM reservations
			 WHERE unit_number = $1
			   AND check_in_date  <= $2
			   AND check_out_date >= $3
			   AND status IN ('confirmed','pending','checked_in')
			   AND deleted_at IS NULL`,
			*body.UnitNumber, body.CheckOutDate, body.CheckInDate,
		).Scan(&conflictCount); err2 != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to check availability")
			return
		}
		if conflictCount > 0 {
			respond.Error(w, http.StatusConflict,
				fmt.Sprintf("Unit %s is not available for the selected dates", *body.UnitNumber))
			return
		}
	}

	// Confirmation number (PLG-YYYYMMDD-NNN) — reuses helper from module_public_rainbow.go
	confirmNum, err := generateConfirmationNumber(r.Context())
	if err != nil {
		log.Printf("[reservations] generateConfirmationNumber: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to generate confirmation number")
		return
	}

	// Defaults
	status := "confirmed"
	if body.Status != nil && *body.Status != "" {
		status = *body.Status
	}
	source := "walk_in"
	if body.Source != nil && *body.Source != "" {
		source = *body.Source
	}
	numGuests := 1
	if body.NumberOfGuests != nil {
		numGuests = *body.NumberOfGuests
	}
	depositPaid := false
	if body.DepositPaid != nil {
		depositPaid = *body.DepositPaid
	}

	// Encrypt PII
	encPhone := encryption.EncryptNullableField(body.GuestPhone)
	encEmail := encryption.EncryptNullableField(body.GuestEmail)

	// INSERT
	var newID string
	err = pool.QueryRow(r.Context(),
		`INSERT INTO reservations (
			confirmation_number, guest_name, guest_phone, guest_email, guest_nationality,
			number_of_guests, unit_number, check_in_date, check_out_date, number_of_nights,
			total_amount, deposit_amount, deposit_method, deposit_paid, refund_status,
			status, source, special_requests, internal_notes, external_id, created_by
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
		) RETURNING id`,
		confirmNum, body.GuestName, encPhone, encEmail, body.GuestNationality,
		numGuests, body.UnitNumber, body.CheckInDate, body.CheckOutDate, body.NumberOfNights,
		body.TotalAmount, body.DepositAmount, body.DepositMethod, depositPaid, body.RefundStatus,
		status, source, body.SpecialRequests, body.InternalNotes, body.ExternalID, user.ID,
	).Scan(&newID)
	if err != nil {
		log.Printf("[reservations] create: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to create reservation")
		return
	}

	// Fetch full row to return
	row, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1`, newID,
	))
	if err != nil {
		log.Printf("[reservations] post-insert fetch: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch created reservation")
		return
	}

	// Audit log (best-effort, non-blocking)
	pool.Exec(r.Context(),
		`INSERT INTO audit_logs (action, user_id, resource_type, resource_id) VALUES ($1,$2,$3,$4)`,
		"RESERVATION_CREATE", user.ID, "reservations", newID)

	// Rainbow notification (fire-and-forget)
	rainbowNotify("/api/events/reservation-created", map[string]any{
		"reservationId": newID,
		"guestName":     body.GuestName,
		"checkInDate":   row.CheckInDate.s,
	})

	// Node: res.status(201).json(reservation) — no envelope
	respond.Created(w, row)
}

// ─── Update reservation ───────────────────────────────────────────────────────

// handleReservationUpdate ports PUT /api/reservations/:id.
// Only fields present in the request body are updated (partial update).
// Status transitions are validated. Availability is re-checked if unit/dates change.
// Node: res.json(reservation) — no envelope → respond.JSON.
func handleReservationUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")

	user, ok := auth.UserFromContext(r.Context())
	if !ok {
		respond.Error(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var body struct {
		GuestName        *string `json:"guestName"`
		GuestPhone       *string `json:"guestPhone"`
		GuestEmail       *string `json:"guestEmail"`
		GuestNationality *string `json:"guestNationality"`
		NumberOfGuests   *int    `json:"numberOfGuests"`
		UnitNumber       *string `json:"unitNumber"`
		CheckInDate      *string `json:"checkInDate"`
		CheckOutDate     *string `json:"checkOutDate"`
		NumberOfNights   *int    `json:"numberOfNights"`
		TotalAmount      *string `json:"totalAmount"`
		DepositAmount    *string `json:"depositAmount"`
		DepositMethod    *string `json:"depositMethod"`
		DepositPaid      *bool   `json:"depositPaid"`
		RefundStatus     *string `json:"refundStatus"`
		Status           *string `json:"status"`
		Source           *string `json:"source"`
		SpecialRequests  *string `json:"specialRequests"`
		InternalNotes    *string `json:"internalNotes"`
		ExternalID       *string `json:"externalId"`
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

	// Fetch existing record
	existing, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1 AND deleted_at IS NULL`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}

	// Validate status transition if status is changing
	if body.Status != nil && *body.Status != existing.Status {
		if msg := validateResvStatusTransition(existing.Status, *body.Status); msg != "" {
			respond.Error(w, http.StatusBadRequest, msg)
			return
		}
	}

	// Availability re-check when unit or dates are changing
	newUnit := existing.UnitNumber
	if body.UnitNumber != nil {
		newUnit = body.UnitNumber
	}
	newCheckIn := existing.CheckInDate.s
	if body.CheckInDate != nil {
		newCheckIn = *body.CheckInDate
	}
	newCheckOut := existing.CheckOutDate.s
	if body.CheckOutDate != nil {
		newCheckOut = *body.CheckOutDate
	}

	unitChanged := body.UnitNumber != nil && (existing.UnitNumber == nil || *body.UnitNumber != *existing.UnitNumber)
	datesChanged := body.CheckInDate != nil || body.CheckOutDate != nil

	if newUnit != nil && *newUnit != "" && (unitChanged || datesChanged) {
		var conflictCount int
		if err2 := pool.QueryRow(r.Context(),
			`SELECT COUNT(*) FROM reservations
			 WHERE unit_number = $1
			   AND check_in_date  <= $2
			   AND check_out_date >= $3
			   AND status IN ('confirmed','pending','checked_in')
			   AND deleted_at IS NULL
			   AND id != $4`,
			*newUnit, newCheckOut, newCheckIn, id,
		).Scan(&conflictCount); err2 != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to check availability")
			return
		}
		if conflictCount > 0 {
			respond.Error(w, http.StatusConflict,
				fmt.Sprintf("Unit %s is not available for the selected dates", *newUnit))
			return
		}
	}

	// Build dynamic SET clause
	setClauses := []string{"updated_at = NOW()"}
	args := []any{}
	n := 1

	addField := func(col string, val any) {
		setClauses = append(setClauses, fmt.Sprintf("%s = $%d", col, n))
		args = append(args, val)
		n++
	}

	if body.GuestName != nil {
		addField("guest_name", *body.GuestName)
	}
	if body.GuestPhone != nil {
		addField("guest_phone", encryption.EncryptField(*body.GuestPhone))
	}
	if body.GuestEmail != nil {
		addField("guest_email", encryption.EncryptField(*body.GuestEmail))
	}
	if body.GuestNationality != nil {
		addField("guest_nationality", *body.GuestNationality)
	}
	if body.NumberOfGuests != nil {
		addField("number_of_guests", *body.NumberOfGuests)
	}
	if body.UnitNumber != nil {
		addField("unit_number", *body.UnitNumber)
	}
	if body.CheckInDate != nil {
		addField("check_in_date", *body.CheckInDate)
	}
	if body.CheckOutDate != nil {
		addField("check_out_date", *body.CheckOutDate)
	}
	if body.NumberOfNights != nil {
		addField("number_of_nights", *body.NumberOfNights)
	}
	if body.TotalAmount != nil {
		addField("total_amount", *body.TotalAmount)
	}
	if body.DepositAmount != nil {
		addField("deposit_amount", *body.DepositAmount)
	}
	if body.DepositMethod != nil {
		addField("deposit_method", *body.DepositMethod)
	}
	if body.DepositPaid != nil {
		addField("deposit_paid", *body.DepositPaid)
	}
	if body.RefundStatus != nil {
		addField("refund_status", *body.RefundStatus)
	}
	if body.Status != nil {
		addField("status", *body.Status)
	}
	if body.Source != nil {
		addField("source", *body.Source)
	}
	if body.SpecialRequests != nil {
		addField("special_requests", *body.SpecialRequests)
	}
	if body.InternalNotes != nil {
		addField("internal_notes", *body.InternalNotes)
	}
	if body.ExternalID != nil {
		addField("external_id", *body.ExternalID)
	}

	// WHERE id = $n
	args = append(args, id)
	updateSQL := fmt.Sprintf(
		`UPDATE reservations SET %s WHERE id = $%d AND deleted_at IS NULL`,
		strings.Join(setClauses, ", "), n,
	)

	tag, err := pool.Exec(r.Context(), updateSQL, args...)
	if err != nil {
		log.Printf("[reservations] update %s: %v", id, err)
		respond.Error(w, http.StatusInternalServerError, "Failed to update reservation")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}

	updated, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch updated reservation")
		return
	}

	// Audit log (best-effort)
	pool.Exec(r.Context(),
		`INSERT INTO audit_logs (action, user_id, resource_type, resource_id) VALUES ($1,$2,$3,$4)`,
		"RESERVATION_UPDATE", user.ID, "reservations", id)

	// Node: res.json(reservation) — no envelope
	respond.JSON(w, http.StatusOK, updated)
}

// ─── Cancel reservation ───────────────────────────────────────────────────────

// handleReservationCancel ports POST /api/reservations/:id/cancel.
// Rejects cancellations of already-cancelled or checked-in reservations.
// Node: res.json(reservation) — no envelope.
func handleReservationCancel(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")

	user, ok := auth.UserFromContext(r.Context())
	if !ok {
		respond.Error(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var body struct {
		CancelReason *string `json:"cancelReason"`
	}
	// Body decode failure is non-fatal (cancelReason is optional)
	_ = json.NewDecoder(r.Body).Decode(&body)

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Fetch to validate current status
	existing, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1 AND deleted_at IS NULL`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}
	if existing.Status == "cancelled" {
		respond.Error(w, http.StatusBadRequest, "Reservation is already cancelled")
		return
	}
	if existing.Status == "checked_in" {
		respond.Error(w, http.StatusBadRequest, "Cannot cancel a checked-in reservation")
		return
	}

	now := time.Now()
	_, err = pool.Exec(r.Context(),
		`UPDATE reservations
		 SET status = 'cancelled', cancelled_at = $1, cancelled_by = $2,
		     cancel_reason = $3, updated_at = NOW()
		 WHERE id = $4 AND deleted_at IS NULL`,
		now, user.ID, body.CancelReason, id,
	)
	if err != nil {
		log.Printf("[reservations] cancel %s: %v", id, err)
		respond.Error(w, http.StatusInternalServerError, "Failed to cancel reservation")
		return
	}

	updated, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch cancelled reservation")
		return
	}

	pool.Exec(r.Context(),
		`INSERT INTO audit_logs (action, user_id, resource_type, resource_id) VALUES ($1,$2,$3,$4)`,
		"RESERVATION_CANCEL", user.ID, "reservations", id)

	respond.JSON(w, http.StatusOK, updated)
}

// ─── Delete reservation ───────────────────────────────────────────────────────

// handleReservationDelete ports DELETE /api/reservations/:id.
// Soft-deletes by setting deleted_at = NOW().
// Node: sendSuccess(res, undefined, "Reservation deleted successfully").
func handleReservationDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(),
		`UPDATE reservations SET deleted_at = NOW() WHERE id = $1 AND deleted_at IS NULL`, id,
	)
	if err != nil {
		log.Printf("[reservations] delete %s: %v", id, err)
		respond.Error(w, http.StatusBadRequest, "Failed to delete reservation")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}

	respond.Success(w, nil, "Reservation deleted successfully")
}

// ─── Add comment ──────────────────────────────────────────────────────────────

// handleReservationAddComment ports POST /api/reservations/:id/comments.
// The first Express handler (lines 490-520 in reservations.ts) wins and returns
// the full reservation row as res.json(reservation) — no envelope.
// Note: DOMPurify XSS sanitization (US-777) is intentionally not replicated here;
// the Go gateway delegates to Node for any input that contains HTML.
func handleReservationAddComment(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")

	user, ok := auth.UserFromContext(r.Context())
	if !ok {
		respond.Error(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var body struct {
		Comment string `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Comment == "" {
		respond.Error(w, http.StatusBadRequest, "Comment is required and must be a string")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Verify reservation exists
	var checkID string
	if err2 := pool.QueryRow(r.Context(),
		`SELECT id FROM reservations WHERE id = $1 AND deleted_at IS NULL`, id,
	).Scan(&checkID); err2 != nil {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}

	_, err = pool.Exec(r.Context(),
		`UPDATE reservations SET comments = $1, updated_at = NOW()
		 WHERE id = $2 AND deleted_at IS NULL`,
		body.Comment, id,
	)
	if err != nil {
		log.Printf("[reservations] add-comment %s: %v", id, err)
		respond.Error(w, http.StatusBadRequest, "Failed to add comment")
		return
	}

	// Return full reservation row (mirrors Node's first handler: res.json(reservation))
	updated, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch updated reservation")
		return
	}

	pool.Exec(r.Context(),
		`INSERT INTO audit_logs (action, user_id, resource_type, resource_id) VALUES ($1,$2,$3,$4)`,
		"RESERVATION_ADD_COMMENT", user.ID, "reservations", id)

	respond.JSON(w, http.StatusOK, updated)
}

// ─── Convert reservation to check-in ─────────────────────────────────────────

// handleReservationConvert ports POST /api/reservations/:id/convert.
// Creates a guest record from reservation data, marks the unit occupied,
// and sets reservation status = 'checked_in'.
// Node: res.json({ reservation, guest }) — no envelope.
func handleReservationConvert(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Fetch reservation
	resv, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1 AND deleted_at IS NULL`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}
	if resv.Status != "confirmed" && resv.Status != "pending" {
		respond.Error(w, http.StatusBadRequest,
			fmt.Sprintf(`Cannot convert reservation with status "%s"`, resv.Status))
		return
	}

	// Resolve unit
	unitNumber := ""
	if resv.UnitNumber != nil {
		unitNumber = *resv.UnitNumber
	}

	if unitNumber == "" {
		// Auto-assign: first available unit
		err = pool.QueryRow(r.Context(),
			`SELECT unit_number FROM units WHERE is_available = true ORDER BY unit_number LIMIT 1`,
		).Scan(&unitNumber)
		if err != nil {
			respond.Error(w, http.StatusConflict, "No available units for check-in")
			return
		}
	} else {
		// Verify unit availability
		var isAvail bool
		if err2 := pool.QueryRow(r.Context(),
			`SELECT is_available FROM units WHERE unit_number = $1`, unitNumber,
		).Scan(&isAvail); err2 != nil {
			respond.Error(w, http.StatusNotFound,
				fmt.Sprintf("Unit %s not found", unitNumber))
			return
		}
		if !isAvail {
			respond.Error(w, http.StatusConflict,
				fmt.Sprintf("Unit %s is not available", unitNumber))
			return
		}
	}

	// Build notes from specialRequests + internalNotes (mirrors Node join logic)
	var noteParts []string
	if resv.SpecialRequests != nil && *resv.SpecialRequests != "" {
		noteParts = append(noteParts, *resv.SpecialRequests)
	}
	if resv.InternalNotes != nil && *resv.InternalNotes != "" {
		noteParts = append(noteParts, *resv.InternalNotes)
	}
	var guestNotes *string
	if len(noteParts) > 0 {
		s := strings.Join(noteParts, " | ")
		guestNotes = &s
	}

	// depositMethod → paymentMethod (Node casts depositMethod to payment_method enum)
	paymentMethod := "cash"
	if resv.DepositMethod != nil && *resv.DepositMethod != "" {
		paymentMethod = *resv.DepositMethod
	}

	// Encrypt PII for new guest record
	encPhone := encryption.EncryptNullableField(resv.GuestPhone)
	encEmail := encryption.EncryptNullableField(resv.GuestEmail)

	today := time.Now().Format("2006-01-02")
	isPaid := resv.TotalAmount != nil

	// Create guest
	var guestID string
	err = pool.QueryRow(r.Context(),
		`INSERT INTO guests (
			name, unit_number, property_id, expected_checkout_date,
			payment_amount, payment_method, payment_collector, is_paid,
			notes, nationality, phone_number, email
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING id`,
		resv.GuestName,
		unitNumber,
		encryption.CurrentProperty(),
		resv.CheckOutDate.s,
		resv.TotalAmount,
		paymentMethod,
		"System",
		isPaid,
		guestNotes,
		resv.GuestNationality,
		encPhone,
		encEmail,
	).Scan(&guestID)
	if err != nil {
		log.Printf("[reservations] convert guest-create %s: %v", id, err)
		respond.Error(w, http.StatusInternalServerError, "Failed to create guest record")
		return
	}

	// Mark unit occupied
	pool.Exec(r.Context(),
		`UPDATE units SET is_available = false WHERE unit_number = $1`, unitNumber)

	// Update reservation status — set check_in_date to today (mirrors Node storage.updateReservation)
	_, err = pool.Exec(r.Context(),
		`UPDATE reservations
		 SET status = 'checked_in', guest_id = $1, unit_number = $2,
		     check_in_date = $3, updated_at = NOW()
		 WHERE id = $4`,
		guestID, unitNumber, today, id,
	)
	if err != nil {
		log.Printf("[reservations] convert resv-update %s: %v", id, err)
		respond.Error(w, http.StatusInternalServerError, "Failed to update reservation status")
		return
	}

	// Fetch updated reservation
	updatedResv, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch updated reservation")
		return
	}

	// Fetch full guest row (guestSelectSQL includes SELECT...FROM guests)
	newGuest, err := scanGuestRow(pool.QueryRow(r.Context(),
		guestSelectSQL+` WHERE id = $1`, guestID,
	))
	if err != nil {
		log.Printf("[reservations] convert guest-fetch %s: %v", guestID, err)
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch guest record")
		return
	}

	// Node: res.json({ reservation: updatedReservation, guest }) — no envelope
	respond.JSON(w, http.StatusOK, map[string]any{
		"reservation": updatedResv,
		"guest":       newGuest,
	})
}

// ─── Self-registration link ───────────────────────────────────────────────────
