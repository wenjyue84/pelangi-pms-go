package main

// module_guests_writes.go — ports all write endpoints for /api/guests
// from server/routes/guests.ts. GET endpoints live in module_guests.go.
//
// Ported:
//   POST   /api/guests/checkout-overdue
//   POST   /api/guests/checkout-today
//   POST   /api/guests/checkout-all
//   POST   /api/guests/undo-recent-checkout
//   POST   /api/guests/recheckin
//   POST   /api/guests/checkin
//   POST   /api/guests/checkout
//   POST   /api/guests/cron/anonymize-guests
//   POST   /api/guests/{id}/checkout
//   POST   /api/guests/{id}/write-off
//   POST   /api/guests/{id}/passport
//   POST   /api/guests/{id}/pdpa/withdraw-consent
//   PUT    /api/guests/{id}/communication-preferences
//   POST   /api/guests
//   PATCH  /api/guests/profiles/{idNumber}
//   PATCH  /api/guests/{id}/unit
//   PATCH  /api/guests/{id}
//   DELETE /api/guests/{id}

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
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
		// Exact paths take precedence over wildcards in Go 1.22 mux.
		// Sub-paths must be registered before bare {id} patterns.
		mux.Handle("POST /api/guests/checkout-overdue", auth.Middleware(http.HandlerFunc(handleGuestBulkCheckoutOverdue)))
		mux.Handle("POST /api/guests/checkout-today", auth.Middleware(http.HandlerFunc(handleGuestBulkCheckoutToday)))
		mux.Handle("POST /api/guests/checkout-all", auth.Middleware(http.HandlerFunc(handleGuestBulkCheckoutAll)))
		mux.Handle("POST /api/guests/undo-recent-checkout", auth.Middleware(http.HandlerFunc(handleGuestUndoRecentCheckoutPost)))
		mux.Handle("POST /api/guests/recheckin", auth.Middleware(http.HandlerFunc(handleGuestRecheckin)))
		mux.Handle("POST /api/guests/checkin", auth.Middleware(http.HandlerFunc(handleGuestCheckin)))
		mux.Handle("POST /api/guests/checkout", auth.Middleware(http.HandlerFunc(handleGuestCheckoutByBody)))
		mux.Handle("POST /api/guests/cron/anonymize-guests", http.HandlerFunc(handleGuestCronAnonymize))
		mux.Handle("POST /api/guests/{id}/checkout", auth.Middleware(http.HandlerFunc(handleGuestCheckoutByID)))
		mux.Handle("POST /api/guests/{id}/write-off", auth.Middleware(http.HandlerFunc(handleGuestWriteOff)))
		mux.Handle("POST /api/guests/{id}/passport", auth.Middleware(http.HandlerFunc(handleGuestPassportUpload)))
		mux.Handle("POST /api/guests/{id}/pdpa/withdraw-consent", auth.Middleware(http.HandlerFunc(handleGuestPdpaWithdrawConsent)))
		mux.Handle("PUT /api/guests/{id}/communication-preferences", auth.Middleware(http.HandlerFunc(handleGuestCommPrefsUpdate)))
		mux.Handle("POST /api/guests", auth.Middleware(http.HandlerFunc(handleGuestCreate)))
		// PATCH /api/guests/profiles/{idNumber} and PATCH /api/guests/{id}/unit both
		// match /api/guests/profiles/unit, causing a Go 1.22+ mux conflict. Collapse
		// them into one dispatcher and re-inject the correct path value name.
		mux.Handle("PATCH /api/guests/{p1}/{p2}", auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p1 := r.PathValue("p1")
			p2 := r.PathValue("p2")
			if p1 == "profiles" {
				r.SetPathValue("idNumber", p2)
				handleGuestProfilePatch(w, r)
			} else if p2 == "unit" {
				r.SetPathValue("id", p1)
				handleGuestPatchUnit(w, r)
			} else {
				http.NotFound(w, r)
			}
		})))
		mux.Handle("PATCH /api/guests/{id}", auth.Middleware(http.HandlerFunc(handleGuestPatch)))
		mux.Handle("DELETE /api/guests/{id}", auth.Middleware(http.HandlerFunc(handleGuestDelete)))
	})
}

// ─── Internal DB helpers ──────────────────────────────────────────────────────

// todayMYT returns today's date in Malaysia Time (UTC+8) as "YYYY-MM-DD".
func todayMYT() string {
	return time.Now().UTC().Add(8 * time.Hour).Format("2006-01-02")
}

// getGuestRow fetches a guest by ID; returns (row, found, err).
// Decrypts PII before returning.
func getGuestRow(r *http.Request, id string) (guestRow, bool, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return guestRow{}, false, err
	}
	g, err := scanGuestRow(pool.QueryRow(r.Context(), guestSelectSQL+" WHERE id = $1 AND deleted_at IS NULL", id))
	if err != nil {
		return guestRow{}, false, err
	}
	g.decryptPII()
	return g, true, nil
}

// checkoutGuestDB performs the 3-step checkout:
//  1. UPDATE guests → checkout_time=NOW(), is_checked_in=false
//  2. UPDATE units  → cleaning_status='to_be_cleaned', is_available=true
//  3. UPSERT unit_housekeeping_statuses → DIRTY
//
// Steps 2+3 are best-effort (logged on failure, never fail the checkout).
func checkoutGuestDB(r *http.Request, id string) (guestRow, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return guestRow{}, err
	}
	var returnedID string
	if err = pool.QueryRow(r.Context(),
		`UPDATE guests SET checkout_time = NOW(), is_checked_in = false
		 WHERE id = $1 AND deleted_at IS NULL RETURNING id`, id,
	).Scan(&returnedID); err != nil {
		return guestRow{}, err
	}
	g, err := scanGuestRow(pool.QueryRow(r.Context(), guestSelectSQL+" WHERE id = $1", id))
	if err != nil {
		return guestRow{}, err
	}
	g.decryptPII()
	if _, uErr := pool.Exec(r.Context(),
		`UPDATE units SET cleaning_status = 'to_be_cleaned', is_available = true WHERE number = $1`,
		g.UnitNumber,
	); uErr != nil {
		log.Printf("[checkout] unit update failed for %s: %v", g.UnitNumber, uErr)
	}
	if _, hErr := pool.Exec(r.Context(),
		`INSERT INTO unit_housekeeping_statuses (unit_id, status, updated_at)
		 SELECT id, 'DIRTY', NOW() FROM units WHERE number = $1
		 ON CONFLICT (unit_id) DO UPDATE SET status = 'DIRTY', updated_by = NULL, updated_at = EXCLUDED.updated_at`,
		g.UnitNumber,
	); hErr != nil {
		log.Printf("[checkout] housekeeping upsert failed for %s: %v", g.UnitNumber, hErr)
	}
	return g, nil
}

// recheckinGuestDB marks a guest as checked-in again and marks unit occupied.
func recheckinGuestDB(r *http.Request, id string) (guestRow, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return guestRow{}, err
	}
	var returnedID string
	if err = pool.QueryRow(r.Context(),
		`UPDATE guests SET is_checked_in = true, checkout_time = NULL
		 WHERE id = $1 AND deleted_at IS NULL RETURNING id`, id,
	).Scan(&returnedID); err != nil {
		return guestRow{}, err
	}
	g, err := scanGuestRow(pool.QueryRow(r.Context(), guestSelectSQL+" WHERE id = $1", id))
	if err != nil {
		return guestRow{}, err
	}
	g.decryptPII()
	if _, uErr := pool.Exec(r.Context(),
		`UPDATE units SET is_available = false, cleaning_status = 'cleaned' WHERE number = $1`,
		g.UnitNumber,
	); uErr != nil {
		log.Printf("[recheckin] unit update failed for %s: %v", g.UnitNumber, uErr)
	}
	return g, nil
}

// ageFromMalaysianIC computes the guest's age from a 12-digit Malaysian IC number.
// Returns nil if the IC is not 12 digits or cannot be parsed.
func ageFromMalaysianIC(ic string) *string {
	if len(ic) != 12 {
		return nil
	}
	yy, err1 := strconv.Atoi(ic[0:2])
	mm, err2 := strconv.Atoi(ic[2:4])
	dd, err3 := strconv.Atoi(ic[4:6])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil
	}
	year := 2000 + yy
	now := time.Now()
	if year > now.Year() {
		year -= 100
	}
	bd := time.Date(year, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
	age := now.Year() - bd.Year()
	if now.Month() < bd.Month() || (now.Month() == bd.Month() && now.Day() < bd.Day()) {
		age--
	}
	if age < 0 || age > 150 {
		return nil
	}
	s := strconv.Itoa(age)
	return &s
}

// guestCreateInput mirrors the Node insertGuestSchema fields.
type guestCreateInput struct {
	Name                 string  `json:"name"`
	UnitNumber           string  `json:"unitNumber"`
	PropertyID           *string `json:"propertyId"`
	PhoneNumber          *string `json:"phoneNumber"`
	Email                *string `json:"email"`
	IdNumber             *string `json:"idNumber"`
	PaymentAmount        *string `json:"paymentAmount"`
	PaymentMethod        *string `json:"paymentMethod"`
	PaymentCollector     *string `json:"paymentCollector"`
	IsPaid               *bool   `json:"isPaid"`
	DepositAmount        *string `json:"depositAmount"`
	DepositPaid          *bool   `json:"depositPaid"`
	Notes                *string `json:"notes"`
	Gender               *string `json:"gender"`
	Nationality          *string `json:"nationality"`
	EmergencyContact     *string `json:"emergencyContact"`
	EmergencyPhone       *string `json:"emergencyPhone"`
	Age                  *string `json:"age"`
	ExpectedCheckoutDate *string `json:"expectedCheckoutDate"`
	PassportExpiryDate   *string `json:"passportExpiryDate"`
	Status               *string `json:"status"`
	AlertSettings        *string `json:"alertSettings"`
}

// insertGuestDB inserts a new guest record and returns the full guest row.
func insertGuestDB(r *http.Request, inp guestCreateInput) (guestRow, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return guestRow{}, err
	}

	propertyID := "pelangi"
	if inp.PropertyID != nil && *inp.PropertyID != "" {
		propertyID = *inp.PropertyID
	}
	isPaid := false
	if inp.IsPaid != nil {
		isPaid = *inp.IsPaid
	}
	depositPaid := false
	if inp.DepositPaid != nil {
		depositPaid = *inp.DepositPaid
	}

	cols := []string{"name", "unit_number", "property_id", "is_paid", "deposit_paid", "outstanding_balance"}
	phs := []string{"$1", "$2", "$3", "$4", "$5", "$6"}
	args := []any{inp.Name, inp.UnitNumber, propertyID, isPaid, depositPaid, "0.00"}
	n := 7

	add := func(col string, val any) {
		cols = append(cols, col)
		phs = append(phs, fmt.Sprintf("$%d", n))
		args = append(args, val)
		n++
	}

	if v := encryption.EncryptNullableField(inp.PhoneNumber); v != nil {
		add("phone_number", *v)
	}
	if v := encryption.EncryptNullableField(inp.Email); v != nil {
		add("email", *v)
	}
	if v := encryption.EncryptNullableField(inp.IdNumber); v != nil {
		add("id_number", *v)
	}
	if inp.PaymentAmount != nil {
		add("payment_amount", *inp.PaymentAmount)
	}
	if inp.PaymentMethod != nil {
		add("payment_method", *inp.PaymentMethod)
	}
	if inp.PaymentCollector != nil {
		add("payment_collector", *inp.PaymentCollector)
	}
	if inp.DepositAmount != nil {
		add("deposit_amount", *inp.DepositAmount)
	}
	if inp.Notes != nil {
		add("notes", *inp.Notes)
	}
	if inp.Gender != nil {
		add("gender", *inp.Gender)
	}
	if inp.Nationality != nil {
		add("nationality", *inp.Nationality)
	}
	if inp.EmergencyContact != nil {
		add("emergency_contact", *inp.EmergencyContact)
	}
	if inp.EmergencyPhone != nil {
		add("emergency_phone", *inp.EmergencyPhone)
	}
	if inp.Age != nil {
		add("age", *inp.Age)
	}
	if inp.ExpectedCheckoutDate != nil {
		add("expected_checkout_date", *inp.ExpectedCheckoutDate)
	}
	if inp.PassportExpiryDate != nil {
		add("passport_expiry_date", *inp.PassportExpiryDate)
	}
	if inp.Status != nil {
		add("status", *inp.Status)
	}
	if inp.AlertSettings != nil {
		add("alert_settings", *inp.AlertSettings)
	}

	sql := fmt.Sprintf("INSERT INTO guests (%s) VALUES (%s) RETURNING id",
		strings.Join(cols, ", "), strings.Join(phs, ", "))

	var newID string
	if err = pool.QueryRow(r.Context(), sql, args...).Scan(&newID); err != nil {
		return guestRow{}, err
	}
	g, err := scanGuestRow(pool.QueryRow(r.Context(), guestSelectSQL+" WHERE id = $1", newID))
	if err != nil {
		return guestRow{}, err
	}
	g.decryptPII()
	return g, nil
}

// ─── Bulk checkout ────────────────────────────────────────────────────────────

func handleGuestBulkCheckoutOverdue(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	today := todayMYT()
	rows, err := pool.Query(r.Context(),
		`SELECT id FROM guests
		 WHERE is_checked_in = true AND is_archived = false AND deleted_at IS NULL
		   AND expected_checkout_date IS NOT NULL AND expected_checkout_date < $1`,
		today,
	)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Query failed")
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if e := rows.Scan(&id); e == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	checkedOutIDs := make([]string, 0)
	for _, id := range ids {
		if _, e := checkoutGuestDB(r, id); e == nil {
			checkedOutIDs = append(checkedOutIDs, id)
		}
	}
	respond.Success(w, map[string]any{"count": len(checkedOutIDs), "checkedOutIds": checkedOutIDs}, "Overdue guests checked out successfully")
}

func handleGuestBulkCheckoutToday(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	today := todayMYT()
	rows, err := pool.Query(r.Context(),
		`SELECT id FROM guests
		 WHERE is_checked_in = true AND is_archived = false AND deleted_at IS NULL
		   AND expected_checkout_date = $1`,
		today,
	)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Query failed")
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if e := rows.Scan(&id); e == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		respond.Success(w, map[string]any{"count": 0, "checkedOutIds": []string{}}, "No guests expected to check out today")
		return
	}
	checkedOutIDs := make([]string, 0)
	for _, id := range ids {
		if _, e := checkoutGuestDB(r, id); e == nil {
			checkedOutIDs = append(checkedOutIDs, id)
		}
	}
	respond.Success(w, map[string]any{"count": len(checkedOutIDs), "checkedOutIds": checkedOutIDs},
		fmt.Sprintf("Successfully checked out %d guests expected to check out today", len(checkedOutIDs)))
}

func handleGuestBulkCheckoutAll(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	rows, err := pool.Query(r.Context(),
		`SELECT id FROM guests WHERE is_checked_in = true AND is_archived = false AND deleted_at IS NULL`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Query failed")
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if e := rows.Scan(&id); e == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		respond.Success(w, map[string]any{"count": 0, "checkedOutIds": []string{}}, "No guests currently checked in")
		return
	}
	checkedOutIDs := make([]string, 0)
	for _, id := range ids {
		if _, e := checkoutGuestDB(r, id); e == nil {
			checkedOutIDs = append(checkedOutIDs, id)
		}
	}
	respond.Success(w, map[string]any{"count": len(checkedOutIDs), "checkedOutIds": checkedOutIDs},
		fmt.Sprintf("Successfully checked out all %d guests", len(checkedOutIDs)))
}

// ─── Undo checkout ────────────────────────────────────────────────────────────

func handleGuestUndoRecentCheckoutPost(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	var recentID string
	if err = pool.QueryRow(r.Context(),
		`SELECT id FROM guests
		 WHERE is_checked_in = false AND checkout_time IS NOT NULL AND deleted_at IS NULL
		 ORDER BY checkout_time DESC LIMIT 1`,
	).Scan(&recentID); err != nil {
		respond.Error(w, http.StatusNotFound, "No recently checked-out guest found")
		return
	}
	g, err := recheckinGuestDB(r, recentID)
	if err != nil {
		respond.Error(w, http.StatusBadRequest, "Failed to undo checkout")
		return
	}
	respond.Success(w, map[string]any{"guest": toCheckedInItem(g)}, "Checkout undone successfully")
}

// ─── Recheckin ────────────────────────────────────────────────────────────────

func handleGuestRecheckin(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		respond.Error(w, http.StatusBadRequest, "id is required")
		return
	}
	if _, found, err := getGuestRow(r, body.ID); err != nil || !found {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	g, err := recheckinGuestDB(r, body.ID)
	if err != nil {
		respond.Error(w, http.StatusBadRequest, "Failed to re-check in guest")
		return
	}
	respond.Success(w, map[string]any{"guest": toCheckedInItem(g)}, "Guest re-checked in")
}

// ─── Create guest (POST /api/guests) ─────────────────────────────────────────

func handleGuestCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	var inp guestCreateInput
	if err := json.NewDecoder(r.Body).Decode(&inp); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if inp.Name == "" || inp.UnitNumber == "" {
		respond.Error(w, http.StatusBadRequest, "name and unitNumber are required")
		return
	}
	g, err := insertGuestDB(r, inp)
	if err != nil {
		log.Printf("[guests] create failed: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to create guest")
		return
	}
	respond.JSON(w, http.StatusCreated, toCheckedInItem(g))
}

// ─── Checkin (POST /api/guests/checkin) ──────────────────────────────────────

func handleGuestCheckin(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	var inp guestCreateInput
	if err := json.NewDecoder(r.Body).Decode(&inp); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if inp.Name == "" || inp.UnitNumber == "" {
		respond.Error(w, http.StatusBadRequest, "name and unitNumber are required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Unit must exist
	var unitCount int
	if err = pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM units WHERE number = $1`, inp.UnitNumber,
	).Scan(&unitCount); err != nil || unitCount == 0 {
		respond.Error(w, http.StatusNotFound, fmt.Sprintf("Unit %s not found", inp.UnitNumber))
		return
	}

	// Unit must not be occupied
	var occupiedCount int
	if err = pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM guests WHERE unit_number = $1 AND is_checked_in = true AND deleted_at IS NULL`,
		inp.UnitNumber,
	).Scan(&occupiedCount); err == nil && occupiedCount > 0 {
		respond.Error(w, http.StatusConflict, fmt.Sprintf("Unit %s is already occupied", inp.UnitNumber))
		return
	}

	// Multi-property overlap: same IC not checked-in at another property
	currentProperty := "pelangi"
	if inp.PropertyID != nil && *inp.PropertyID != "" {
		currentProperty = *inp.PropertyID
	}
	if inp.IdNumber != nil && *inp.IdNumber != "" {
		encIC := encryption.EncryptField(*inp.IdNumber)
		var overlapCount int
		if err = pool.QueryRow(r.Context(),
			`SELECT COUNT(*) FROM guests
			 WHERE id_number = $1 AND property_id != $2 AND is_checked_in = true AND deleted_at IS NULL`,
			encIC, currentProperty,
		).Scan(&overlapCount); err == nil && overlapCount > 0 {
			respond.JSON(w, http.StatusConflict, map[string]any{
				"error":   "Guest overlap",
				"message": "Guest is currently checked in at another property",
			})
			return
		}
	}

	// Auto-compute age from Malaysian IC
	if inp.IdNumber != nil && *inp.IdNumber != "" && inp.Age == nil {
		inp.Age = ageFromMalaysianIC(*inp.IdNumber)
	}

	g, err := insertGuestDB(r, inp)
	if err != nil {
		log.Printf("[guests] checkin failed: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to check in guest")
		return
	}

	// Fire-and-forget Rainbow notify
	rainbowNotify("/api/rainbow/notify-checkin", map[string]any{
		"guestName":  g.Name,
		"unitNumber": g.UnitNumber,
	})

	respond.JSON(w, http.StatusCreated, toCheckedInItem(g))
}

// ─── Checkout by body ID (POST /api/guests/checkout) ─────────────────────────

func handleGuestCheckoutByBody(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		respond.Error(w, http.StatusBadRequest, "id is required")
		return
	}
	existing, found, err := getGuestRow(r, body.ID)
	if err != nil || !found {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	if !existing.IsCheckedIn {
		respond.Error(w, http.StatusConflict, "Guest is not currently checked in")
		return
	}
	g, err := checkoutGuestDB(r, body.ID)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found or already checked out")
		return
	}
	rainbowNotify("/api/rainbow/notify-checkout", map[string]any{
		"guestName":  g.Name,
		"unitNumber": g.UnitNumber,
	})
	respond.JSON(w, http.StatusOK, toCheckedInItem(g))
}

// ─── Checkout by path ID (POST /api/guests/{id}/checkout) ────────────────────

func handleGuestCheckoutByID(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	existing, found, err := getGuestRow(r, id)
	if err != nil || !found {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	if !existing.IsCheckedIn {
		respond.Error(w, http.StatusConflict, "Guest is not currently checked in")
		return
	}
	g, err := checkoutGuestDB(r, id)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found or already checked out")
		return
	}
	rainbowNotify("/api/rainbow/notify-checkout", map[string]any{
		"guestName":  g.Name,
		"unitNumber": g.UnitNumber,
	})
	respond.JSON(w, http.StatusOK, toCheckedInItem(g))
}

// ─── Update guest (PATCH /api/guests/{id}) ────────────────────────────────────

func handleGuestPatch(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")

	// Use a flexible map to capture only the fields present in the request.
	var body map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	// Strip paymentAttachmentUrl — it's not a guest column (handled by payment ledger in Node).
	delete(body, "paymentAttachmentUrl")

	if len(body) == 0 {
		respond.Error(w, http.StatusBadRequest, "No fields to update")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Column map: camelCase JSON key → DB column name (+ whether it's a PII field to encrypt).
	type colDef struct {
		col string
		pii bool
	}
	colMap := map[string]colDef{
		"name":                 {"name", false},
		"unitNumber":           {"unit_number", false},
		"propertyId":           {"property_id", false},
		"phoneNumber":          {"phone_number", true},
		"email":                {"email", true},
		"idNumber":             {"id_number", true},
		"paymentAmount":        {"payment_amount", false},
		"paymentMethod":        {"payment_method", false},
		"paymentCollector":     {"payment_collector", false},
		"isPaid":               {"is_paid", false},
		"depositAmount":        {"deposit_amount", false},
		"depositPaid":          {"deposit_paid", false},
		"notes":                {"notes", false},
		"gender":               {"gender", false},
		"nationality":          {"nationality", false},
		"emergencyContact":     {"emergency_contact", false},
		"emergencyPhone":       {"emergency_phone", false},
		"age":                  {"age", false},
		"expectedCheckoutDate": {"expected_checkout_date", false},
		"passportExpiryDate":   {"passport_expiry_date", false},
		"status":               {"status", false},
		"alertSettings":        {"alert_settings", false},
		"isCheckedIn":          {"is_checked_in", false},
		"checkoutTime":         {"checkout_time", false},
		"outstandingBalance":   {"outstanding_balance", false},
		"collectionsStage":     {"collections_stage", false},
		"reminderCount":        {"reminder_count", false},
		"isArchived":           {"is_archived", false},
		"archivedAt":           {"archived_at", false},
		"passportDocumentUrl":  {"passport_document_url", false},
		"passportUploadedAt":   {"passport_uploaded_at", false},
		"profilePhotoUrl":      {"profile_photo_url", false},
		"isBadDebt":            {"is_bad_debt", false},
		"badDebtAmount":        {"bad_debt_amount", false},
		"badDebtReason":        {"bad_debt_reason", false},
		"badDebtAt":            {"bad_debt_at", false},
		"badDebtBy":            {"bad_debt_by", false},
	}

	setClauses := []string{}
	args := []any{}
	n := 1
	for key, raw := range body {
		def, ok := colMap[key]
		if !ok {
			continue
		}
		var val any
		if err2 := json.Unmarshal(raw, &val); err2 != nil {
			continue
		}
		if def.pii {
			// Encrypt non-null string values
			if s, ok2 := val.(string); ok2 && s != "" {
				val = encryption.EncryptField(s)
			} else if val == nil {
				// Allow explicit null to clear PII
			}
		}
		setClauses = append(setClauses, fmt.Sprintf("%s = $%d", def.col, n))
		args = append(args, val)
		n++
	}

	if len(setClauses) == 0 {
		respond.Error(w, http.StatusBadRequest, "No valid fields to update")
		return
	}

	args = append(args, id)
	sql := fmt.Sprintf("UPDATE guests SET %s WHERE id = $%d AND deleted_at IS NULL RETURNING id",
		strings.Join(setClauses, ", "), n)

	var returnedID string
	if err = pool.QueryRow(r.Context(), sql, args...).Scan(&returnedID); err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	g, err := scanGuestRow(pool.QueryRow(r.Context(), guestSelectSQL+" WHERE id = $1", id))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch updated guest")
		return
	}
	g.decryptPII()
	respond.JSON(w, http.StatusOK, toCheckedInItem(g))
}

// ─── Change unit (PATCH /api/guests/{id}/unit) ────────────────────────────────

func handleGuestPatchUnit(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	var body struct {
		UnitNumber string  `json:"unitNumber"`
		Reason     *string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.UnitNumber == "" {
		respond.Error(w, http.StatusBadRequest, "unitNumber is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	existing, found, err := getGuestRow(r, id)
	if err != nil || !found {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}

	// Check if new unit is available (allow same unit)
	if body.UnitNumber != existing.UnitNumber {
		var occupiedCount int
		if err = pool.QueryRow(r.Context(),
			`SELECT COUNT(*) FROM guests WHERE unit_number = $1 AND is_checked_in = true AND deleted_at IS NULL`,
			body.UnitNumber,
		).Scan(&occupiedCount); err == nil && occupiedCount > 0 {
			respond.Error(w, http.StatusBadRequest, fmt.Sprintf("Unit %s is not available", body.UnitNumber))
			return
		}
	}

	var returnedID string
	if err = pool.QueryRow(r.Context(),
		`UPDATE guests SET unit_number = $1 WHERE id = $2 AND deleted_at IS NULL RETURNING id`,
		body.UnitNumber, id,
	).Scan(&returnedID); err != nil {
		respond.Error(w, http.StatusBadRequest, "Failed to update guest unit")
		return
	}
	g, err := scanGuestRow(pool.QueryRow(r.Context(), guestSelectSQL+" WHERE id = $1", id))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch updated guest")
		return
	}
	g.decryptPII()
	respond.Success(w, map[string]any{"guest": toCheckedInItem(g)}, fmt.Sprintf("Guest moved to unit %s", body.UnitNumber))
}

// ─── Delete / archive (DELETE /api/guests/{id}) ───────────────────────────────

func handleGuestDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	var returnedID string
	if err = pool.QueryRow(r.Context(),
		`UPDATE guests SET is_archived = true, archived_at = NOW(), deleted_at = NOW()
		 WHERE id = $1 AND deleted_at IS NULL RETURNING id`, id,
	).Scan(&returnedID); err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	respond.Success(w, nil, "Guest archived successfully")
}

// ─── Write-off (POST /api/guests/{id}/write-off) ──────────────────────────────

func handleGuestWriteOff(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	var body struct {
		Amount    *string `json:"amount"`
		Reason    string  `json:"reason"`
		Collector *string `json:"collector"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Reason == "" {
		respond.Error(w, http.StatusBadRequest, "reason is required")
		return
	}

	user, _ := auth.UserFromContext(r.Context())
	collectorName := "staff"
	if body.Collector != nil && *body.Collector != "" {
		collectorName = *body.Collector
	} else if user.Username != nil && *user.Username != "" {
		collectorName = *user.Username
	} else if user.Email != "" {
		collectorName = user.Email
	}

	existing, found, err := getGuestRow(r, id)
	if err != nil || !found {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	if existing.IsBadDebt {
		respond.Error(w, http.StatusConflict, "Guest has already been written off as bad debt")
		return
	}

	// Resolve amount: use provided amount or outstanding balance
	amount := 0.0
	if body.Amount != nil && *body.Amount != "" {
		if v, err2 := strconv.ParseFloat(*body.Amount, 64); err2 == nil {
			amount = v
		}
	}
	if amount <= 0 {
		if v, err2 := strconv.ParseFloat(existing.OutstandingBalance, 64); err2 == nil {
			amount = v
		}
	}
	if amount <= 0 {
		respond.Error(w, http.StatusBadRequest, "No outstanding balance to write off")
		return
	}
	amountStr := fmt.Sprintf("%.2f", amount)

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Insert write-off ledger row (negative amount)
	negAmountStr := fmt.Sprintf("%.2f", -amount)
	var ledgerID string
	_ = pool.QueryRow(r.Context(),
		`INSERT INTO guest_payments (guest_id, property_id, amount, method, collector, kind, note, created_by)
		 VALUES ($1, $2, $3, NULL, $4, 'write_off', $5, $6) RETURNING id`,
		id, existing.PropertyID, negAmountStr, collectorName, body.Reason, user.ID,
	).Scan(&ledgerID)

	// Update guest: mark as bad debt, set isPaid=true, zero the outstanding balance
	var returnedID string
	now := time.Now()
	if err = pool.QueryRow(r.Context(),
		`UPDATE guests SET is_bad_debt = true, bad_debt_amount = $1, bad_debt_reason = $2,
		   bad_debt_at = $3, bad_debt_by = $4, is_paid = true, outstanding_balance = '0.00'
		 WHERE id = $5 AND deleted_at IS NULL RETURNING id`,
		amountStr, body.Reason, now, collectorName, id,
	).Scan(&returnedID); err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to record write-off")
		return
	}

	g, err := scanGuestRow(pool.QueryRow(r.Context(), guestSelectSQL+" WHERE id = $1", id))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch updated guest")
		return
	}
	g.decryptPII()

	respond.JSON(w, http.StatusOK, map[string]any{
		"success": true,
		"message": fmt.Sprintf("Wrote off RM%s for %s", amountStr, g.Name),
		"guest":   toCheckedInItem(g),
	})
}

// ─── Passport upload (POST /api/guests/{id}/passport) ─────────────────────────

func handleGuestPassportUpload(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	var body struct {
		PassportDocumentURL string `json:"passportDocumentUrl"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.PassportDocumentURL == "" {
		respond.Error(w, http.StatusBadRequest, "passportDocumentUrl is required")
		return
	}
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	type passportResult struct {
		GuestID             string     `json:"guestId"`
		PassportDocumentURL *string    `json:"passportDocumentUrl"`
		PassportUploadedAt  *time.Time `json:"passportUploadedAt"`
	}
	var res passportResult
	if err = pool.QueryRow(r.Context(),
		`UPDATE guests SET passport_document_url = $1, passport_uploaded_at = NOW()
		 WHERE id = $2 AND deleted_at IS NULL
		 RETURNING id, passport_document_url, passport_uploaded_at`,
		body.PassportDocumentURL, id,
	).Scan(&res.GuestID, &res.PassportDocumentURL, &res.PassportUploadedAt); err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	respond.JSON(w, http.StatusCreated, map[string]any{"success": true, "data": res})
}

// ─── PDPA withdraw consent (POST /api/guests/{id}/pdpa/withdraw-consent) ──────

func handleGuestPdpaWithdrawConsent(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	user, ok := auth.UserFromContext(r.Context())
	if !ok {
		respond.Error(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	if user.Role != "admin" {
		respond.Error(w, http.StatusUnauthorized, "Admin access required to withdraw consent for another guest")
		return
	}
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	// Check if already anonymized
	var name string
	if err = pool.QueryRow(r.Context(), `SELECT name FROM guests WHERE id = $1`, id).Scan(&name); err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	if name == "ANONYMIZED" {
		respond.JSON(w, http.StatusOK, map[string]any{
			"success": true, "message": "Guest data was already anonymized",
			"guestId": id, "alreadyAnonymized": true,
		})
		return
	}
	var returnedID string
	if err = pool.QueryRow(r.Context(),
		`UPDATE guests SET
		   name = 'ANONYMIZED', id_number = 'REDACTED',
		   phone_number = NULL, email = NULL, nationality = 'REDACTED',
		   emergency_contact = NULL, emergency_phone = NULL,
		   profile_photo_url = NULL, is_anonymized = true, anonymized_at = NOW()
		 WHERE id = $1 AND deleted_at IS NULL RETURNING id`, id,
	).Scan(&returnedID); err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to anonymize guest")
		return
	}
	respond.JSON(w, http.StatusOK, map[string]any{
		"success":      true,
		"message":      "Guest PII anonymized and consent withdrawal recorded",
		"guestId":      id,
		"anonymizedAt": time.Now().Format(time.RFC3339),
	})
}

// ─── Communication preferences (PUT /api/guests/{id}/communication-preferences) ─

func handleGuestCommPrefsUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")
	var body struct {
		EmailOptIn             *bool `json:"emailOptIn"`
		SmsOptIn               *bool `json:"smsOptIn"`
		WhatsappOptIn          *bool `json:"whatsappOptIn"`
		ReminderNotifications  *bool `json:"reminderNotifications"`
		PromotionalEmails      *bool `json:"promotionalEmails"`
		MarketingEmails        *bool `json:"marketingEmails"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	// Ensure guest exists and get its propertyId
	existing, found, err := getGuestRow(r, id)
	if err != nil || !found {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	propertyID := existing.PropertyID
	if propertyID == "" {
		propertyID = "pelangi"
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Build dynamic upsert
	insertCols := []string{"guest_id", "property_id"}
	insertPhs := []string{"$1", "$2"}
	conflictSets := []string{}
	args := []any{id, propertyID}
	n := 3

	addPref := func(col string, val *bool) {
		if val != nil {
			insertCols = append(insertCols, col)
			insertPhs = append(insertPhs, fmt.Sprintf("$%d", n))
			args = append(args, *val)
			conflictSets = append(conflictSets, fmt.Sprintf("%s = EXCLUDED.%s", col, col))
			n++
		}
	}

	addPref("email_opt_in", body.EmailOptIn)
	addPref("sms_opt_in", body.SmsOptIn)
	addPref("whatsapp_opt_in", body.WhatsappOptIn)
	addPref("reminder_notifications", body.ReminderNotifications)
	addPref("promotional_emails", body.PromotionalEmails)
	addPref("marketing_emails", body.MarketingEmails)

	// Always update last_updated on conflict
	conflictSets = append(conflictSets, "last_updated = NOW()")
	insertCols = append(insertCols, "last_updated")
	insertPhs = append(insertPhs, "NOW()")

	sql := fmt.Sprintf(
		`INSERT INTO guest_communication_preferences (%s) VALUES (%s)
		 ON CONFLICT (guest_id) DO UPDATE SET %s
		 RETURNING *`,
		strings.Join(insertCols, ", "),
		strings.Join(insertPhs, ", "),
		strings.Join(conflictSets, ", "),
	)

	rows, err := pool.Query(r.Context(), sql, args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to update preferences")
		return
	}
	defer rows.Close()

	// Return the raw row as a map for compatibility
	if rows.Next() {
		vals, err2 := rows.Values()
		if err2 != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to read preferences")
			return
		}
		fields := rows.FieldDescriptions()
		result := make(map[string]any, len(fields))
		for i, fd := range fields {
			// Convert snake_case to camelCase for JSON
			result[snakeToCamel(string(fd.Name))] = vals[i]
		}
		respond.JSON(w, http.StatusOK, result)
		return
	}
	respond.Error(w, http.StatusInternalServerError, "No result from upsert")
}

// snakeToCamel converts snake_case to camelCase.
func snakeToCamel(s string) string {
	parts := strings.Split(s, "_")
	for i := 1; i < len(parts); i++ {
		if len(parts[i]) > 0 {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

// ─── Profile patch (PATCH /api/guests/profiles/{idNumber}) ───────────────────

func handleGuestProfilePatch(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	idNumber := r.PathValue("idNumber")
	if idNumber == "" {
		respond.Error(w, http.StatusBadRequest, "idNumber is required")
		return
	}
	var body struct {
		IsBlacklisted *bool   `json:"isBlacklisted"`
		BlacklistNote *string `json:"blacklistNote"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	user, _ := auth.UserFromContext(r.Context())
	var updatedBy string
	if user.Username != nil && *user.Username != "" {
		updatedBy = *user.Username
	} else if user.Email != "" {
		updatedBy = user.Email
	} else {
		updatedBy = "staff"
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	if body.IsBlacklisted != nil {
		val := "false"
		if *body.IsBlacklisted {
			val = "true"
		}
		_, _ = pool.Exec(r.Context(),
			`INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
			 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
			"blacklist:"+idNumber, val, updatedBy,
		)
	}
	if body.BlacklistNote != nil {
		_, _ = pool.Exec(r.Context(),
			`INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
			 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
			"blacklistNote:"+idNumber, *body.BlacklistNote, updatedBy,
		)
	}
	respond.Success(w, map[string]any{}, "Profile updated successfully")
}

// ─── PDPA cron (POST /api/guests/cron/anonymize-guests) ──────────────────────

func handleGuestCronAnonymize(w http.ResponseWriter, r *http.Request) {
	secret := os.Getenv("CRON_SECRET")
	if secret == "" || r.Header.Get("x-cron-secret") != secret {
		respond.Error(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	retentionDays := 2555
	if v := os.Getenv("PDPA_RETENTION_DAYS"); v != "" {
		if d, err := strconv.Atoi(v); err == nil {
			retentionDays = d
		}
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	rows, err := pool.Query(r.Context(),
		`SELECT id FROM guests
		 WHERE checkout_time IS NOT NULL AND checkout_time < $1
		   AND name != 'ANONYMIZED' AND deleted_at IS NULL`,
		cutoff,
	)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Query failed")
		return
	}
	var eligible []string
	for rows.Next() {
		var id string
		if e := rows.Scan(&id); e == nil {
			eligible = append(eligible, id)
		}
	}
	rows.Close()

	anonymized := 0
	skipped := 0
	for _, guestID := range eligible {
		_, err2 := pool.Exec(r.Context(),
			`UPDATE guests SET
			   name = 'ANONYMIZED', id_number = 'REDACTED',
			   phone_number = NULL, email = NULL, nationality = 'REDACTED',
			   emergency_contact = NULL, emergency_phone = NULL,
			   profile_photo_url = NULL
			 WHERE id = $1 AND name != 'ANONYMIZED'`,
			guestID,
		)
		if err2 != nil {
			log.Printf("[pdpa-cron] failed to anonymize guest %s: %v", guestID, err2)
			skipped++
		} else {
			anonymized++
		}
	}
	respond.JSON(w, http.StatusOK, map[string]any{"anonymized": anonymized, "skipped": skipped})
}
