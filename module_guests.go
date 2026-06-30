package main

// Ports the two highest-traffic read endpoints from server/routes/guests.ts.
// All mutation endpoints, history, profiles, write-off, cron, etc. remain on
// Node and are transparently proxied by the catch-all.
//
// Ported:
//   GET /api/guests/checked-in  — live dashboard feed (no auth, all fields)
//   GET /api/guests             — staff list (auth, paginated, search, redacted)

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/encryption"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Exact paths must be registered before wildcard patterns so Go 1.22 mux
		// picks the correct handler (exact > pattern precedence).
		mux.HandleFunc("GET /api/guests/checked-in", handleGuestsCheckedIn)
		mux.HandleFunc("GET /api/guests/checkout-today", handleGuestsCheckoutToday)
		mux.HandleFunc("GET /api/guests/history", handleGuestHistory)
		mux.Handle("GET /api/guests/recent-checkouts", auth.Middleware(http.HandlerFunc(handleGuestsRecentCheckouts)))
		mux.Handle("GET /api/guests/undo-recent-checkout", auth.Middleware(http.HandlerFunc(handleGuestsUndoRecentCheckout)))
		mux.Handle("GET /api/guests/{id}/stay-history", auth.Middleware(http.HandlerFunc(handleGuestStayHistory)))
		mux.Handle("GET /api/guests", auth.Middleware(http.HandlerFunc(handleGuestsList)))
		mux.Handle("GET /api/guests/{id}", auth.Middleware(http.HandlerFunc(handleGuestByID)))
	})
}

// ─── Pagination ───────────────────────────────────────────────────────────

// guestPagMeta mirrors the PaginatedResponse pagination sub-object from paginate.ts.
type guestPagMeta struct {
	Page       int  `json:"page"`
	Limit      int  `json:"limit"`
	Total      int  `json:"total"`
	TotalPages int  `json:"totalPages"`
	HasMore    bool `json:"hasMore"`
}

// pagGuests paginates a slice in-process, matching the Node paginate() helper.
func pagGuests[T any](items []T, page, limit int) ([]T, guestPagMeta) {
	total := len(items)
	if total == 0 {
		return []T{}, guestPagMeta{Page: page, Limit: limit, Total: 0, TotalPages: 1, HasMore: false}
	}
	totalPages := (total + limit - 1) / limit
	start := (page - 1) * limit
	if start >= total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	meta := guestPagMeta{
		Page:       page,
		Limit:      limit,
		Total:      total,
		TotalPages: totalPages,
		HasMore:    page < totalPages,
	}
	return items[start:end], meta
}

// ─── DB row (scan target) ─────────────────────────────────────────────────

// guestRow holds every column from the guests table in schema-definition order.
// PII fields (phoneNumber, email, idNumber) are stored raw (encrypted) and
// decrypted after scanning.
type guestRow struct {
	ID                   string
	Name                 string
	UnitNumber           string
	PropertyID           string
	CheckinTime          time.Time
	CheckoutTime         *time.Time
	ExpectedCheckoutDate unitDate // reuse date scanner from module_units.go
	IsCheckedIn          bool
	PaymentAmount        *string
	PaymentMethod        *string
	PaymentCollector     *string
	IsPaid               bool
	DepositAmount        *string
	DepositPaid          bool
	Notes                *string
	Gender               *string
	Nationality          *string
	PhoneNumber          *string // encrypted
	Email                *string // encrypted
	IdNumber             *string // encrypted
	EmergencyContact     *string
	EmergencyPhone       *string
	Age                  *string
	ProfilePhotoURL      *string
	PassportDocumentURL  *string
	PassportUploadedAt   *time.Time
	PassportExpiryDate   unitDate
	SelfCheckinToken     *string
	Status               *string
	AlertSettings        *string
	IsArchived           bool
	ArchivedAt           *time.Time
	IsAnonymized         bool
	AnonymizedAt         *time.Time
	RepeatGuestID        *string
	DeletedAt            *time.Time
	EncryptionKeyVersion string
	IsBadDebt            bool
	BadDebtAmount        *string
	BadDebtReason        *string
	BadDebtAt            *time.Time
	BadDebtBy            *string
	OutstandingBalance   string // scanned as text via ::text cast
	LastReminderAt       *time.Time
	ReminderCount        int
	CollectionsStage     string
}

// decryptPII decrypts the three PII fields in-place.
func (g *guestRow) decryptPII() {
	g.PhoneNumber = encryption.DecryptField(g.PhoneNumber)
	g.Email = encryption.DecryptField(g.Email)
	g.IdNumber = encryption.DecryptField(g.IdNumber)
}

const guestSelectSQL = `
SELECT
	id, name, unit_number, property_id, checkin_time, checkout_time,
	expected_checkout_date, is_checked_in, payment_amount, payment_method,
	payment_collector, is_paid, deposit_amount, deposit_paid, notes,
	gender, nationality, phone_number, email, id_number,
	emergency_contact, emergency_phone, age, profile_photo_url,
	passport_document_url, passport_uploaded_at, passport_expiry_date,
	self_checkin_token, status, alert_settings, is_archived, archived_at,
	is_anonymized, anonymized_at, repeat_guest_id, deleted_at,
	encryption_key_version, is_bad_debt, bad_debt_amount, bad_debt_reason,
	bad_debt_at, bad_debt_by, outstanding_balance::text, last_reminder_at,
	reminder_count, collections_stage
FROM guests`

func scanGuestRow(rows interface{ Scan(...any) error }) (guestRow, error) {
	var g guestRow
	return g, rows.Scan(
		&g.ID, &g.Name, &g.UnitNumber, &g.PropertyID, &g.CheckinTime, &g.CheckoutTime,
		&g.ExpectedCheckoutDate, &g.IsCheckedIn, &g.PaymentAmount, &g.PaymentMethod,
		&g.PaymentCollector, &g.IsPaid, &g.DepositAmount, &g.DepositPaid, &g.Notes,
		&g.Gender, &g.Nationality, &g.PhoneNumber, &g.Email, &g.IdNumber,
		&g.EmergencyContact, &g.EmergencyPhone, &g.Age, &g.ProfilePhotoURL,
		&g.PassportDocumentURL, &g.PassportUploadedAt, &g.PassportExpiryDate,
		&g.SelfCheckinToken, &g.Status, &g.AlertSettings, &g.IsArchived, &g.ArchivedAt,
		&g.IsAnonymized, &g.AnonymizedAt, &g.RepeatGuestID, &g.DeletedAt,
		&g.EncryptionKeyVersion, &g.IsBadDebt, &g.BadDebtAmount, &g.BadDebtReason,
		&g.BadDebtAt, &g.BadDebtBy, &g.OutstandingBalance, &g.LastReminderAt,
		&g.ReminderCount, &g.CollectionsStage,
	)
}

// ─── Response types ───────────────────────────────────────────────────────

// guestCheckedInItem is the full guest shape returned by /checked-in.
// No field redaction — matches Node which calls res.json(paginatedGuests) directly.
// Field order matches the Drizzle column declaration order for JSON parity.
type guestCheckedInItem struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	UnitNumber           string     `json:"unitNumber"`
	PropertyID           string     `json:"propertyId"`
	CheckinTime          time.Time  `json:"checkinTime"`
	CheckoutTime         *time.Time `json:"checkoutTime"`
	ExpectedCheckoutDate unitDate   `json:"expectedCheckoutDate"`
	IsCheckedIn          bool       `json:"isCheckedIn"`
	PaymentAmount        *string    `json:"paymentAmount"`
	PaymentMethod        *string    `json:"paymentMethod"`
	PaymentCollector     *string    `json:"paymentCollector"`
	IsPaid               bool       `json:"isPaid"`
	DepositAmount        *string    `json:"depositAmount"`
	DepositPaid          bool       `json:"depositPaid"`
	Notes                *string    `json:"notes"`
	Gender               *string    `json:"gender"`
	Nationality          *string    `json:"nationality"`
	PhoneNumber          *string    `json:"phoneNumber"`
	Email                *string    `json:"email"`
	IdNumber             *string    `json:"idNumber"`
	EmergencyContact     *string    `json:"emergencyContact"`
	EmergencyPhone       *string    `json:"emergencyPhone"`
	Age                  *string    `json:"age"`
	ProfilePhotoURL      *string    `json:"profilePhotoUrl"`
	PassportDocumentURL  *string    `json:"passportDocumentUrl"`
	PassportUploadedAt   *time.Time `json:"passportUploadedAt"`
	PassportExpiryDate   unitDate   `json:"passportExpiryDate"`
	SelfCheckinToken     *string    `json:"selfCheckinToken"`
	Status               *string    `json:"status"`
	AlertSettings        *string    `json:"alertSettings"`
	IsArchived           bool       `json:"isArchived"`
	ArchivedAt           *time.Time `json:"archivedAt"`
	IsAnonymized         bool       `json:"isAnonymized"`
	AnonymizedAt         *time.Time `json:"anonymizedAt"`
	RepeatGuestID        *string    `json:"repeatGuestId"`
	DeletedAt            *time.Time `json:"deletedAt"`
	EncryptionKeyVersion string     `json:"encryptionKeyVersion"`
	IsBadDebt            bool       `json:"isBadDebt"`
	BadDebtAmount        *string    `json:"badDebtAmount"`
	BadDebtReason        *string    `json:"badDebtReason"`
	BadDebtAt            *time.Time `json:"badDebtAt"`
	BadDebtBy            *string    `json:"badDebtBy"`
	OutstandingBalance   string     `json:"outstandingBalance"`
	LastReminderAt       *time.Time `json:"lastReminderAt"`
	ReminderCount        int        `json:"reminderCount"`
	CollectionsStage     string     `json:"collectionsStage"`
}

// guestListItem is the redacted guest shape returned by GET /api/guests.
// Omitted (vs guestCheckedInItem): selfCheckinToken, isArchived, isAnonymized,
// anonymizedAt, deletedAt — matching GUEST_REDACTED_FIELDS in fieldRedaction.ts.
// idNumber is masked to last-4 characters.
type guestListItem struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	UnitNumber           string     `json:"unitNumber"`
	PropertyID           string     `json:"propertyId"`
	CheckinTime          time.Time  `json:"checkinTime"`
	CheckoutTime         *time.Time `json:"checkoutTime"`
	ExpectedCheckoutDate unitDate   `json:"expectedCheckoutDate"`
	IsCheckedIn          bool       `json:"isCheckedIn"`
	PaymentAmount        *string    `json:"paymentAmount"`
	PaymentMethod        *string    `json:"paymentMethod"`
	PaymentCollector     *string    `json:"paymentCollector"`
	IsPaid               bool       `json:"isPaid"`
	DepositAmount        *string    `json:"depositAmount"`
	DepositPaid          bool       `json:"depositPaid"`
	Notes                *string    `json:"notes"`
	Gender               *string    `json:"gender"`
	Nationality          *string    `json:"nationality"`
	PhoneNumber          *string    `json:"phoneNumber"`
	Email                *string    `json:"email"`
	IdNumber             *string    `json:"idNumber"` // masked
	EmergencyContact     *string    `json:"emergencyContact"`
	EmergencyPhone       *string    `json:"emergencyPhone"`
	Age                  *string    `json:"age"`
	ProfilePhotoURL      *string    `json:"profilePhotoUrl"`
	PassportDocumentURL  *string    `json:"passportDocumentUrl"`
	PassportUploadedAt   *time.Time `json:"passportUploadedAt"`
	PassportExpiryDate   unitDate   `json:"passportExpiryDate"`
	// selfCheckinToken omitted
	Status               *string    `json:"status"`
	AlertSettings        *string    `json:"alertSettings"`
	// isArchived, isAnonymized, anonymizedAt, deletedAt omitted
	ArchivedAt           *time.Time `json:"archivedAt"`
	RepeatGuestID        *string    `json:"repeatGuestId"`
	EncryptionKeyVersion string     `json:"encryptionKeyVersion"`
	IsBadDebt            bool       `json:"isBadDebt"`
	BadDebtAmount        *string    `json:"badDebtAmount"`
	BadDebtReason        *string    `json:"badDebtReason"`
	BadDebtAt            *time.Time `json:"badDebtAt"`
	BadDebtBy            *string    `json:"badDebtBy"`
	OutstandingBalance   string     `json:"outstandingBalance"`
	LastReminderAt       *time.Time `json:"lastReminderAt"`
	ReminderCount        int        `json:"reminderCount"`
	CollectionsStage     string     `json:"collectionsStage"`
}

// maskIDNumber applies Node's idNumber masking: Xs + last 4 chars.
func maskIDNumber(id *string) *string {
	if id == nil || *id == "" {
		return id
	}
	s := *id
	var masked string
	if len(s) > 4 {
		masked = strings.Repeat("X", len(s)-4) + s[len(s)-4:]
	} else {
		masked = "XXXX"
	}
	return &masked
}

// toCheckedInItem converts a scanned (and decrypted) guestRow to the full response type.
func toCheckedInItem(g guestRow) guestCheckedInItem {
	return guestCheckedInItem{
		ID: g.ID, Name: g.Name, UnitNumber: g.UnitNumber, PropertyID: g.PropertyID,
		CheckinTime: g.CheckinTime, CheckoutTime: g.CheckoutTime,
		ExpectedCheckoutDate: g.ExpectedCheckoutDate, IsCheckedIn: g.IsCheckedIn,
		PaymentAmount: g.PaymentAmount, PaymentMethod: g.PaymentMethod,
		PaymentCollector: g.PaymentCollector, IsPaid: g.IsPaid,
		DepositAmount: g.DepositAmount, DepositPaid: g.DepositPaid,
		Notes: g.Notes, Gender: g.Gender, Nationality: g.Nationality,
		PhoneNumber: g.PhoneNumber, Email: g.Email, IdNumber: g.IdNumber,
		EmergencyContact: g.EmergencyContact, EmergencyPhone: g.EmergencyPhone,
		Age: g.Age, ProfilePhotoURL: g.ProfilePhotoURL,
		PassportDocumentURL: g.PassportDocumentURL, PassportUploadedAt: g.PassportUploadedAt,
		PassportExpiryDate: g.PassportExpiryDate, SelfCheckinToken: g.SelfCheckinToken,
		Status: g.Status, AlertSettings: g.AlertSettings,
		IsArchived: g.IsArchived, ArchivedAt: g.ArchivedAt,
		IsAnonymized: g.IsAnonymized, AnonymizedAt: g.AnonymizedAt,
		RepeatGuestID: g.RepeatGuestID, DeletedAt: g.DeletedAt,
		EncryptionKeyVersion: g.EncryptionKeyVersion,
		IsBadDebt: g.IsBadDebt, BadDebtAmount: g.BadDebtAmount,
		BadDebtReason: g.BadDebtReason, BadDebtAt: g.BadDebtAt, BadDebtBy: g.BadDebtBy,
		OutstandingBalance: g.OutstandingBalance, LastReminderAt: g.LastReminderAt,
		ReminderCount: g.ReminderCount, CollectionsStage: g.CollectionsStage,
	}
}

// toListItem converts a scanned guestRow to the redacted list response type.
func toListItem(g guestRow) guestListItem {
	return guestListItem{
		ID: g.ID, Name: g.Name, UnitNumber: g.UnitNumber, PropertyID: g.PropertyID,
		CheckinTime: g.CheckinTime, CheckoutTime: g.CheckoutTime,
		ExpectedCheckoutDate: g.ExpectedCheckoutDate, IsCheckedIn: g.IsCheckedIn,
		PaymentAmount: g.PaymentAmount, PaymentMethod: g.PaymentMethod,
		PaymentCollector: g.PaymentCollector, IsPaid: g.IsPaid,
		DepositAmount: g.DepositAmount, DepositPaid: g.DepositPaid,
		Notes: g.Notes, Gender: g.Gender, Nationality: g.Nationality,
		PhoneNumber: g.PhoneNumber, Email: g.Email, IdNumber: maskIDNumber(g.IdNumber),
		EmergencyContact: g.EmergencyContact, EmergencyPhone: g.EmergencyPhone,
		Age: g.Age, ProfilePhotoURL: g.ProfilePhotoURL,
		PassportDocumentURL: g.PassportDocumentURL, PassportUploadedAt: g.PassportUploadedAt,
		PassportExpiryDate: g.PassportExpiryDate,
		// selfCheckinToken, isArchived, isAnonymized, anonymizedAt, deletedAt: omitted
		Status: g.Status, AlertSettings: g.AlertSettings, ArchivedAt: g.ArchivedAt,
		RepeatGuestID: g.RepeatGuestID, EncryptionKeyVersion: g.EncryptionKeyVersion,
		IsBadDebt: g.IsBadDebt, BadDebtAmount: g.BadDebtAmount,
		BadDebtReason: g.BadDebtReason, BadDebtAt: g.BadDebtAt, BadDebtBy: g.BadDebtBy,
		OutstandingBalance: g.OutstandingBalance, LastReminderAt: g.LastReminderAt,
		ReminderCount: g.ReminderCount, CollectionsStage: g.CollectionsStage,
	}
}

// ─── Handlers ─────────────────────────────────────────────────────────────

// handleGuestsCheckedIn ports GET /api/guests/checked-in.
// No auth required (matches Node). Returns full guest data (no redaction).
func handleGuestsCheckedIn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get checked-in guests")
		return
	}

	q := guestSelectSQL + ` WHERE is_checked_in = true AND is_archived = false AND deleted_at IS NULL`
	rows, err := pool.Query(r.Context(), q)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get checked-in guests")
		return
	}
	defer rows.Close()

	var all []guestCheckedInItem
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get checked-in guests")
			return
		}
		g.decryptPII()
		all = append(all, toCheckedInItem(g))
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get checked-in guests")
		return
	}

	// Pagination (mirrors Node: page in app after fetching all)
	page, limit := 1, 0 // limit=0 means no pagination (return all)
	if p := r.URL.Query().Get("page"); p != "" {
		if n, err := parseInt(p); err == nil {
			page = n
		}
	}
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := parseInt(l); err == nil {
			limit = n
		}
	}

	if limit > 0 {
		slice, meta := pagGuests(all, page, limit)
		respond.JSON(w, http.StatusOK, map[string]any{"data": slice, "pagination": meta})
	} else {
		// No pagination requested: match Node's no-pagination response shape
		total := len(all)
		meta := guestPagMeta{Page: 1, Limit: total, Total: total, TotalPages: 1, HasMore: false}
		if all == nil {
			all = []guestCheckedInItem{}
		}
		respond.JSON(w, http.StatusOK, map[string]any{"data": all, "pagination": meta})
	}
}

// handleGuestsList ports GET /api/guests.
// Requires auth. Paginates in-process, filters by property, applies search and
// field redaction — matching the Node route handler exactly.
func handleGuestsList(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guests")
		return
	}

	q := guestSelectSQL + ` WHERE is_archived = false AND deleted_at IS NULL`
	rows, err := pool.Query(r.Context(), q)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guests")
		return
	}
	defer rows.Close()

	var all []guestRow
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get guests")
			return
		}
		g.decryptPII()
		all = append(all, g)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guests")
		return
	}

	// Property isolation — matches: !g.propertyId || g.propertyId === currentProperty
	currentProp := encryption.CurrentProperty()
	filtered := all[:0]
	for _, g := range all {
		if g.PropertyID == "" || g.PropertyID == currentProp {
			filtered = append(filtered, g)
		}
	}
	all = filtered

	// Pagination params
	page, limit := 1, 50
	if p := r.URL.Query().Get("page"); p != "" {
		if n, err := parseInt(p); err == nil {
			page = n
		}
	}
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := parseInt(l); err == nil {
			limit = n
		}
	}

	// Paginate first (matches Node: storage.getAllGuests already paginates, then search filters)
	slice, meta := pagGuests(all, page, limit)

	// Client-side search on the paginated slice (matches Node's order of operations)
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	var items []guestListItem
	for _, g := range slice {
		if search != "" {
			q := strings.ToLower(search)
			name := strings.ToLower(g.Name)
			id := strings.ToLower(ptrStr(g.IdNumber))
			unit := strings.ToLower(g.UnitNumber)
			if !strings.Contains(name, q) && !strings.Contains(id, q) && !strings.Contains(unit, q) {
				continue
			}
		}
		items = append(items, toListItem(g))
	}
	if items == nil {
		items = []guestListItem{}
	}

	respond.JSON(w, http.StatusOK, map[string]any{"data": items, "pagination": meta})
}

// handleGuestByID ports GET /api/guests/:id.
// Auth required. Returns the guest with field redaction (no selfCheckinToken,
// no internal flags) and masked idNumber — matching Node's redactGuestFields().
func handleGuestByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		respond.Error(w, http.StatusBadRequest, "Guest ID required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guest")
		return
	}

	q := guestSelectSQL + ` WHERE id = $1 AND deleted_at IS NULL LIMIT 1`
	rows, err := pool.Query(r.Context(), q, id)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guest")
		return
	}
	defer rows.Close()

	if !rows.Next() {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	g, err := scanGuestRow(rows)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guest")
		return
	}
	g.decryptPII()
	respond.JSON(w, http.StatusOK, toListItem(g))
}

// handleGuestsRecentCheckouts ports GET /api/guests/recent-checkouts.
// Auth required. Returns the 10 most recently checked-out guests, newest first.
func handleGuestsRecentCheckouts(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get recent checkouts")
		return
	}

	q := guestSelectSQL + `
		WHERE is_checked_in = false
		  AND checkout_time IS NOT NULL
		  AND is_archived = false
		  AND deleted_at IS NULL
		ORDER BY checkout_time DESC
		LIMIT 10`
	rows, err := pool.Query(r.Context(), q)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get recent checkouts")
		return
	}
	defer rows.Close()

	var guests []guestListItem
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get recent checkouts")
			return
		}
		g.decryptPII()
		guests = append(guests, toListItem(g))
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get recent checkouts")
		return
	}
	if guests == nil {
		guests = []guestListItem{}
	}

	// Node returns: { success:true, data: { guests: [...] } }
	respond.Success(w, map[string]any{"guests": guests}, "Recent checkouts retrieved")
}

// handleGuestHistory ports GET /api/guests/history.
// No auth (matches Node — security middleware only). Returns checked-out, non-archived
// guests with optional search / nationality / unit filters and sort.
//
// sortBy=unitNumber triggers in-memory natural sort (same as Node) because SQL
// ORDER BY treats C10 before C2; all other sortBy values use SQL ORDER BY.
func handleGuestHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, limit := 1, 20
	if p, err := parseInt(q.Get("page")); err == nil && p > 0 {
		page = p
	}
	if l, err := parseInt(q.Get("limit")); err == nil && l > 0 {
		limit = l
	}
	sortBy := q.Get("sortBy")
	if sortBy == "" {
		sortBy = "checkoutTime"
	}
	sortOrder := q.Get("sortOrder")
	if sortOrder != "asc" {
		sortOrder = "desc"
	}
	search := strings.TrimSpace(q.Get("search"))
	nationality := q.Get("nationality")
	unit := q.Get("unit")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guest history")
		return
	}

	// Build WHERE clause — base condition + optional filters
	where := `is_checked_in = false AND is_archived = false AND deleted_at IS NULL`
	var args []any
	n := 1
	if search != "" {
		like := "%" + search + "%"
		where += ` AND (name ILIKE $` + itoa(n) +
			` OR phone_number ILIKE $` + itoa(n+1) +
			` OR email ILIKE $` + itoa(n+2) +
			` OR id_number ILIKE $` + itoa(n+3) + `)`
		args = append(args, like, like, like, like)
		n += 4
	}
	if nationality != "" {
		where += ` AND nationality = $` + itoa(n)
		args = append(args, nationality)
		n++
	}
	if unit != "" {
		where += ` AND unit_number = $` + itoa(n)
		args = append(args, unit)
	}

	// unitNumber sort: fetch all, sort in memory (natural order), then paginate
	if sortBy == "unitNumber" {
		rows, err := pool.Query(r.Context(), guestSelectSQL+` WHERE `+where, args...)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get guest history")
			return
		}
		defer rows.Close()
		var all []guestRow
		for rows.Next() {
			g, err := scanGuestRow(rows)
			if err != nil {
				respond.Error(w, http.StatusInternalServerError, "Failed to get guest history")
				return
			}
			g.decryptPII()
			all = append(all, g)
		}
		if rows.Err() != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get guest history")
			return
		}
		// Natural sort: extract prefix + numeric suffix, e.g. "C1"→(C,1), "C10"→(C,10)
		unitRe := regexp.MustCompile(`(?i)^([A-Za-z]+)-?(\d+)$`)
		parseUnit := func(s string) (string, int) {
			m := unitRe.FindStringSubmatch(s)
			if m == nil {
				return s, 0
			}
			num := 0
			for _, c := range m[2] {
				num = num*10 + int(c-'0')
			}
			return strings.ToUpper(m[1]), num
		}
		sort.SliceStable(all, func(i, j int) bool {
			pi, ni := parseUnit(all[i].UnitNumber)
			pj, nj := parseUnit(all[j].UnitNumber)
			var less bool
			if pi != pj {
				less = pi < pj
			} else {
				less = ni < nj
			}
			if sortOrder == "desc" {
				return !less
			}
			return less
		})
		total := len(all)
		totalPages := (total + limit - 1) / limit
		if totalPages == 0 {
			totalPages = 1
		}
		start := (page - 1) * limit
		if start > total {
			start = total
		}
		end := start + limit
		if end > total {
			end = total
		}
		items := []guestCheckedInItem{}
		for _, g := range all[start:end] {
			items = append(items, toCheckedInItem(g))
		}
		meta := guestPagMeta{
			Page: page, Limit: limit, Total: total,
			TotalPages: totalPages, HasMore: page < totalPages,
		}
		respond.JSON(w, http.StatusOK, map[string]any{"data": items, "pagination": meta})
		return
	}

	// SQL ORDER BY path — run COUNT + data in parallel
	orderCol := map[string]string{
		"name":         "name",
		"checkinTime":  "checkin_time",
		"checkoutTime": "checkout_time",
	}[sortBy]
	if orderCol == "" {
		orderCol = "checkout_time"
	}
	orderDir := "DESC"
	if sortOrder == "asc" {
		orderDir = "ASC"
	}

	type countResult struct {
		n   int
		err error
	}
	countCh := make(chan countResult, 1)
	countArgs := append([]any{}, args...) // copy before goroutine captures
	go func() {
		var cnt int
		err := pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM guests WHERE `+where, countArgs...).Scan(&cnt)
		countCh <- countResult{cnt, err}
	}()

	offset := (page - 1) * limit
	dataArgs := append(append([]any{}, args...), limit, offset)
	rows, err := pool.Query(r.Context(),
		guestSelectSQL+` WHERE `+where+
			` ORDER BY `+orderCol+` `+orderDir+
			` LIMIT $`+itoa(len(dataArgs)-1)+` OFFSET $`+itoa(len(dataArgs)),
		dataArgs...,
	)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guest history")
		return
	}
	defer rows.Close()
	items := []guestCheckedInItem{}
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get guest history")
			return
		}
		g.decryptPII()
		items = append(items, toCheckedInItem(g))
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guest history")
		return
	}
	cr := <-countCh
	if cr.err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get guest history")
		return
	}
	total := cr.n
	totalPages := (total + limit - 1) / limit
	if totalPages == 0 {
		totalPages = 1
	}
	respond.JSON(w, http.StatusOK, map[string]any{
		"data": items,
		"pagination": guestPagMeta{
			Page: page, Limit: limit, Total: total,
			TotalPages: totalPages, HasMore: page < totalPages,
		},
	})
}

// handleGuestsCheckoutToday ports GET /api/guests/checkout-today.
// No auth (matches Node). Returns guests whose expected checkout date is today.
func handleGuestsCheckoutToday(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get checkout-today guests")
		return
	}

	// expected_checkout_date is stored as a date column; cast to text for comparison.
	today := time.Now().UTC().Format("2006-01-02")
	q := guestSelectSQL + `
		WHERE is_checked_in = true
		  AND is_archived = false
		  AND deleted_at IS NULL
		  AND expected_checkout_date::text = $1`
	rows, err := pool.Query(r.Context(), q, today)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get checkout-today guests")
		return
	}
	defer rows.Close()

	var result []guestCheckedInItem
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get checkout-today guests")
			return
		}
		g.decryptPII()
		result = append(result, toCheckedInItem(g))
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get checkout-today guests")
		return
	}
	if result == nil {
		result = []guestCheckedInItem{}
	}
	respond.JSON(w, http.StatusOK, result)
}

// handleGuestStayHistory ports GET /api/guests/:id/stay-history.
// Auth required. Returns all stays where id=$1 OR repeat_guest_id=$1.
// Response: res.json({ stays: [...] }) — no sendSuccess envelope.
func handleGuestStayHistory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get stay history")
		return
	}

	q := guestSelectSQL + `
		WHERE (id = $1 OR repeat_guest_id = $1)
		ORDER BY checkin_time DESC`
	rows, err := pool.Query(r.Context(), q, id)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get stay history")
		return
	}
	defer rows.Close()

	var stays []guestCheckedInItem
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get stay history")
			return
		}
		g.decryptPII()
		stays = append(stays, toCheckedInItem(g))
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get stay history")
		return
	}
	if stays == nil {
		stays = []guestCheckedInItem{}
	}
	respond.JSON(w, http.StatusOK, map[string]any{"stays": stays})
}

// handleGuestsUndoRecentCheckout ports GET /api/guests/undo-recent-checkout.
// Auth required. Returns the most recently checked-out guest for undo confirmation.
// Response: respond.Success envelope with { guest: <guestCheckedInItem> }.
func handleGuestsUndoRecentCheckout(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get recent checkout")
		return
	}
	row := pool.QueryRow(r.Context(), guestSelectSQL+`
		WHERE is_checked_in = false AND is_archived = false AND deleted_at IS NULL
		  AND checkout_time IS NOT NULL
		ORDER BY checkout_time DESC LIMIT 1`)
	g, err := scanGuestRow(row)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "No recently checked-out guest found")
		return
	}
	g.decryptPII()
	respond.Success(w, map[string]any{"guest": toCheckedInItem(g)}, "Recent checkout found")
}

// ─── Helpers ──────────────────────────────────────────────────────────────

func parseInt(s string) (int, error) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, &parseIntErr{s}
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

type parseIntErr struct{ s string }

func (e *parseIntErr) Error() string { return "not an int: " + e.s }

func ptrStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
