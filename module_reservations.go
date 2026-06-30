package main

// Ports GET /api/reservations from server/routes/reservations.ts.
//
// Mutation endpoints (POST, PATCH, DELETE, cancel, etc.) remain on Node.
//
// Logic mirrors DbReservationQueries.getReservations():
//   - Soft-delete filter: deleted_at IS NULL
//   - Filters: status, dateFrom (≥check_in_date), dateTo (≤check_in_date),
//     unitNumber, source, search (ILIKE on guestName/confirmationNumber/guestPhone/guestEmail)
//   - Order: check_in_date DESC
//   - Pagination: optional (page + limit query params)
//   - Response: { data: [...], pagination: { page, limit, total, totalPages, hasMore } }
//   - No sendSuccess envelope — plain res.json(result)
//
// Redacted fields (payment_token, banking_details, etc.) don't exist in the
// current schema so the redaction step is a no-op; omit those columns from SELECT.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/encryption"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Specific sub-paths registered before the wildcard /{id} patterns
		mux.Handle("GET /api/reservations/arrivals/today", auth.Middleware(http.HandlerFunc(handleReservationsArrivalsToday)))
		mux.Handle("GET /api/reservations/upcoming", auth.Middleware(http.HandlerFunc(handleReservationsUpcoming)))
		mux.Handle("GET /api/reservations/availability", auth.Middleware(http.HandlerFunc(handleReservationsAvailability)))
		mux.Handle("GET /api/reservations/confirmation/{num}", auth.Middleware(http.HandlerFunc(handleReservationByConfirmation)))
		mux.Handle("GET /api/reservations/{id}", auth.Middleware(http.HandlerFunc(handleReservationByID)))
		mux.Handle("GET /api/reservations", auth.Middleware(http.HandlerFunc(handleReservationsList)))
	})
}

// ─── Types ────────────────────────────────────────────────────────────────

// reservationRow mirrors every column from the reservations table (no joins).
// check_in_date / check_out_date are Postgres `date` → unitDate custom scanner.
type reservationRow struct {
	ID                 string     `json:"id"`
	ConfirmationNumber string     `json:"confirmationNumber"`
	GuestName          string     `json:"guestName"`
	GuestPhone         *string    `json:"guestPhone"`
	GuestEmail         *string    `json:"guestEmail"`
	GuestNationality   *string    `json:"guestNationality"`
	NumberOfGuests     int        `json:"numberOfGuests"`
	UnitNumber         *string    `json:"unitNumber"`
	CheckInDate        unitDate   `json:"checkInDate"`
	CheckOutDate       unitDate   `json:"checkOutDate"`
	NumberOfNights     int        `json:"numberOfNights"`
	TotalAmount        *string    `json:"totalAmount"`
	DepositAmount      *string    `json:"depositAmount"`
	DepositMethod      *string    `json:"depositMethod"`
	DepositPaid        bool       `json:"depositPaid"`
	RefundStatus       *string    `json:"refundStatus"`
	Status             string     `json:"status"`
	Source             string     `json:"source"`
	SpecialRequests    *string    `json:"specialRequests"`
	InternalNotes      *string    `json:"internalNotes"`
	GuestID            *string    `json:"guestId"`
	CreatedBy          *string    `json:"createdBy"`
	CreatedAt          time.Time  `json:"createdAt"`
	UpdatedAt          time.Time  `json:"updatedAt"`
	CancelledAt        *time.Time `json:"cancelledAt"`
	CancelledBy        *string    `json:"cancelledBy"`
	CancelReason       *string    `json:"cancelReason"`
	ExternalID         *string    `json:"externalId"`
	IsAnonymized       bool       `json:"isAnonymized"`
	OTACollectedTTX    bool       `json:"otaCollectedTtx"`
	PreRegisteredAt    *time.Time `json:"preRegisteredAt"`
	Comments           *string    `json:"comments"`
}

type resvPagination struct {
	Page       int  `json:"page"`
	Limit      int  `json:"limit"`
	Total      int  `json:"total"`
	TotalPages int  `json:"totalPages"`
	HasMore    bool `json:"hasMore"`
}

type resvListResponse struct {
	Data       []reservationRow `json:"data"`
	Pagination resvPagination   `json:"pagination"`
}

const resvSelectCols = `
	id, confirmation_number, guest_name, guest_phone, guest_email, guest_nationality,
	number_of_guests, unit_number, check_in_date, check_out_date, number_of_nights,
	total_amount, deposit_amount, deposit_method, deposit_paid, refund_status,
	status, source, special_requests, internal_notes, guest_id, created_by,
	created_at, updated_at, cancelled_at, cancelled_by, cancel_reason,
	external_id, is_anonymized,
	ota_collected_ttx, pre_registered_at, comments`

func scanReservation(scanner interface{ Scan(...any) error }) (reservationRow, error) {
	var r reservationRow
	return r, scanner.Scan(
		&r.ID, &r.ConfirmationNumber, &r.GuestName, &r.GuestPhone, &r.GuestEmail, &r.GuestNationality,
		&r.NumberOfGuests, &r.UnitNumber, &r.CheckInDate, &r.CheckOutDate, &r.NumberOfNights,
		&r.TotalAmount, &r.DepositAmount, &r.DepositMethod, &r.DepositPaid, &r.RefundStatus,
		&r.Status, &r.Source, &r.SpecialRequests, &r.InternalNotes, &r.GuestID, &r.CreatedBy,
		&r.CreatedAt, &r.UpdatedAt, &r.CancelledAt, &r.CancelledBy, &r.CancelReason,
		&r.ExternalID, &r.IsAnonymized,
		&r.OTACollectedTTX, &r.PreRegisteredAt, &r.Comments,
	)
}

// ─── WHERE builder ────────────────────────────────────────────────────────

type resvFilters struct {
	status     string
	dateFrom   string
	dateTo     string
	unitNumber string
	source     string
	search     string
}

// buildResvWhere returns (whereSQL, args) — always starts with deleted_at IS NULL.
func buildResvWhere(f resvFilters) (string, []any) {
	clauses := []string{"deleted_at IS NULL"}
	args := []any{}
	n := 1

	add := func(clause string, val any) {
		clauses = append(clauses, fmt.Sprintf(clause, n))
		args = append(args, val)
		n++
	}

	if f.status != "" {
		add("status = $%d", f.status)
	}
	if f.dateFrom != "" {
		add("check_in_date >= $%d", f.dateFrom)
	}
	if f.dateTo != "" {
		add("check_in_date <= $%d", f.dateTo)
	}
	if f.unitNumber != "" {
		add("unit_number = $%d", f.unitNumber)
	}
	if f.source != "" {
		add("source = $%d", f.source)
	}
	if f.search != "" {
		term := "%" + f.search + "%"
		clauses = append(clauses, fmt.Sprintf(
			"(guest_name ILIKE $%d OR confirmation_number ILIKE $%d OR guest_phone ILIKE $%d OR guest_email ILIKE $%d)",
			n, n+1, n+2, n+3,
		))
		args = append(args, term, term, term, term)
		n += 4
	}

	return strings.Join(clauses, " AND "), args
}

// ─── Handlers ─────────────────────────────────────────────────────────────

func handleReservationsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	// Property isolation
	if pid := q.Get("property_id"); pid != "" {
		if pid != encryption.CurrentProperty() {
			respond.Error(w, http.StatusForbidden,
				fmt.Sprintf("Access denied: this instance serves '%s' only", encryption.CurrentProperty()))
			return
		}
	}

	filters := resvFilters{
		status:     q.Get("status"),
		dateFrom:   q.Get("dateFrom"),
		dateTo:     q.Get("dateTo"),
		unitNumber: q.Get("unitNumber"),
		source:     q.Get("source"),
		search:     q.Get("search"),
	}

	hasPagination := q.Get("page") != "" || q.Get("limit") != ""
	page, limit := 1, 20
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 0 {
		page = p
	}
	if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 {
		limit = l
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
		return
	}

	where, args := buildResvWhere(filters)

	if !hasPagination {
		sql := `SELECT ` + resvSelectCols + ` FROM reservations WHERE ` + where + ` ORDER BY check_in_date DESC`
		rows, err := pool.Query(r.Context(), sql, args...)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
			return
		}
		defer rows.Close()

		data := []reservationRow{}
		for rows.Next() {
			row, err := scanReservation(rows)
			if err != nil {
				respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
				return
			}
			data = append(data, row)
		}
		if rows.Err() != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
			return
		}
		respond.JSON(w, http.StatusOK, resvListResponse{
			Data: data,
			Pagination: resvPagination{
				Page: 1, Limit: len(data), Total: len(data), TotalPages: 1, HasMore: false,
			},
		})
		return
	}

	// Paginated path: COUNT + data in parallel using goroutines
	offset := (page - 1) * limit

	type countResult struct {
		n   int
		err error
	}
	countCh := make(chan countResult, 1)
	go func() {
		var n int
		err := pool.QueryRow(r.Context(),
			`SELECT COUNT(*) FROM reservations WHERE `+where, args...,
		).Scan(&n)
		countCh <- countResult{n, err}
	}()

	// Paginated query needs $N+1 and $N+2 for LIMIT/OFFSET appended to existing args
	n := len(args) + 1
	dataSQL := fmt.Sprintf(
		`SELECT `+resvSelectCols+` FROM reservations WHERE `+where+
			` ORDER BY check_in_date DESC LIMIT $%d OFFSET $%d`, n, n+1,
	)
	dataArgs := append(args, limit, offset)
	rows, err := pool.Query(r.Context(), dataSQL, dataArgs...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
		return
	}
	defer rows.Close()

	data := []reservationRow{}
	for rows.Next() {
		row, err := scanReservation(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
			return
		}
		data = append(data, row)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
		return
	}

	cr := <-countCh
	if cr.err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
		return
	}
	total := cr.n
	totalPages := (total + limit - 1) / limit

	respond.JSON(w, http.StatusOK, resvListResponse{
		Data: data,
		Pagination: resvPagination{
			Page: page, Limit: limit, Total: total,
			TotalPages: totalPages, HasMore: page < totalPages,
		},
	})
}

// handleReservationsArrivalsToday ports GET /api/reservations/arrivals/today.
func handleReservationsArrivalsToday(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch today's arrivals")
		return
	}

	today := time.Now().Format("2006-01-02")
	rows, err := pool.Query(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations
		 WHERE deleted_at IS NULL
		   AND check_in_date = $1
		   AND status IN ('confirmed','pending')
		 ORDER BY check_in_date`, today,
	)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch today's arrivals")
		return
	}
	defer rows.Close()

	data := []reservationRow{}
	for rows.Next() {
		row, err := scanReservation(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch today's arrivals")
			return
		}
		data = append(data, row)
	}
	respond.JSON(w, http.StatusOK, data)
}

// handleReservationsUpcoming ports GET /api/reservations/upcoming.
// Returns confirmed/pending reservations in the next 7 days, ordered by check_in_date.
func handleReservationsUpcoming(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch upcoming reservations")
		return
	}

	today := time.Now().Format("2006-01-02")
	future := time.Now().AddDate(0, 0, 7).Format("2006-01-02")
	rows, err := pool.Query(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations
		 WHERE deleted_at IS NULL
		   AND check_in_date >= $1
		   AND check_in_date <= $2
		   AND status IN ('confirmed','pending')
		 ORDER BY check_in_date`, today, future,
	)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch upcoming reservations")
		return
	}
	defer rows.Close()

	data := []reservationRow{}
	for rows.Next() {
		row, err := scanReservation(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch upcoming reservations")
			return
		}
		data = append(data, row)
	}
	respond.JSON(w, http.StatusOK, data)
}

// handleReservationByID ports GET /api/reservations/:id.
// Auth required. Returns a single reservation or 404.
// Redacted fields (paymentToken, bankingDetails) don't exist in schema → no-op.
func handleReservationByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservation")
		return
	}
	row, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE id = $1 AND deleted_at IS NULL`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}
	respond.JSON(w, http.StatusOK, row)
}

// handleReservationByConfirmation ports GET /api/reservations/confirmation/:num.
// Auth required. Returns a single reservation by confirmation number or 404.
func handleReservationByConfirmation(w http.ResponseWriter, r *http.Request) {
	num := r.PathValue("num")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservation")
		return
	}
	row, err := scanReservation(pool.QueryRow(r.Context(),
		`SELECT `+resvSelectCols+` FROM reservations WHERE confirmation_number = $1 AND deleted_at IS NULL`, num,
	))
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}
	respond.JSON(w, http.StatusOK, row)
}

// handleReservationsAvailability ports GET /api/reservations/availability.
// Auth required. Parameters: unitNumber, checkIn, checkOut (YYYY-MM-DD).
// Returns { available, conflicts: [{id, confirmationNumber, guestName, checkInDate, checkOutDate, status}] }.
func handleReservationsAvailability(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	unitNumber := q.Get("unitNumber")
	checkIn := q.Get("checkIn")
	checkOut := q.Get("checkOut")
	if unitNumber == "" || checkIn == "" || checkOut == "" {
		respond.Error(w, http.StatusBadRequest, "unitNumber, checkIn, and checkOut are required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to check availability")
		return
	}

	// Mirror DbReservationQueries.getReservationsByUnit:
	// overlap condition: check_in_date <= checkOut AND check_out_date >= checkIn
	rows, err := pool.Query(r.Context(), `
		SELECT id, confirmation_number, guest_name, check_in_date, check_out_date, status
		FROM reservations
		WHERE deleted_at IS NULL
		  AND unit_number = $1
		  AND check_in_date <= $2
		  AND check_out_date >= $3
		  AND status IN ('confirmed','pending','checked_in')`,
		unitNumber, checkOut, checkIn,
	)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to check availability")
		return
	}
	defer rows.Close()

	type conflict struct {
		ID                 string   `json:"id"`
		ConfirmationNumber string   `json:"confirmationNumber"`
		GuestName          string   `json:"guestName"`
		CheckInDate        unitDate `json:"checkInDate"`
		CheckOutDate       unitDate `json:"checkOutDate"`
		Status             string   `json:"status"`
	}
	var conflicts []conflict
	for rows.Next() {
		var c conflict
		if err := rows.Scan(&c.ID, &c.ConfirmationNumber, &c.GuestName, &c.CheckInDate, &c.CheckOutDate, &c.Status); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to check availability")
			return
		}
		conflicts = append(conflicts, c)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to check availability")
		return
	}
	if conflicts == nil {
		conflicts = []conflict{}
	}
	respond.JSON(w, http.StatusOK, map[string]any{
		"available": len(conflicts) == 0,
		"conflicts": conflicts,
	})
}
