package main

// Ports the two guest-private data GET endpoints from server/routes/guests.ts.
//
//   GET /api/guests/{id}/payments    — 3-path payment history: ledger → audit_logs → empty
//   GET /api/guests/{id}/data-export — full guest data export (JSON or CSV)

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/guests/{id}/payments",
			auth.Middleware(http.HandlerFunc(handleGuestPayments)))
		mux.Handle("GET /api/guests/{id}/data-export",
			auth.Middleware(http.HandlerFunc(handleGuestDataExport)))
	})
}

// ─── /api/guests/{id}/payments ───────────────────────────────────────────────

type guestPaymentRow struct {
	ID           string    `json:"id"`
	GuestID      string    `json:"guestId"`
	PropertyID   *string   `json:"propertyId"`
	Amount       string    `json:"amount"`
	RunningTotal *string   `json:"runningTotal"`
	Method       *string   `json:"method"`
	Collector    *string   `json:"collector"`
	Kind         *string   `json:"kind"`
	Note         *string   `json:"note"`
	CreatedAt    time.Time `json:"createdAt"`
}

// handleGuestPayments ports GET /api/guests/:id/payments.
// 3-path fallback: guest_payments ledger → audit_logs reconstruction → empty.
func handleGuestPayments(w http.ResponseWriter, r *http.Request) {
	guestID := r.PathValue("id")
	if guestID == "" {
		respond.Error(w, http.StatusBadRequest, "Guest ID is required")
		return
	}

	// Path 1: guest_payments ledger.
	if payments, totalPaid, err := guestLedgerPayments(r, guestID); err == nil && len(payments) > 0 {
		respond.JSON(w, http.StatusOK, map[string]any{
			"payments":  payments,
			"totalPaid": totalPaid,
			"source":    "ledger",
		})
		return
	}

	// Path 2: audit_logs reconstruction.
	if payments, totalPaid, err := guestAuditLogPayments(r, guestID); err == nil && len(payments) > 0 {
		respond.JSON(w, http.StatusOK, map[string]any{
			"payments":  payments,
			"totalPaid": totalPaid,
			"source":    "audit_logs",
		})
		return
	}

	// Path 3: return empty.
	respond.JSON(w, http.StatusOK, map[string]any{
		"payments":  []any{},
		"totalPaid": 0,
		"source":    "empty",
	})
}

// guestLedgerPayments queries the guest_payments ledger table.
func guestLedgerPayments(r *http.Request, guestID string) ([]guestPaymentRow, float64, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return nil, 0, err
	}
	rows, err := pool.Query(r.Context(),
		`SELECT id, guest_id, property_id, amount::text, running_total::text,
		        method, collector, kind, note, created_at
		 FROM guest_payments WHERE guest_id = $1 ORDER BY created_at ASC`, guestID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var result []guestPaymentRow
	var totalPaid float64
	for rows.Next() {
		var p guestPaymentRow
		if rows.Scan(&p.ID, &p.GuestID, &p.PropertyID, &p.Amount, &p.RunningTotal,
			&p.Method, &p.Collector, &p.Kind, &p.Note, &p.CreatedAt) != nil {
			continue
		}
		result = append(result, p)
		var amt float64
		fmt.Sscanf(p.Amount, "%f", &amt)
		totalPaid += amt
	}
	return result, totalPaid, rows.Err()
}

// guestAuditLogPayments reconstructs payment events from audit_logs paymentAmount deltas.
func guestAuditLogPayments(r *http.Request, guestID string) ([]guestPaymentRow, float64, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return nil, 0, err
	}
	rows, err := pool.Query(r.Context(),
		`SELECT changes, timestamp FROM audit_logs
		 WHERE resource_type = 'guests' AND resource_id = $1
		 ORDER BY timestamp ASC`, guestID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var result []guestPaymentRow
	var prevPaid, totalPaid float64
	idx := 0

	for rows.Next() {
		var changesBytes []byte
		var ts time.Time
		if rows.Scan(&changesBytes, &ts) != nil {
			continue
		}
		var changes map[string]any
		if json.Unmarshal(changesBytes, &changes) != nil {
			continue
		}
		paRaw, ok := changes["paymentAmount"]
		if !ok {
			continue
		}
		var newPaid float64
		switch v := paRaw.(type) {
		case float64:
			newPaid = v
		case string:
			fmt.Sscanf(v, "%f", &newPaid)
		default:
			continue
		}
		delta := newPaid - prevPaid
		if delta <= 0 {
			prevPaid = newPaid
			continue
		}
		idx++
		amtStr := fmt.Sprintf("%.2f", delta)
		rtStr := fmt.Sprintf("%.2f", newPaid)
		result = append(result, guestPaymentRow{
			ID:           fmt.Sprintf("audit-%d", idx),
			GuestID:      guestID,
			Amount:       amtStr,
			RunningTotal: &rtStr,
			CreatedAt:    ts,
		})
		totalPaid += delta
		prevPaid = newPaid
	}
	return result, totalPaid, rows.Err()
}

// ─── /api/guests/{id}/data-export ────────────────────────────────────────────

type guestExportRow struct {
	ID                   string     `json:"id"`
	Name                 *string    `json:"name"`
	Email                *string    `json:"email"`
	PhoneNumber          *string    `json:"phoneNumber"`
	Nationality          *string    `json:"nationality"`
	IDNumber             *string    `json:"idNumber"`
	Gender               *string    `json:"gender"`
	Age                  *int       `json:"age"`
	UnitNumber           *string    `json:"unitNumber"`
	CheckinTime          *time.Time `json:"checkinTime"`
	CheckoutTime         *time.Time `json:"checkoutTime"`
	ExpectedCheckoutDate *string    `json:"expectedCheckoutDate"`
	PaymentAmount        *string    `json:"paymentAmount"`
	PaymentMethod        *string    `json:"paymentMethod"`
	Notes                *string    `json:"notes"`
	CreatedAt            time.Time  `json:"createdAt"`
	PropertyID           *string    `json:"propertyId"`
}

type resvExportRow struct {
	ID           string  `json:"id"`
	CheckInDate  string  `json:"checkInDate"`
	CheckOutDate string  `json:"checkOutDate"`
	UnitNumber   *string `json:"unitNumber"`
	TotalAmount  *string `json:"totalAmount"`
	Status       *string `json:"status"`
	Source       *string `json:"source"`
	NightCount   *int    `json:"numberOfNights"`
}

type pmtExportRow struct {
	ID        string    `json:"id"`
	Amount    string    `json:"amount"`
	Method    string    `json:"method"`
	Kind      string    `json:"kind"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"createdAt"`
}

// handleGuestDataExport ports GET /api/guests/:id/data-export.
// ?format=json (default) or ?format=csv
func handleGuestDataExport(w http.ResponseWriter, r *http.Request) {
	guestID := r.PathValue("id")
	if guestID == "" {
		respond.Error(w, http.StatusBadRequest, "Guest ID is required")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	// Fetch guest.
	var g guestExportRow
	err = pool.QueryRow(r.Context(),
		`SELECT id, name, email, phone_number, nationality, id_number, gender, age,
		        unit_number, checkin_time, checkout_time, expected_checkout_date,
		        payment_amount, payment_method, notes, created_at, property_id
		 FROM guests WHERE id = $1 AND deleted_at IS NULL`, guestID).
		Scan(&g.ID, &g.Name, &g.Email, &g.PhoneNumber, &g.Nationality, &g.IDNumber,
			&g.Gender, &g.Age, &g.UnitNumber, &g.CheckinTime, &g.CheckoutTime,
			&g.ExpectedCheckoutDate, &g.PaymentAmount, &g.PaymentMethod,
			&g.Notes, &g.CreatedAt, &g.PropertyID)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}

	// Fetch reservations.
	resvRows, _ := pool.Query(r.Context(),
		`SELECT id, COALESCE(check_in_date::text,''), COALESCE(check_out_date::text,''),
		        unit_number, total_amount::text, status, source, number_of_nights
		 FROM reservations WHERE guest_id = $1 ORDER BY check_in_date`, guestID)
	var reservations []resvExportRow
	if resvRows != nil {
		defer resvRows.Close()
		for resvRows.Next() {
			var rv resvExportRow
			if resvRows.Scan(&rv.ID, &rv.CheckInDate, &rv.CheckOutDate,
				&rv.UnitNumber, &rv.TotalAmount, &rv.Status, &rv.Source, &rv.NightCount) == nil {
				reservations = append(reservations, rv)
			}
		}
	}
	if reservations == nil {
		reservations = []resvExportRow{}
	}

	// Fetch payments from ledger; fall back to empty.
	var payments []pmtExportRow
	payRows, _ := pool.Query(r.Context(),
		`SELECT id, amount::text, COALESCE(method,''), COALESCE(kind,''),
		        COALESCE(note,''), created_at
		 FROM guest_payments WHERE guest_id = $1 ORDER BY created_at`, guestID)
	if payRows != nil {
		defer payRows.Close()
		for payRows.Next() {
			var p pmtExportRow
			if payRows.Scan(&p.ID, &p.Amount, &p.Method, &p.Kind, &p.Note, &p.CreatedAt) == nil {
				payments = append(payments, p)
			}
		}
	}
	if payments == nil {
		payments = []pmtExportRow{}
	}

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="guest-%s-export.csv"`, guestID))
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"section", "id", "col1", "col2", "col3", "col4", "col5", "col6"})
		_ = cw.Write([]string{"guest", g.ID,
			ptrStr(g.Name), ptrStr(g.Email), ptrStr(g.PhoneNumber),
			ptrStr(g.UnitNumber), g.CreatedAt.Format("2006-01-02"), ""})
		for _, rv := range reservations {
			_ = cw.Write([]string{"reservation", rv.ID,
				rv.CheckInDate, rv.CheckOutDate, ptrStr(rv.UnitNumber),
				ptrStr(rv.Status), ptrStr(rv.TotalAmount), ""})
		}
		for _, p := range payments {
			_ = cw.Write([]string{"payment", p.ID,
				p.Amount, p.Method, p.Kind, p.Note, p.CreatedAt.Format(time.RFC3339), ""})
		}
		cw.Flush()
		return
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"exportedAt":   time.Now().UTC().Format(time.RFC3339),
		"guestId":      guestID,
		"guest":        g,
		"reservations": reservations,
		"payments":     payments,
	})
}
