package main

// Ports two admin CSV export endpoints from server/routes/admin.ts and server/routes/guests.ts.
//
//   GET /api/admin/export/guests  — simple guest CSV (id, name, email, phone, …)
//   GET /api/admin/guests/export  — PDPA-compliant guest roster CSV with masked IC/passport
//                                   and reservation stats; writes an audit log entry.

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/admin/export/guests",
			auth.Middleware(http.HandlerFunc(handleAdminExportGuests)))
		mux.Handle("GET /api/admin/guests/export",
			auth.Middleware(http.HandlerFunc(handleAdminGuestsExport)))
	})
}

// handleAdminExportGuests ports GET /api/admin/export/guests.
// Simple CSV — all raw guest fields. Optional ?from=&to= date filter on checkin_time.
// Admin only.
func handleAdminExportGuests(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	q := r.URL.Query()
	fromStr := q.Get("from")
	toStr := q.Get("to")

	baseSQL := `SELECT id, COALESCE(name,''), COALESCE(email,''), COALESCE(phone_number,''),
	                   COALESCE(nationality,''), COALESCE(id_number,''),
	                   COALESCE(gender,''), COALESCE(age::text,''),
	                   COALESCE(unit_number,''), checkin_time, checkout_time,
	                   COALESCE(expected_checkout_date::text,'')
	            FROM guests WHERE deleted_at IS NULL`
	var args []any
	switch {
	case fromStr != "" && toStr != "":
		baseSQL += ` AND checkin_time >= $1 AND checkin_time <= $2`
		args = append(args, fromStr, toStr)
	case fromStr != "":
		baseSQL += ` AND checkin_time >= $1`
		args = append(args, fromStr)
	case toStr != "":
		baseSQL += ` AND checkin_time <= $1`
		args = append(args, toStr)
	}
	baseSQL += ` ORDER BY checkin_time DESC NULLS LAST`

	rows, err := pool.Query(r.Context(), baseSQL, args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to export guests")
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="guests-export.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"id", "name", "email", "phoneNumber", "nationality", "idNumber",
		"gender", "age", "unitNumber", "checkinTime", "checkoutTime",
		"expectedCheckoutDate",
	})
	for rows.Next() {
		var id, name, email, phone, nationality, idNumber, gender, age string
		var unitNumber, expectedCheckout string
		var checkinTime, checkoutTime *time.Time
		if rows.Scan(&id, &name, &email, &phone, &nationality, &idNumber,
			&gender, &age, &unitNumber, &checkinTime, &checkoutTime,
			&expectedCheckout) != nil {
			continue
		}
		_ = cw.Write([]string{
			id, name, email, phone, nationality, idNumber,
			gender, age, unitNumber,
			nullableTimeStr(checkinTime), nullableTimeStr(checkoutTime),
			expectedCheckout,
		})
	}
	cw.Flush()
}

// handleAdminGuestsExport ports GET /api/admin/guests/export.
// PDPA-compliant CSV: masks IC/passport, includes per-guest reservation stats.
// Writes a fire-and-forget audit log entry. Admin only.
func handleAdminGuestsExport(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	// Reservation stats per guest_id.
	type guestStats struct {
		totalStays int
		firstStay  string
		lastStay   string
	}
	statsMap := map[string]*guestStats{}
	statRows, err := pool.Query(r.Context(),
		`SELECT guest_id::text, COUNT(*)::int,
		        COALESCE(MIN(check_in_date::text),''), COALESCE(MAX(check_in_date::text),'')
		 FROM reservations WHERE guest_id IS NOT NULL
		 GROUP BY guest_id`)
	if err == nil {
		defer statRows.Close()
		for statRows.Next() {
			var gid string
			var count int
			var first, last string
			if statRows.Scan(&gid, &count, &first, &last) == nil {
				statsMap[gid] = &guestStats{count, first, last}
			}
		}
	}

	// Guest roster.
	guestRows, err := pool.Query(r.Context(),
		`SELECT id, COALESCE(name,''), COALESCE(id_number,''),
		        COALESCE(phone_number,''), COALESCE(email,'')
		 FROM guests WHERE deleted_at IS NULL ORDER BY id`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to export guests")
		return
	}
	defer guestRows.Close()

	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="guests-pdpa-export.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"guestId", "fullName", "icOrPassport", "phone", "email",
		"totalStays", "firstStay", "lastStay",
	})
	for guestRows.Next() {
		var id, name, idNumber, phone, email string
		if guestRows.Scan(&id, &name, &idNumber, &phone, &email) != nil {
			continue
		}
		masked := maskIDForExport(idNumber)
		stats := statsMap[id]
		totalStays, firstStay, lastStay := "0", "", ""
		if stats != nil {
			totalStays = fmt.Sprintf("%d", stats.totalStays)
			firstStay = stats.firstStay
			lastStay = stats.lastStay
		}
		_ = cw.Write([]string{id, name, masked, phone, email, totalStays, firstStay, lastStay})
	}
	cw.Flush()

	// Fire-and-forget audit log entry.
	go func() {
		p, err := db.Pool(r.Context())
		if err != nil {
			return
		}
		_ , _ = p.Exec(r.Context(),
			`INSERT INTO audit_logs (action, resource_type, resource_id, changes, timestamp)
			 VALUES ('export', 'guests', 'pdpa-export', '{"format":"csv","pdpa":true}'::jsonb, NOW())`)
	}()
}

// maskIDForExport masks an IC/passport: first 3 + "****" + last 2.
// Returns "****" for short strings, empty string for empty input.
func maskIDForExport(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	n := len(runes)
	if n <= 5 {
		return "****"
	}
	return string(runes[:3]) + "****" + string(runes[n-2:])
}

// nullableTimeStr formats a nullable *time.Time as "2006-01-02T15:04:05Z" or "".
func nullableTimeStr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
