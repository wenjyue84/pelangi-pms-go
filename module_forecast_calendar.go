package main

// Ports two date-window query endpoints:
//
//   GET /api/dashboard/forecast           — N-day occupancy forecast from reservations
//   GET /api/reservations/calendar        — reservation overlap check for a date range

import (
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/dashboard/forecast", auth.Middleware(http.HandlerFunc(handleDashboardForecast)))
		mux.Handle("GET /api/reservations/calendar", auth.Middleware(http.HandlerFunc(handleReservationsCalendar)))
	})
}

// ─── /api/dashboard/forecast ──────────────────────────────────────────────

type forecastRow struct {
	checkInDate  string
	checkOutDate string
	status       string
}

// handleDashboardForecast ports GET /api/dashboard/forecast.
// Auth required. ?days=7 (1-30). Cached 30s.
func handleDashboardForecast(w http.ResponseWriter, r *http.Request) {
	days := 7
	if s := r.URL.Query().Get("days"); s != "" {
		if n, err := parseInt(s); err == nil {
			if n < 1 {
				n = 1
			}
			if n > 30 {
				n = 30
			}
			days = n
		}
	}

	// Build date array: today + N-1 following days (local server time → UTC date).
	today := time.Now().UTC().Truncate(24 * time.Hour)
	dates := make([]string, days)
	for i := range dates {
		dates[i] = today.AddDate(0, 0, i).Format("2006-01-02")
	}
	startDate := dates[0]
	endDate := dates[len(dates)-1]

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch forecast")
		return
	}

	// Total rentable units.
	var totalUnits int
	if err := pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM units WHERE to_rent = true`).Scan(&totalUnits); err != nil {
		totalUnits = 22 // fallback
	}

	// Reservations overlapping the window.
	rows, err := pool.Query(r.Context(),
		`SELECT check_in_date, check_out_date, status FROM reservations
		 WHERE deleted_at IS NULL
		   AND check_in_date <= $1
		   AND check_out_date >= $2
		   AND status IN ('confirmed', 'checked_in')`,
		endDate, startDate)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch forecast")
		return
	}
	defer rows.Close()

	var resv []forecastRow
	for rows.Next() {
		var fr forecastRow
		if err := rows.Scan(&fr.checkInDate, &fr.checkOutDate, &fr.status); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch forecast")
			return
		}
		resv = append(resv, fr)
	}
	rows.Close()

	w.Header().Set("Cache-Control", "public, max-age=30")

	type forecastDay struct {
		Date         string  `json:"date"`
		Arrivals     int     `json:"arrivals"`
		Departures   int     `json:"departures"`
		OccupiedUnits int   `json:"occupiedUnits"`
		TotalUnits   int     `json:"totalUnits"`
		OccupancyRate int    `json:"occupancyRate"`
	}

	forecast := make([]forecastDay, len(dates))
	for i, date := range dates {
		arrivals, departures, occupied := 0, 0, 0
		for _, rv := range resv {
			if rv.checkInDate == date {
				arrivals++
			}
			if rv.checkOutDate == date && rv.status == "checked_in" {
				departures++
			}
			if rv.checkInDate <= date && rv.checkOutDate > date && rv.status == "checked_in" {
				occupied++
			}
		}
		rate := 0
		if totalUnits > 0 {
			rate = (occupied * 100) / totalUnits
		}
		forecast[i] = forecastDay{
			Date: date, Arrivals: arrivals, Departures: departures,
			OccupiedUnits: occupied, TotalUnits: totalUnits, OccupancyRate: rate,
		}
	}

	respond.JSON(w, http.StatusOK, map[string]any{"forecast": forecast})
}

// ─── /api/reservations/calendar ───────────────────────────────────────────

type blockedUnit struct {
	UnitNumber         *string `json:"unitNumber"`
	ConfirmationNumber *string `json:"confirmationNumber"`
	CheckInDate        string  `json:"checkInDate"`
	CheckOutDate       string  `json:"checkOutDate"`
	Status             string  `json:"status"`
}

// handleReservationsCalendar ports GET /api/reservations/calendar.
// Auth required. ?checkIn=YYYY-MM-DD&checkOut=YYYY-MM-DD.
// Returns units blocked by overlapping reservations in the requested window.
func handleReservationsCalendar(w http.ResponseWriter, r *http.Request) {
	checkIn := r.URL.Query().Get("checkIn")
	checkOut := r.URL.Query().Get("checkOut")
	if checkIn == "" || checkOut == "" {
		respond.Error(w, http.StatusBadRequest, "checkIn and checkOut dates are required")
		return
	}

	ciDate, err := time.Parse("2006-01-02", checkIn)
	if err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid date format")
		return
	}
	coDate, err := time.Parse("2006-01-02", checkOut)
	if err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid date format")
		return
	}
	if !ciDate.Before(coDate) {
		respond.Error(w, http.StatusBadRequest, "checkIn must be before checkOut")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch calendar")
		return
	}

	// Overlap: check_in_date < checkOut AND check_out_date > checkIn
	rows, err := pool.Query(r.Context(),
		`SELECT unit_number, confirmation_number, check_in_date, check_out_date, status
		 FROM reservations
		 WHERE deleted_at IS NULL
		   AND check_in_date < $1
		   AND check_out_date > $2`,
		checkOut, checkIn)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch calendar")
		return
	}
	defer rows.Close()

	var blocked []blockedUnit
	for rows.Next() {
		var b blockedUnit
		if err := rows.Scan(&b.UnitNumber, &b.ConfirmationNumber, &b.CheckInDate, &b.CheckOutDate, &b.Status); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch calendar")
			return
		}
		blocked = append(blocked, b)
	}
	if blocked == nil {
		blocked = []blockedUnit{}
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"checkIn":        checkIn,
		"checkOut":       checkOut,
		"availableUnits": []any{},
		"blockedUnits":   blocked,
	})
}
