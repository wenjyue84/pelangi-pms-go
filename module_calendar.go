package main

// Ports the calendar occupancy endpoint from server/routes/dashboard.ts.
//
//   GET /api/calendar/occupancy/{year}/{month}
//     Returns a date-keyed map of { checkins, checkouts, expectedCheckouts, occupancy, totalUnits }
//     for every day of the requested month. Auth required.

import (
	"net/http"
	"strconv"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/calendar/occupancy/{year}/{month}",
			auth.Middleware(http.HandlerFunc(handleCalendarOccupancy)))
	})
}

// calendarGuest is the slim guest shape placed in checkins/checkouts/expectedCheckouts arrays.
type calendarGuest struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	UnitNumber           string     `json:"unitNumber"`
	CheckinTime          *time.Time `json:"checkinTime"`
	CheckoutTime         *time.Time `json:"checkoutTime"`
	ExpectedCheckoutDate *string    `json:"expectedCheckoutDate"`
	IsCheckedIn          bool       `json:"isCheckedIn"`
	IsPaid               bool       `json:"isPaid"`
	PaymentAmount        *string    `json:"paymentAmount"`
	PaymentMethod        *string    `json:"paymentMethod"`
	PhoneNumber          *string    `json:"phoneNumber"`
	Email                *string    `json:"email"`
	PropertyID           *string    `json:"propertyId"`
}

// calendarDay is one entry in the response map.
type calendarDay struct {
	Checkins          []calendarGuest `json:"checkins"`
	Checkouts         []calendarGuest `json:"checkouts"`
	ExpectedCheckouts []calendarGuest `json:"expectedCheckouts"`
	Occupancy         int             `json:"occupancy"`
	TotalUnits        int             `json:"totalUnits"`
}

// handleCalendarOccupancy ports GET /api/calendar/occupancy/{year}/{month}.
func handleCalendarOccupancy(w http.ResponseWriter, r *http.Request) {
	yearStr := r.PathValue("year")
	monthStr := r.PathValue("month")

	year, err1 := strconv.Atoi(yearStr)
	month, err2 := strconv.Atoi(monthStr)
	if err1 != nil || err2 != nil || month < 1 || month > 12 {
		respond.Error(w, http.StatusBadRequest, "Invalid year or month")
		return
	}

	monthStart := time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC)
	monthEnd := time.Date(year, time.Month(month)+1, 0, 23, 59, 59, 999_000_000, time.UTC)
	daysInMonth := monthEnd.Day()

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	// Total rentable units.
	var totalUnits int
	_ = pool.QueryRow(r.Context(),
		`SELECT CAST(COUNT(*) AS INTEGER) FROM units WHERE to_rent IS NOT FALSE`).Scan(&totalUnits)
	if totalUnits == 0 {
		totalUnits = 22 // match Node fallback
	}

	// Initialise the calendar map with empty day entries.
	calendar := make(map[string]*calendarDay, daysInMonth)
	for day := 1; day <= daysInMonth; day++ {
		key := fmtDate(time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC))
		calendar[key] = &calendarDay{
			Checkins:          []calendarGuest{},
			Checkouts:         []calendarGuest{},
			ExpectedCheckouts: []calendarGuest{},
			TotalUnits:        totalUnits,
		}
	}

	// Fetch guests whose stay overlaps this month.
	rows, err := pool.Query(r.Context(),
		`SELECT id, COALESCE(name,''), COALESCE(unit_number,''),
		        checkin_time, checkout_time, expected_checkout_date,
		        COALESCE(is_checked_in,false), COALESCE(is_paid,false),
		        payment_amount, payment_method, phone_number, email, property_id
		 FROM guests
		 WHERE deleted_at IS NULL AND checkin_time IS NOT NULL
		   AND checkin_time <= $1
		   AND (checkout_time IS NULL OR checkout_time >= $2)
		 ORDER BY checkin_time`,
		monthEnd, monthStart)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch guest data")
		return
	}
	defer rows.Close()

	for rows.Next() {
		var g calendarGuest
		if rows.Scan(&g.ID, &g.Name, &g.UnitNumber,
			&g.CheckinTime, &g.CheckoutTime, &g.ExpectedCheckoutDate,
			&g.IsCheckedIn, &g.IsPaid,
			&g.PaymentAmount, &g.PaymentMethod, &g.PhoneNumber, &g.Email, &g.PropertyID) != nil {
			continue
		}

		// Check-in day.
		if g.CheckinTime != nil {
			checkinKey := g.CheckinTime.UTC().Format("2006-01-02")
			if entry, ok := calendar[checkinKey]; ok {
				entry.Checkins = append(entry.Checkins, g)
			}
		}

		// Checkout day.
		if g.CheckoutTime != nil {
			checkoutKey := g.CheckoutTime.UTC().Format("2006-01-02")
			if entry, ok := calendar[checkoutKey]; ok {
				entry.Checkouts = append(entry.Checkouts, g)
			}
		}

		// Expected checkout day.
		if g.ExpectedCheckoutDate != nil && *g.ExpectedCheckoutDate != "" {
			if entry, ok := calendar[*g.ExpectedCheckoutDate]; ok {
				entry.ExpectedCheckouts = append(entry.ExpectedCheckouts, g)
			}
		}

		// Occupancy: increment every day the guest is present (checkin inclusive, checkout inclusive).
		if g.CheckinTime == nil {
			continue
		}
		stayEnd := time.Now().UTC()
		if g.CheckoutTime != nil {
			stayEnd = *g.CheckoutTime
		}
		cur := *g.CheckinTime
		for !cur.After(stayEnd) {
			key := cur.UTC().Format("2006-01-02")
			if entry, ok := calendar[key]; ok {
				entry.Occupancy++
			}
			cur = cur.AddDate(0, 0, 1)
		}
	}

	// Flatten *calendarDay → calendarDay for JSON output.
	result := make(map[string]calendarDay, len(calendar))
	for k, v := range calendar {
		result[k] = *v
	}
	respond.JSON(w, http.StatusOK, result)
}
