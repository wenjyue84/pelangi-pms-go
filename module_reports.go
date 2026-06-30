package main

// Ports all /api/reports/* GET endpoints.
//
//   GET /api/reports/occupancy          — occupancy from guests (checkin_time/checkout_time)
//   GET /api/reports/revenue            — income vs expenses, multi-mode
//   GET /api/reports/booking-sources    — booking source breakdown
//   GET /api/reports/ttx                — Malaysia Tourism Tax quarterly summary
//   GET /api/reports/bad-debt           — written-off bad debt totals
//   GET /api/reports/revenue/export     — 501 stub (PDF not supported in gateway)
//   GET /api/reports/occupancy/export   — 501 stub

import (
	"fmt"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/reports/occupancy",
			auth.Middleware(http.HandlerFunc(handleReportsOccupancy)))
		mux.Handle("GET /api/reports/revenue",
			auth.Middleware(http.HandlerFunc(handleReportsRevenue)))
		mux.Handle("GET /api/reports/booking-sources",
			auth.Middleware(http.HandlerFunc(handleReportsBookingSources)))
		mux.Handle("GET /api/reports/ttx",
			auth.Middleware(http.HandlerFunc(handleReportsTTX)))
		mux.Handle("GET /api/reports/bad-debt",
			auth.Middleware(http.HandlerFunc(handleReportsBadDebt)))
		mux.Handle("GET /api/reports/revenue/export",
			auth.Middleware(http.HandlerFunc(handleReportsRevenuePDF)))
		mux.Handle("GET /api/reports/occupancy/export",
			auth.Middleware(http.HandlerFunc(handleReportsOccupancyPDF)))
	})
}

// ─── reports/occupancy ───────────────────────────────────────────────────────

// occupancyPeriodFull mirrors the extended shape returned by reports/occupancy
// (includes backward-compat fields: occupiedUnits, totalUnits, occupancyPct, revenue).
type occupancyPeriodFull struct {
	Label         string  `json:"label"`
	Date          string  `json:"date"`
	Occupied      int     `json:"occupied"`
	Available     int     `json:"available"`
	OccupancyRate float64 `json:"occupancyRate"`
	OccupiedUnits int     `json:"occupiedUnits"`
	TotalUnits    int     `json:"totalUnits"`
	OccupancyPct  int     `json:"occupancyPct"`
	Revenue       float64 `json:"revenue"`
}

func handleReportsOccupancy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rawGran := firstOf(q.Get("period"), q.Get("granularity"), q.Get("groupBy"), "daily")
	legacyMap := map[string]string{"day": "daily", "week": "weekly", "month": "monthly"}
	if mapped, ok := legacyMap[rawGran]; ok {
		rawGran = mapped
	}
	if rawGran != "daily" && rawGran != "weekly" && rawGran != "monthly" {
		respond.Error(w, http.StatusBadRequest, "granularity must be one of: daily, weekly, monthly")
		return
	}

	from, to, fromStr, toStr, ok := parseDateRange(q.Get("from"), q.Get("to"), 29)
	if !ok {
		respond.Error(w, http.StatusBadRequest, "Invalid date format or range. Use YYYY-MM-DD")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	var totalUnits int
	_ = pool.QueryRow(r.Context(),
		`SELECT CAST(COUNT(*) AS INTEGER) FROM units WHERE to_rent IS NOT FALSE`).Scan(&totalUnits)

	// Fetch guests whose stay overlaps the range.
	fromStart := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC)
	toEnd := dayEndUTC(to)

	gRows, err := pool.Query(r.Context(),
		`SELECT unit_number, checkin_time, checkout_time,
		        COALESCE(payment_amount::numeric, 0)
		 FROM guests
		 WHERE deleted_at IS NULL AND checkin_time IS NOT NULL
		   AND checkin_time <= $1
		   AND (checkout_time IS NULL OR checkout_time >= $2)`,
		toEnd, fromStart)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch guest data")
		return
	}
	defer gRows.Close()

	type guestStay struct {
		unitNumber  string
		checkin     time.Time
		checkout    *time.Time
		paymentAmt  float64
	}
	var stays []guestStay
	for gRows.Next() {
		var unitNum string
		var checkin time.Time
		var checkout *time.Time
		var amt float64
		if gRows.Scan(&unitNum, &checkin, &checkout, &amt) != nil {
			continue
		}
		stays = append(stays, guestStay{unitNum, checkin, checkout, amt})
	}

	// Build daily occupied + revenue maps.
	dailyOccupied := map[string]int{}
	dailyRevenue := map[string]float64{}
	for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
		dailyOccupied[fmtDate(cur)] = 0
		dailyRevenue[fmtDate(cur)] = 0
	}

	for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
		dayStart := time.Date(cur.Year(), cur.Month(), cur.Day(), 0, 0, 0, 0, time.UTC)
		dayEnd := dayEndUTC(cur)
		key := fmtDate(cur)
		unitSet := map[string]bool{}
		var dayRev float64
		for _, g := range stays {
			if g.checkin.After(dayEnd) {
				continue
			}
			if g.checkout != nil && g.checkout.Before(dayStart) {
				continue
			}
			unitSet[g.unitNumber] = true
			// Pro-rate nightly revenue.
			stayEnd := time.Now()
			if g.checkout != nil {
				stayEnd = *g.checkout
			}
			stayNights := math.Max(1, math.Ceil(stayEnd.Sub(g.checkin).Hours()/24))
			dayRev += g.paymentAmt / stayNights
		}
		dailyOccupied[key] = len(unitSet)
		dailyRevenue[key] = dayRev
	}

	periods := buildGuestOccupancyPeriods(dailyOccupied, dailyRevenue, totalUnits, rawGran, from, to)

	var avgRate float64
	if len(periods) > 0 {
		var sum float64
		for _, p := range periods {
			sum += p.OccupancyRate
		}
		avgRate = roundFloat(sum/float64(len(periods)), 1)
	}

	respond.Success(w, map[string]any{
		"periods":              periods,
		"averageOccupancyRate": avgRate,
		"totalUnits":           totalUnits,
		"period":               map[string]string{"from": fromStr, "to": toStr},
	}, "")
}

func buildGuestOccupancyPeriods(dailyOccupied map[string]int, dailyRevenue map[string]float64, totalUnits int, granularity string, from, to time.Time) []occupancyPeriodFull {
	makePeriod := func(label, date string, occupied int, revenue float64) occupancyPeriodFull {
		available := max(0, totalUnits-occupied)
		rate := 0.0
		if totalUnits > 0 {
			rate = roundFloat(float64(occupied)/float64(totalUnits)*100, 1)
		}
		return occupancyPeriodFull{
			Label:         label,
			Date:          date,
			Occupied:      occupied,
			Available:     available,
			OccupancyRate: rate,
			OccupiedUnits: occupied,
			TotalUnits:    totalUnits,
			OccupancyPct:  int(math.Round(rate)),
			Revenue:       roundFloat(revenue, 2),
		}
	}

	if granularity == "daily" {
		var result []occupancyPeriodFull
		for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
			key := fmtDate(cur)
			result = append(result, makePeriod(key, key, dailyOccupied[key], dailyRevenue[key]))
		}
		return result
	}

	type bucket struct {
		label      string
		date       string
		occSum     int
		revSum     float64
		dayCount   int
	}
	bucketMap := map[string]*bucket{}
	var bucketOrder []string

	for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
		key := fmtDate(cur)
		var bKey, bDate, bLabel string
		if granularity == "weekly" {
			mon := weekMonday(cur)
			bDate = fmtDate(mon)
			bKey = bDate
			bLabel = weekLabel(cur)
		} else {
			bDate = monthKey(cur)
			bKey = bDate
			bLabel = monthLabel(cur)
		}
		if _, exists := bucketMap[bKey]; !exists {
			bucketMap[bKey] = &bucket{label: bLabel, date: bDate}
			bucketOrder = append(bucketOrder, bKey)
		}
		b := bucketMap[bKey]
		b.occSum += dailyOccupied[key]
		b.revSum += dailyRevenue[key]
		b.dayCount++
	}

	var result []occupancyPeriodFull
	for _, bKey := range bucketOrder {
		b := bucketMap[bKey]
		avgOcc := 0
		if b.dayCount > 0 {
			avgOcc = int(math.Round(float64(b.occSum) / float64(b.dayCount)))
		}
		result = append(result, makePeriod(b.label, b.date, avgOcc, b.revSum))
	}
	return result
}

// ─── reports/revenue ─────────────────────────────────────────────────────────

func handleReportsRevenue(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	period := q.Get("period")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	// ── New period-based modes ─────────────────────────────────────────────
	if period == "daily" {
		days := parseIntDefault(q.Get("days"), 30)
		if days < 1 {
			days = 1
		}
		if days > 365 {
			days = 365
		}
		now := time.Now().UTC()
		from := now.AddDate(0, 0, -(days - 1))
		from = time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC)

		rows, err := pool.Query(r.Context(),
			`SELECT check_in_date, SUM(total_amount::numeric), COUNT(*)
			 FROM reservations
			 WHERE status NOT IN ('cancelled','no_show')
			   AND check_in_date IS NOT NULL
			   AND check_in_date >= $1 AND check_in_date <= $2
			 GROUP BY check_in_date ORDER BY check_in_date`,
			fmtDate(from), fmtDate(now))
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch revenue data")
			return
		}
		defer rows.Close()

		// Pre-build buckets for all days.
		buckets := map[string]struct{ revenue float64; count int }{}
		for cur := from; !cur.After(now); cur = cur.AddDate(0, 0, 1) {
			buckets[fmtDate(cur)] = struct{ revenue float64; count int }{}
		}
		for rows.Next() {
			var date string
			var rev float64
			var cnt int
			if rows.Scan(&date, &rev, &cnt) == nil {
				buckets[date] = struct{ revenue float64; count int }{roundFloat(rev, 2), cnt}
			}
		}

		type dailyRevEntry struct {
			Date    string  `json:"date"`
			Revenue float64 `json:"revenue"`
			Count   int     `json:"count"`
		}
		var result []dailyRevEntry
		for cur := from; !cur.After(now); cur = cur.AddDate(0, 0, 1) {
			key := fmtDate(cur)
			b := buckets[key]
			result = append(result, dailyRevEntry{key, b.revenue, b.count})
		}
		respond.Success(w, result, "")
		return
	}

	if period == "monthly" {
		months := parseIntDefault(q.Get("months"), 6)
		if months < 1 {
			months = 1
		}
		if months > 24 {
			months = 24
		}
		now := time.Now().UTC()
		monthNames := [13]string{"", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}

		// Build ordered bucket list.
		type mEntry struct {
			month   string
			label   string
			revenue float64
			count   int
		}
		bucketOrder := make([]mEntry, months)
		for i := months - 1; i >= 0; i-- {
			d := time.Date(now.Year(), now.Month()-time.Month(i), 1, 0, 0, 0, 0, time.UTC)
			key := monthKey(d)
			label := fmt.Sprintf("%s %d", monthNames[d.Month()], d.Year())
			bucketOrder[months-1-i] = mEntry{month: key, label: label}
		}
		bucketMap := map[string]*mEntry{}
		for i := range bucketOrder {
			bucketMap[bucketOrder[i].month] = &bucketOrder[i]
		}

		rows, err := pool.Query(r.Context(),
			`SELECT TO_CHAR(check_in_date::date,'YYYY-MM'), SUM(total_amount::numeric), COUNT(*)
			 FROM reservations
			 WHERE status NOT IN ('cancelled','no_show') AND check_in_date IS NOT NULL
			 GROUP BY 1`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var mk string
				var rev float64
				var cnt int
				if rows.Scan(&mk, &rev, &cnt) == nil {
					if e := bucketMap[mk]; e != nil {
						e.revenue = roundFloat(rev, 2)
						e.count = cnt
					}
				}
			}
		}

		type monthRevEntry struct {
			Month   string  `json:"month"`
			Label   string  `json:"label"`
			Revenue float64 `json:"revenue"`
			Count   int     `json:"count"`
		}
		result := make([]monthRevEntry, len(bucketOrder))
		for i, b := range bucketOrder {
			result[i] = monthRevEntry{b.month, b.label, b.revenue, b.count}
		}
		respond.Success(w, result, "")
		return
	}

	if period == "byType" {
		rows, err := pool.Query(r.Context(),
			`SELECT COALESCE(u.unit_type, 'other'), SUM(r.total_amount::numeric), COUNT(*)
			 FROM reservations r
			 LEFT JOIN units u ON u.number = r.unit_number
			 WHERE r.status NOT IN ('cancelled','no_show')
			 GROUP BY 1`)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch revenue data")
			return
		}
		defer rows.Close()

		type byTypeEntry struct {
			Type    string  `json:"type"`
			Revenue float64 `json:"revenue"`
			Count   int     `json:"count"`
		}
		var result []byTypeEntry
		for rows.Next() {
			var tp string
			var rev float64
			var cnt int
			if rows.Scan(&tp, &rev, &cnt) == nil {
				result = append(result, byTypeEntry{tp, roundFloat(rev, 2), cnt})
			}
		}
		sort.Slice(result, func(i, j int) bool { return result[i].Revenue > result[j].Revenue })
		if result == nil {
			result = []byTypeEntry{}
		}
		respond.Success(w, result, "")
		return
	}

	// ── Legacy groupBy mode ────────────────────────────────────────────────
	now := time.Now().UTC()
	defaultFrom := now.AddDate(0, 0, -29)
	from, to, _, _, ok := parseDateRange(q.Get("from"), q.Get("to"), 29)
	_ = defaultFrom
	if !ok {
		respond.Error(w, http.StatusBadRequest, "Invalid date format or range. Use YYYY-MM-DD")
		return
	}
	groupBy := q.Get("groupBy")
	if groupBy == "" {
		groupBy = "day"
	}
	if groupBy != "day" && groupBy != "week" && groupBy != "month" {
		respond.Error(w, http.StatusBadRequest, "groupBy must be one of: day, week, month")
		return
	}

	// Initialise daily income/expense maps.
	dailyIncome := map[string]float64{}
	dailyExpense := map[string]float64{}
	for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
		dailyIncome[fmtDate(cur)] = 0
		dailyExpense[fmtDate(cur)] = 0
	}

	// Distribute reservation revenue across each night.
	rRows, err := pool.Query(r.Context(),
		`SELECT check_in_date, COALESCE(number_of_nights, 1), COALESCE(total_amount::numeric, 0)
		 FROM reservations WHERE status NOT IN ('cancelled','no_show') AND check_in_date IS NOT NULL`)
	if err == nil {
		defer rRows.Close()
		for rRows.Next() {
			var checkInStr string
			var nights int
			var amount float64
			if rRows.Scan(&checkInStr, &nights, &amount) != nil || amount <= 0 {
				continue
			}
			if nights <= 0 {
				nights = 1
			}
			nightlyRate := amount / float64(nights)
			checkIn, ok := parseDateStr(checkInStr)
			if !ok {
				continue
			}
			for i := 0; i < nights; i++ {
				d := checkIn.AddDate(0, 0, i)
				key := fmtDate(d)
				if _, exists := dailyIncome[key]; exists {
					dailyIncome[key] += nightlyRate
				}
			}
		}
	}

	// Populate expenses by date.
	eRows, err := pool.Query(r.Context(),
		`SELECT date, COALESCE(amount::numeric, 0) FROM expenses WHERE date >= $1 AND date <= $2`,
		fmtDate(from), fmtDate(to))
	if err == nil {
		defer eRows.Close()
		for eRows.Next() {
			var date string
			var amt float64
			if eRows.Scan(&date, &amt) == nil {
				if _, exists := dailyExpense[date]; exists {
					dailyExpense[date] += amt
				}
			}
		}
	}

	// Aggregate into periods.
	type revPeriod struct {
		Date     string  `json:"date"`
		Income   float64 `json:"income"`
		Expenses float64 `json:"expenses"`
		Net      float64 `json:"net"`
	}

	var periods []revPeriod
	if groupBy == "day" {
		for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
			key := fmtDate(cur)
			inc := roundFloat(dailyIncome[key], 2)
			exp := roundFloat(dailyExpense[key], 2)
			periods = append(periods, revPeriod{key, inc, exp, roundFloat(inc-exp, 2)})
		}
	} else {
		type revBucket struct{ incSum, expSum float64 }
		bMap := map[string]*revBucket{}
		var bOrder []string
		for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
			key := fmtDate(cur)
			var bKey string
			if groupBy == "week" {
				bKey = fmtDate(weekMonday(cur))
			} else {
				bKey = monthKey(cur)
			}
			if _, exists := bMap[bKey]; !exists {
				bMap[bKey] = &revBucket{}
				bOrder = append(bOrder, bKey)
			}
			bMap[bKey].incSum += dailyIncome[key]
			bMap[bKey].expSum += dailyExpense[key]
		}
		for _, bKey := range bOrder {
			b := bMap[bKey]
			inc := roundFloat(b.incSum, 2)
			exp := roundFloat(b.expSum, 2)
			periods = append(periods, revPeriod{bKey, inc, exp, roundFloat(inc-exp, 2)})
		}
	}

	respond.Success(w, map[string]any{"periods": periods}, "")
}

// ─── reports/booking-sources ─────────────────────────────────────────────────

func handleReportsBookingSources(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to, fromStr, toStr, ok := parseDateRange(q.Get("from"), q.Get("to"), 29)
	if !ok {
		respond.Error(w, http.StatusBadRequest, "Invalid date format or range. Use YYYY-MM-DD")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	rows, err := pool.Query(r.Context(),
		`SELECT COALESCE(source,'walk_in'), COUNT(*) AS cnt, SUM(total_amount::numeric) AS revenue
		 FROM reservations
		 WHERE status NOT IN ('cancelled','no_show')
		   AND check_in_date IS NOT NULL
		   AND check_in_date >= $1 AND check_in_date <= $2
		 GROUP BY 1 ORDER BY cnt DESC`,
		fmtDate(from), fmtDate(to))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch booking sources")
		return
	}
	defer rows.Close()

	type sourceEntry struct {
		Source  string  `json:"source"`
		Count   int     `json:"count"`
		Revenue float64 `json:"revenue"`
	}
	var sources []sourceEntry
	var total int
	for rows.Next() {
		var src string
		var cnt int
		var rev float64
		if rows.Scan(&src, &cnt, &rev) == nil {
			sources = append(sources, sourceEntry{src, cnt, roundFloat(rev, 2)})
			total += cnt
		}
	}
	if sources == nil {
		sources = []sourceEntry{}
	}

	_ = fromStr
	_ = toStr
	respond.Success(w, map[string]any{"sources": sources, "total": total}, "")
}

// ─── reports/ttx ─────────────────────────────────────────────────────────────

func handleReportsTTX(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	// Default: current quarter start → today.
	now := time.Now().UTC()
	qStart := time.Date(now.Year(), now.Month()-time.Month((int(now.Month())-1)%3), 1, 0, 0, 0, 0, time.UTC)

	fromStr := q.Get("from")
	if fromStr == "" {
		fromStr = fmtDate(qStart)
	}
	toStr := q.Get("to")
	if toStr == "" {
		toStr = fmtDate(now)
	}
	from, ok1 := parseDateStr(fromStr)
	to, ok2 := parseDateStr(toStr)
	if !ok1 || !ok2 || from.After(to) {
		respond.Error(w, http.StatusBadRequest, "Invalid date format or range. Use YYYY-MM-DD")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	const ttxRate = 10.00

	rows, err := pool.Query(r.Context(),
		`SELECT id, guest_name, guest_nationality, check_in_date, check_out_date,
		        COALESCE(number_of_nights, 1)
		 FROM reservations
		 WHERE status = 'checked_out'
		   AND (ota_collected_ttx IS NULL OR ota_collected_ttx = false)
		   AND guest_nationality IS NOT NULL
		   AND UPPER(guest_nationality) != 'MY'
		   AND check_out_date >= $1 AND check_out_date <= $2`,
		fmtDate(from), fmtDate(to))
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch TTX data")
		return
	}
	defer rows.Close()

	type ttxItem struct {
		ReservationID   string  `json:"reservation_id"`
		GuestName       string  `json:"guest_name"`
		PassportCountry string  `json:"passport_country"`
		CheckInDate     string  `json:"check_in_date"`
		CheckOutDate    string  `json:"check_out_date"`
		Nights          int     `json:"nights"`
		TTXAmount       float64 `json:"ttx_amount"`
	}
	var lineItems []ttxItem
	for rows.Next() {
		var id, guestName, nationality, checkIn, checkOut string
		var nights int
		if rows.Scan(&id, &guestName, &nationality, &checkIn, &checkOut, &nights) != nil {
			continue
		}
		if nights <= 0 {
			nights = 1
		}
		lineItems = append(lineItems, ttxItem{
			ReservationID:   id,
			GuestName:       guestName,
			PassportCountry: nationality,
			CheckInDate:     checkIn,
			CheckOutDate:    checkOut,
			Nights:          nights,
			TTXAmount:       roundFloat(float64(nights)*ttxRate, 2),
		})
	}

	var totalNights int
	for _, it := range lineItems {
		totalNights += it.Nights
	}
	if lineItems == nil {
		lineItems = []ttxItem{}
	}

	respond.Success(w, map[string]any{
		"total_ttx_collected":       roundFloat(float64(totalNights)*ttxRate, 2),
		"total_foreign_room_nights":  totalNights,
		"period":                    map[string]string{"from": fromStr, "to": toStr},
		"line_items":                lineItems,
	}, "")
}

// ─── reports/bad-debt ────────────────────────────────────────────────────────

func handleReportsBadDebt(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to, fromStr, toStr, ok := parseDateRange(q.Get("from"), q.Get("to"), 29)
	if !ok {
		respond.Error(w, http.StatusBadRequest, "Invalid date format or range. Use YYYY-MM-DD")
		return
	}
	toEnd := dayEndUTC(to)

	// Property ID.
	propertyID := q.Get("propertyId")
	if propertyID == "" {
		acc := os.Getenv("ACCOMMODATION_TYPE")
		if acc == "" || acc == "capsule" {
			propertyID = "pelangi"
		} else {
			propertyID = acc
		}
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	rows, err := pool.Query(r.Context(),
		`SELECT id, name, unit_number,
		        COALESCE(bad_debt_amount::numeric, 0),
		        COALESCE(bad_debt_reason,''),
		        bad_debt_at,
		        COALESCE(bad_debt_by,'')
		 FROM guests
		 WHERE is_bad_debt = true AND property_id = $1
		   AND bad_debt_at >= $2 AND bad_debt_at <= $3
		   AND deleted_at IS NULL
		 ORDER BY bad_debt_at DESC`,
		propertyID, from, toEnd)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch bad debt data")
		return
	}
	defer rows.Close()

	type badDebtItem struct {
		GuestID    string    `json:"guestId"`
		Name       string    `json:"name"`
		UnitNumber string    `json:"unitNumber"`
		Amount     float64   `json:"amount"`
		Reason     string    `json:"reason"`
		BadDebtAt  time.Time `json:"badDebtAt"`
		Collector  string    `json:"collector"`
	}
	var items []badDebtItem
	var total float64
	for rows.Next() {
		var it badDebtItem
		if rows.Scan(&it.GuestID, &it.Name, &it.UnitNumber, &it.Amount, &it.Reason, &it.BadDebtAt, &it.Collector) != nil {
			continue
		}
		total += it.Amount
		items = append(items, it)
	}
	if items == nil {
		items = []badDebtItem{}
	}

	respond.Success(w, map[string]any{
		"total":      roundFloat(total, 2),
		"count":      len(items),
		"period":     map[string]string{"from": fromStr, "to": toStr},
		"propertyId": propertyID,
		"items":      items,
	}, "")
}

// ─── PDF stubs ────────────────────────────────────────────────────────────────

func handleReportsRevenuePDF(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	respond.Error(w, http.StatusNotImplemented, "PDF generation is not available in the Go gateway; use the Node backend.")
}

func handleReportsOccupancyPDF(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}
	respond.Error(w, http.StatusNotImplemented, "PDF generation is not available in the Go gateway; use the Node backend.")
}

// ─── helpers ─────────────────────────────────────────────────────────────────

// firstOf returns the first non-empty string from the list.
func firstOf(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// parseIntDefault parses s as int, returning def on any error.
func parseIntDefault(s string, def int) int {
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return v
}
