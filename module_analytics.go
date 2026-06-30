package main

// Ports analytics dashboard GET endpoints.
//
//   GET /api/analytics/occupancy — daily/weekly/monthly occupancy from reservations
//   GET /api/analytics/kpis     — ADR, RevPAR, occupancyRate, totalRevenue, trend

import (
	"math"
	"net/http"
	"sort"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/analytics/occupancy",
			auth.Middleware(http.HandlerFunc(handleAnalyticsOccupancy)))
		mux.Handle("GET /api/analytics/kpis",
			auth.Middleware(http.HandlerFunc(handleAnalyticsKPIs)))
	})
}

// occupancyPeriod is one period entry returned by analytics/occupancy.
type occupancyPeriod struct {
	Label         string  `json:"label"`
	Date          string  `json:"date"`
	OccupiedUnits int     `json:"occupiedUnits"`
	TotalUnits    int     `json:"totalUnits"`
	OccupancyRate float64 `json:"occupancyRate"`
}

// handleAnalyticsOccupancy ports GET /api/analytics/occupancy.
// Counts distinct occupied unit-numbers per day from the reservations table.
func handleAnalyticsOccupancy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	granularity := q.Get("period")
	if granularity == "" {
		granularity = "daily"
	}
	if granularity != "daily" && granularity != "weekly" && granularity != "monthly" {
		respond.Error(w, http.StatusBadRequest, "period must be one of: daily, weekly, monthly")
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

	rows, err := pool.Query(r.Context(),
		`SELECT COALESCE(unit_number, id::text), check_in_date, check_out_date
		 FROM reservations
		 WHERE status NOT IN ('cancelled','no_show')
		   AND check_in_date IS NOT NULL AND check_out_date IS NOT NULL`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
		return
	}
	defer rows.Close()

	// Build daily occupied-unit sets (map[date]map[unitID]bool).
	dailyOccupied := map[string]map[string]bool{}
	for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
		dailyOccupied[fmtDate(cur)] = map[string]bool{}
	}

	for rows.Next() {
		var unitID, checkInStr, checkOutStr string
		if rows.Scan(&unitID, &checkInStr, &checkOutStr) != nil {
			continue
		}
		checkIn, ok1 := parseDateStr(checkInStr)
		checkOut, ok2 := parseDateStr(checkOutStr)
		if !ok1 || !ok2 {
			continue
		}
		for d := checkIn; d.Before(checkOut); d = d.AddDate(0, 0, 1) {
			key := fmtDate(d)
			if _, exists := dailyOccupied[key]; exists {
				dailyOccupied[key][unitID] = true
			}
		}
	}

	// Convert sets to counts.
	dailyCounts := map[string]int{}
	for date, units := range dailyOccupied {
		dailyCounts[date] = len(units)
	}

	periods := buildResvOccupancyPeriods(dailyCounts, totalUnits, granularity, from, to)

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

// buildResvOccupancyPeriods aggregates daily counts into daily/weekly/monthly periods.
func buildResvOccupancyPeriods(dailyCounts map[string]int, totalUnits int, granularity string, from, to time.Time) []occupancyPeriod {
	if granularity == "daily" {
		var result []occupancyPeriod
		for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
			key := fmtDate(cur)
			occupied := dailyCounts[key]
			rate := 0.0
			if totalUnits > 0 {
				rate = roundFloat(float64(occupied)/float64(totalUnits)*100, 1)
			}
			result = append(result, occupancyPeriod{Label: key, Date: key, OccupiedUnits: occupied, TotalUnits: totalUnits, OccupancyRate: rate})
		}
		return result
	}

	type bucket struct {
		label       string
		date        string
		occupiedSum int
		dayCount    int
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
		b.occupiedSum += dailyCounts[key]
		b.dayCount++
	}

	var result []occupancyPeriod
	for _, bKey := range bucketOrder {
		b := bucketMap[bKey]
		avgOccupied := 0
		if b.dayCount > 0 {
			avgOccupied = int(math.Round(float64(b.occupiedSum) / float64(b.dayCount)))
		}
		rate := 0.0
		if totalUnits > 0 {
			rate = roundFloat(float64(avgOccupied)/float64(totalUnits)*100, 1)
		}
		result = append(result, occupancyPeriod{Label: b.label, Date: b.date, OccupiedUnits: avgOccupied, TotalUnits: totalUnits, OccupancyRate: rate})
	}
	return result
}

// handleAnalyticsKPIs ports GET /api/analytics/kpis.
// Computes ADR, RevPAR, occupancyRate, totalRevenue, and a daily occupancyTrend sparkline.
func handleAnalyticsKPIs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to, _, _, ok := parseDateRange(q.Get("from"), q.Get("to"), 29)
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

	rows, err := pool.Query(r.Context(),
		`SELECT COALESCE(unit_number, id::text), check_in_date, check_out_date,
		        COALESCE(total_amount::numeric, 0),
		        COALESCE(number_of_nights, 0)
		 FROM reservations
		 WHERE status NOT IN ('cancelled','no_show')
		   AND check_in_date IS NOT NULL AND check_out_date IS NOT NULL`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch reservations")
		return
	}
	defer rows.Close()

	// Initialise daily sets.
	dailyOccupied := map[string]map[string]bool{}
	for cur := from; !cur.After(to); cur = cur.AddDate(0, 0, 1) {
		dailyOccupied[fmtDate(cur)] = map[string]bool{}
	}

	var totalRevenue float64
	var occupiedNights int

	for rows.Next() {
		var unitID, checkInStr, checkOutStr string
		var amount float64
		var nights int
		if rows.Scan(&unitID, &checkInStr, &checkOutStr, &amount, &nights) != nil {
			continue
		}
		checkIn, ok1 := parseDateStr(checkInStr)
		checkOut, ok2 := parseDateStr(checkOutStr)
		if !ok1 || !ok2 {
			continue
		}
		if !checkOut.After(from) || checkIn.After(to) {
			continue
		}
		if nights <= 0 {
			nights = max(1, int(math.Ceil(checkOut.Sub(checkIn).Hours()/24)))
		}
		var nightsInRange int
		for d := checkIn; d.Before(checkOut); d = d.AddDate(0, 0, 1) {
			key := fmtDate(d)
			if _, exists := dailyOccupied[key]; exists {
				dailyOccupied[key][unitID] = true
				nightsInRange++
			}
		}
		if nights > 0 && nightsInRange > 0 {
			totalRevenue += (amount / float64(nights)) * float64(nightsInRange)
			occupiedNights += nightsInRange
		}
	}

	// Build occupancy trend sorted by date.
	type trendPoint struct {
		Date          string  `json:"date"`
		OccupancyRate float64 `json:"occupancyRate"`
	}
	var trend []trendPoint
	var totalOccRate float64

	for key, units := range dailyOccupied {
		rate := 0.0
		if totalUnits > 0 {
			rate = roundFloat(float64(len(units))/float64(totalUnits)*100, 1)
		}
		trend = append(trend, trendPoint{Date: key, OccupancyRate: rate})
		totalOccRate += rate
	}
	sort.Slice(trend, func(i, j int) bool { return trend[i].Date < trend[j].Date })

	occupancyRate := 0.0
	if len(trend) > 0 {
		occupancyRate = roundFloat(totalOccRate/float64(len(trend)), 1)
	}
	adr := 0.0
	if occupiedNights > 0 {
		adr = roundFloat(totalRevenue/float64(occupiedNights), 2)
	}
	revpar := roundFloat(adr*(occupancyRate/100), 2)

	respond.Success(w, map[string]any{
		"adr":            adr,
		"revpar":         revpar,
		"occupancyRate":  occupancyRate,
		"totalRevenue":   roundFloat(totalRevenue, 2),
		"occupancyTrend": trend,
	}, "")
}

// parseDateRange parses optional from/to strings, defaulting to the last `defaultDays` days.
// Returns (from, to, fromStr, toStr, ok).
func parseDateRange(fromRaw, toRaw string, defaultDays int) (time.Time, time.Time, string, string, bool) {
	now := time.Now().UTC()
	defaultFrom := now.AddDate(0, 0, -defaultDays)

	fromStr := fromRaw
	if fromStr == "" {
		fromStr = fmtDate(defaultFrom)
	}
	toStr := toRaw
	if toStr == "" {
		toStr = fmtDate(now)
	}

	from, ok1 := parseDateStr(fromStr)
	to, ok2 := parseDateStr(toStr)
	if !ok1 || !ok2 || from.After(to) {
		return time.Time{}, time.Time{}, "", "", false
	}
	return from, to, fromStr, toStr, true
}
