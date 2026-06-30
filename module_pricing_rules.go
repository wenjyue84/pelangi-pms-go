package main

// Ports GET /api/pricing-rules/admin from server/routes/pricing-rules.ts.
//
// Mounted at both /api/pricing-rules and /api/pricing in Node:
//   GET /api/pricing-rules/admin — list all rules, optional ?isActive=true/false filter
//   GET /api/pricing/admin       — same endpoint, alternate prefix
//
// Returns plain res.json(rules) array — no sendSuccess envelope.
// Mutation endpoints (POST, PUT, DELETE) and GET /calculate remain on Node.

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		h := auth.Middleware(http.HandlerFunc(handlePricingRulesList))
		mux.Handle("GET /api/pricing-rules/admin", h)
		mux.Handle("GET /api/pricing/admin", h)
		calc := auth.Middleware(http.HandlerFunc(handlePricingRulesCalculate))
		mux.Handle("GET /api/pricing-rules/calculate", calc)
		mux.Handle("GET /api/pricing/calculate", calc)
	})
}

// handlePricingRulesCalculate ports GET /api/pricing-rules/calculate.
// Auth required. Computes the adjusted rate for a given date + base rate using
// the highest occupancy threshold rule that matches current occupancy.
func handlePricingRulesCalculate(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	date := q.Get("date")
	if date == "" {
		respond.Error(w, http.StatusBadRequest, "date query parameter is required (YYYY-MM-DD format)")
		return
	}
	if len(date) != 10 || date[4] != '-' || date[7] != '-' {
		respond.Error(w, http.StatusBadRequest, "date query parameter is required (YYYY-MM-DD format)")
		return
	}

	baseRate := 4500 // default capsule rate in cents
	if s := q.Get("baseRate"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 {
			respond.Error(w, http.StatusBadRequest, "baseRate must be a non-negative integer (cents)")
			return
		}
		baseRate = v
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	// Current occupancy: checked-in guests / rentable units.
	var occupied, total int
	_ = pool.QueryRow(r.Context(),
		`SELECT CAST(COUNT(*) AS INTEGER) FROM guests WHERE is_checked_in = true AND deleted_at IS NULL`).Scan(&occupied)
	_ = pool.QueryRow(r.Context(),
		`SELECT CAST(COUNT(*) AS INTEGER) FROM units WHERE to_rent IS NOT FALSE`).Scan(&total)

	occupancyPct := 0
	if total > 0 {
		occupancyPct = int(math.Round(float64(occupied) / float64(total) * 100))
	}

	// Get active rules ordered by threshold ascending.
	rows, err := pool.Query(r.Context(),
		`SELECT name, occupancy_threshold_pct, adjustment_pct
		 FROM pricing_rules WHERE is_active = true ORDER BY occupancy_threshold_pct ASC`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch pricing rules")
		return
	}
	defer rows.Close()

	// Find the highest matching threshold (last match as we iterate ascending).
	var matchedName *string
	matchedAdj := 0
	for rows.Next() {
		var name string
		var threshold, adj int
		if rows.Scan(&name, &threshold, &adj) != nil {
			continue
		}
		if occupancyPct >= threshold {
			matchedName = &name
			matchedAdj = adj
		}
	}

	adjustedRate := int(math.Round(float64(baseRate) * (1 + float64(matchedAdj)/100)))

	respond.JSON(w, http.StatusOK, map[string]any{
		"baseRate":      baseRate,
		"adjustedRate":  adjustedRate,
		"adjustmentPct": matchedAdj,
		"occupancyPct":  occupancyPct,
		"ruleName":      matchedName,
	})
}

type pricingRuleRow struct {
	ID                    string    `json:"id"`
	Name                  string    `json:"name"`
	OccupancyThresholdPct int       `json:"occupancyThresholdPct"`
	AdjustmentPct         int       `json:"adjustmentPct"`
	IsActive              bool      `json:"isActive"`
	CreatedAt             time.Time `json:"createdAt"`
}

func handlePricingRulesList(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch pricing rules")
		return
	}

	query := `SELECT id, name, occupancy_threshold_pct, adjustment_pct, is_active, created_at FROM pricing_rules`
	var args []any

	if ia := r.URL.Query().Get("isActive"); ia != "" {
		query += ` WHERE is_active = $1`
		args = append(args, ia == "true")
	}
	query += ` ORDER BY occupancy_threshold_pct`

	rows, err := pool.Query(r.Context(), query, args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch pricing rules")
		return
	}
	defer rows.Close()

	result := []pricingRuleRow{}
	for rows.Next() {
		var p pricingRuleRow
		if err := rows.Scan(&p.ID, &p.Name, &p.OccupancyThresholdPct, &p.AdjustmentPct, &p.IsActive, &p.CreatedAt); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch pricing rules")
			return
		}
		result = append(result, p)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch pricing rules")
		return
	}
	respond.JSON(w, http.StatusOK, result)
}
