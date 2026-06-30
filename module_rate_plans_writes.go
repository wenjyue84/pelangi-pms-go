package main

// Ports write endpoints for rate plans and pricing rules.
//
// Rate plans (server/routes/rate-plans.ts):
//   POST   /api/rate-plans        — create (admin only) → 201 + raw plan JSON
//   PUT    /api/rate-plans/:id    — update (admin only) → 200 + raw plan JSON
//   DELETE /api/rate-plans/:id    — delete (admin only) → sendSuccess envelope
//
// Pricing rules (server/routes/pricing-rules.ts, mounted at both prefixes):
//   POST   /api/pricing-rules/admin      — create (admin only) → 201 + raw rule JSON
//   PUT    /api/pricing-rules/admin/:id  — update (admin only) → 200 + raw rule JSON
//   DELETE /api/pricing-rules/admin/:id  — delete (admin only) → sendSuccess envelope
//   POST   /api/pricing/admin            — alias
//   PUT    /api/pricing/admin/:id        — alias
//   DELETE /api/pricing/admin/:id        — alias

import (
	"encoding/json"
	"log"
	"net/http"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)


func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Rate plan mutations
		mux.Handle("POST /api/rate-plans", auth.Middleware(http.HandlerFunc(handleRatePlanCreate)))
		mux.Handle("PUT /api/rate-plans/{id}", auth.Middleware(http.HandlerFunc(handleRatePlanUpdate)))
		mux.Handle("DELETE /api/rate-plans/{id}", auth.Middleware(http.HandlerFunc(handleRatePlanDelete)))

		// Pricing rule mutations — registered under both URL prefixes
		pricingCreate := auth.Middleware(http.HandlerFunc(handlePricingRuleCreate))
		pricingUpdate := auth.Middleware(http.HandlerFunc(handlePricingRuleUpdate))
		pricingDelete := auth.Middleware(http.HandlerFunc(handlePricingRuleDelete))
		mux.Handle("POST /api/pricing-rules/admin", pricingCreate)
		mux.Handle("PUT /api/pricing-rules/admin/{id}", pricingUpdate)
		mux.Handle("DELETE /api/pricing-rules/admin/{id}", pricingDelete)
		mux.Handle("POST /api/pricing/admin", pricingCreate)
		mux.Handle("PUT /api/pricing/admin/{id}", pricingUpdate)
		mux.Handle("DELETE /api/pricing/admin/{id}", pricingDelete)
	})
}

// ─── Rate Plans ───────────────────────────────────────────────────────────────

func handleRatePlanCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	if !requireAdminRole(w, r) {
		return
	}

	var body struct {
		UnitType        string  `json:"unitType"`
		PlanName        string  `json:"planName"`
		BaseNightlyRate int     `json:"baseNightlyRate"`
		WeekendRate     *int    `json:"weekendRate"`
		ValidFrom       *string `json:"validFrom"`
		ValidTo         *string `json:"validTo"`
		IsDefault       bool    `json:"isDefault"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.UnitType == "" {
		respond.Error(w, http.StatusBadRequest, "unitType is required")
		return
	}
	if body.PlanName == "" {
		respond.Error(w, http.StatusBadRequest, "planName is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	row, err := scanRatePlan(pool.QueryRow(r.Context(),
		`INSERT INTO rate_plans (unit_type, plan_name, base_nightly_rate, weekend_rate, valid_from, valid_to, is_default)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 RETURNING`+ratePlanSelectCols,
		body.UnitType, body.PlanName, body.BaseNightlyRate, body.WeekendRate,
		body.ValidFrom, body.ValidTo, body.IsDefault,
	))
	if err != nil {
		log.Printf("[rate-plans] create: %v", err)
		respond.Error(w, http.StatusBadRequest, "Failed to create rate plan")
		return
	}

	respond.Created(w, row)
}

func handleRatePlanUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	if !requireAdminRole(w, r) {
		return
	}

	id := r.PathValue("id")

	var body struct {
		UnitType        *string `json:"unitType"`
		PlanName        *string `json:"planName"`
		BaseNightlyRate *int    `json:"baseNightlyRate"`
		WeekendRate     *int    `json:"weekendRate"`
		ValidFrom       *string `json:"validFrom"`
		ValidTo         *string `json:"validTo"`
		IsDefault       *bool   `json:"isDefault"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// COALESCE keeps existing value when the field is not provided (nil pointer).
	// For nullable int/date columns, explicit NULL sent by the client will also
	// coalesce to the existing value — matching Node's partial-update behaviour.
	row, err := scanRatePlan(pool.QueryRow(r.Context(),
		`UPDATE rate_plans SET
		    unit_type         = COALESCE($2, unit_type),
		    plan_name         = COALESCE($3, plan_name),
		    base_nightly_rate = COALESCE($4, base_nightly_rate),
		    weekend_rate      = COALESCE($5, weekend_rate),
		    valid_from        = CASE WHEN $6::text IS NOT NULL THEN $6::date ELSE valid_from END,
		    valid_to          = CASE WHEN $7::text IS NOT NULL THEN $7::date ELSE valid_to END,
		    is_default        = COALESCE($8, is_default)
		 WHERE id = $1
		 RETURNING`+ratePlanSelectCols,
		id, body.UnitType, body.PlanName, body.BaseNightlyRate, body.WeekendRate,
		body.ValidFrom, body.ValidTo, body.IsDefault,
	))
	if err != nil {
		log.Printf("[rate-plans] update %s: %v", id, err)
		respond.Error(w, http.StatusNotFound, "Rate plan not found")
		return
	}

	respond.JSON(w, http.StatusOK, row)
}

func handleRatePlanDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	if !requireAdminRole(w, r) {
		return
	}

	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(), `DELETE FROM rate_plans WHERE id = $1`, id)
	if err != nil || tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Rate plan not found")
		return
	}

	respond.Success(w, nil, "Rate plan deleted successfully")
}

// ─── Pricing Rules ────────────────────────────────────────────────────────────

func handlePricingRuleCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	if !requireAdminRole(w, r) {
		return
	}

	var body struct {
		Name                  string `json:"name"`
		OccupancyThresholdPct int    `json:"occupancyThresholdPct"`
		AdjustmentPct         int    `json:"adjustmentPct"`
		IsActive              *bool  `json:"isActive"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Name == "" {
		respond.Error(w, http.StatusBadRequest, "name is required")
		return
	}

	// Default isActive to true when omitted (matches DB default).
	isActive := true
	if body.IsActive != nil {
		isActive = *body.IsActive
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	var rule pricingRuleRow
	err = pool.QueryRow(r.Context(),
		`INSERT INTO pricing_rules (name, occupancy_threshold_pct, adjustment_pct, is_active)
		 VALUES ($1, $2, $3, $4)
		 RETURNING id, name, occupancy_threshold_pct, adjustment_pct, is_active, created_at`,
		body.Name, body.OccupancyThresholdPct, body.AdjustmentPct, isActive,
	).Scan(&rule.ID, &rule.Name, &rule.OccupancyThresholdPct, &rule.AdjustmentPct, &rule.IsActive, &rule.CreatedAt)
	if err != nil {
		log.Printf("[pricing-rules] create: %v", err)
		respond.Error(w, http.StatusBadRequest, "Failed to create pricing rule")
		return
	}

	respond.Created(w, rule)
}

func handlePricingRuleUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	if !requireAdminRole(w, r) {
		return
	}

	id := r.PathValue("id")

	var body struct {
		Name                  *string `json:"name"`
		OccupancyThresholdPct *int    `json:"occupancyThresholdPct"`
		AdjustmentPct         *int    `json:"adjustmentPct"`
		IsActive              *bool   `json:"isActive"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	var rule pricingRuleRow
	err = pool.QueryRow(r.Context(),
		`UPDATE pricing_rules SET
		    name                    = COALESCE($2, name),
		    occupancy_threshold_pct = COALESCE($3, occupancy_threshold_pct),
		    adjustment_pct          = COALESCE($4, adjustment_pct),
		    is_active               = COALESCE($5, is_active)
		 WHERE id = $1
		 RETURNING id, name, occupancy_threshold_pct, adjustment_pct, is_active, created_at`,
		id, body.Name, body.OccupancyThresholdPct, body.AdjustmentPct, body.IsActive,
	).Scan(&rule.ID, &rule.Name, &rule.OccupancyThresholdPct, &rule.AdjustmentPct, &rule.IsActive, &rule.CreatedAt)
	if err != nil {
		log.Printf("[pricing-rules] update %s: %v", id, err)
		respond.Error(w, http.StatusNotFound, "Pricing rule not found")
		return
	}

	respond.JSON(w, http.StatusOK, rule)
}

func handlePricingRuleDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	if !requireAdminRole(w, r) {
		return
	}

	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(), `DELETE FROM pricing_rules WHERE id = $1`, id)
	if err != nil || tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Pricing rule not found")
		return
	}

	respond.Success(w, nil, "Pricing rule deleted successfully")
}
