package main

// Ports GET /api/rate-plans and GET /api/rate-plans/:id from server/routes/rate-plans.ts.
//
// Node response for list: plain res.json(plans) — no sendSuccess envelope.
// Node response for single: plain res.json(plan) or 404.
//
// Mutation endpoints (POST, PATCH, DELETE) remain on Node.

import (
	"net/http"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Specific path before wildcard
		mux.Handle("GET /api/rate-plans/{id}", auth.Middleware(http.HandlerFunc(handleRatePlanByID)))
		mux.Handle("GET /api/rate-plans", auth.Middleware(http.HandlerFunc(handleRatePlansList)))
	})
}

// ratePlanRow mirrors the rate_plans table columns exactly.
// baseNightlyRate / weekendRate are stored as integer cents.
// validFrom / validTo are Postgres `date` columns → unitDate custom scanner.
type ratePlanRow struct {
	ID              string     `json:"id"`
	UnitType        string     `json:"unitType"`
	PlanName        string     `json:"planName"`
	BaseNightlyRate int        `json:"baseNightlyRate"`
	WeekendRate     *int       `json:"weekendRate"`
	ValidFrom       unitDate   `json:"validFrom"`
	ValidTo         unitDate   `json:"validTo"`
	IsDefault       bool       `json:"isDefault"`
	CreatedAt       time.Time  `json:"createdAt"`
}

const ratePlanSelectCols = `
	id, unit_type, plan_name, base_nightly_rate, weekend_rate,
	valid_from, valid_to, is_default, created_at`

func scanRatePlan(scanner interface{ Scan(...any) error }) (ratePlanRow, error) {
	var p ratePlanRow
	return p, scanner.Scan(
		&p.ID, &p.UnitType, &p.PlanName, &p.BaseNightlyRate, &p.WeekendRate,
		&p.ValidFrom, &p.ValidTo, &p.IsDefault, &p.CreatedAt,
	)
}

func handleRatePlansList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	var clauses []string
	var args []any
	n := 1

	if ut := q.Get("unitType"); ut != "" {
		clauses = append(clauses, "unit_type = $"+itoa(n))
		args = append(args, ut)
		n++
	}
	if isd := q.Get("isDefault"); isd != "" {
		clauses = append(clauses, "is_default = $"+itoa(n))
		args = append(args, isd == "true")
		n++
	}

	query := `SELECT` + ratePlanSelectCols + ` FROM rate_plans`
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, " AND ")
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch rate plans")
		return
	}
	rows, err := pool.Query(r.Context(), query, args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch rate plans")
		return
	}
	defer rows.Close()

	result := []ratePlanRow{}
	for rows.Next() {
		row, err := scanRatePlan(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch rate plans")
			return
		}
		result = append(result, row)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch rate plans")
		return
	}
	respond.JSON(w, http.StatusOK, result)
}

func handleRatePlanByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch rate plan")
		return
	}
	row, err := scanRatePlan(pool.QueryRow(r.Context(),
		`SELECT`+ratePlanSelectCols+` FROM rate_plans WHERE id = $1`, id,
	))
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Rate plan not found")
		return
	}
	respond.JSON(w, http.StatusOK, row)
}

