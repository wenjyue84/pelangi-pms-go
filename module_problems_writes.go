package main

// Ports write endpoints for /api/problems from server/routes/problems.ts.
//
// Ported:
//   POST   /api/problems                — create a new problem (reportedBy from auth user)
//   PUT    /api/problems/{id}           — update problem details (unitNumber, description)
//   PATCH  /api/problems/{id}/resolve   — mark problem resolved (resolvedBy from auth user)
//   DELETE /api/problems/{id}           — delete problem
//   POST   /api/problems/bulk-import    — bulk import problems from items array

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Specific sub-paths first to avoid shadowing.
		mux.Handle("POST /api/problems/bulk-import",
			auth.Middleware(http.HandlerFunc(handleProblemsBulkImport)))
		mux.Handle("POST /api/problems",
			auth.Middleware(http.HandlerFunc(handleProblemsCreate)))
		mux.Handle("PUT /api/problems/{id}",
			auth.Middleware(http.HandlerFunc(handleProblemsUpdate)))
		mux.Handle("PATCH /api/problems/{id}/resolve",
			auth.Middleware(http.HandlerFunc(handleProblemsResolve)))
		mux.Handle("DELETE /api/problems/{id}",
			auth.Middleware(http.HandlerFunc(handleProblemsDelete)))
	})
}

// ─── POST /api/problems ──────────────────────────────────────────────────────

func handleProblemsCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	user, _ := auth.UserFromContext(r.Context())

	var body struct {
		UnitNumber  string `json:"unitNumber"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	body.UnitNumber = strings.ToUpper(strings.TrimSpace(body.UnitNumber))
	body.Description = strings.TrimSpace(body.Description)

	if body.UnitNumber == "" {
		respond.Error(w, http.StatusBadRequest, "Unit number is required")
		return
	}
	if len(body.Description) < 10 {
		respond.Error(w, http.StatusBadRequest, "Problem description must be at least 10 characters long")
		return
	}
	if len(body.Description) > 500 {
		respond.Error(w, http.StatusBadRequest, "Problem description must not exceed 500 characters")
		return
	}

	// reportedBy: username > email > "Unknown"
	reportedBy := "Unknown"
	if user != nil {
		if user.Username != nil && *user.Username != "" {
			reportedBy = *user.Username
		} else if user.Email != "" {
			reportedBy = user.Email
		}
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	row := pool.QueryRow(r.Context(),
		`INSERT INTO unit_problems (unit_number, description, reported_by)
		 VALUES ($1, $2, $3)
		 RETURNING `+problemSelectCols,
		body.UnitNumber, body.Description, reportedBy,
	)
	p, err := scanProblem(row)
	if err != nil {
		log.Printf("[problems] create: %v", err)
		respond.Error(w, http.StatusBadRequest, "Failed to create problem")
		return
	}

	respond.JSON(w, http.StatusOK, p)
}

// ─── PUT /api/problems/{id} ──────────────────────────────────────────────────

func handleProblemsUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	id := r.PathValue("id")

	var body struct {
		UnitNumber  string `json:"unitNumber"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	body.UnitNumber = strings.ToUpper(strings.TrimSpace(body.UnitNumber))
	body.Description = strings.TrimSpace(body.Description)

	if body.UnitNumber == "" {
		respond.Error(w, http.StatusBadRequest, "Unit number is required")
		return
	}
	if len(body.Description) < 10 {
		respond.Error(w, http.StatusBadRequest, "Problem description must be at least 10 characters long")
		return
	}
	if len(body.Description) > 500 {
		respond.Error(w, http.StatusBadRequest, "Problem description must not exceed 500 characters")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Check if problem exists and get its current unitNumber.
	var existingUnitNumber string
	err = pool.QueryRow(r.Context(),
		`SELECT unit_number FROM unit_problems WHERE id = $1`, id,
	).Scan(&existingUnitNumber)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Problem not found")
		return
	}

	// If unit number is changing, check the new unit has no other active problem.
	if !strings.EqualFold(body.UnitNumber, existingUnitNumber) {
		var conflictCount int
		err = pool.QueryRow(r.Context(),
			`SELECT COUNT(*) FROM unit_problems
			 WHERE unit_number = $1 AND is_resolved = false AND id != $2`,
			body.UnitNumber, id,
		).Scan(&conflictCount)
		if err != nil {
			log.Printf("[problems] update conflict check: %v", err)
			respond.Error(w, http.StatusInternalServerError, "Database error")
			return
		}
		if conflictCount > 0 {
			respond.Error(w, http.StatusBadRequest,
				"The target unit already has an active problem. Please resolve it first.")
			return
		}
	}

	row := pool.QueryRow(r.Context(),
		`UPDATE unit_problems
		 SET unit_number = $1, description = $2
		 WHERE id = $3
		 RETURNING `+problemSelectCols,
		body.UnitNumber, body.Description, id,
	)
	p, err := scanProblem(row)
	if err != nil {
		log.Printf("[problems] update: %v", err)
		respond.Error(w, http.StatusNotFound, "Problem not found")
		return
	}

	respond.JSON(w, http.StatusOK, p)
}

// ─── PATCH /api/problems/{id}/resolve ───────────────────────────────────────

func handleProblemsResolve(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	id := r.PathValue("id")
	user, _ := auth.UserFromContext(r.Context())

	var body struct {
		Notes *string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Notes != nil && len(*body.Notes) > 500 {
		respond.Error(w, http.StatusBadRequest, "Resolution notes must not exceed 500 characters")
		return
	}

	resolvedBy := "Unknown"
	if user != nil {
		if user.Username != nil && *user.Username != "" {
			resolvedBy = *user.Username
		} else if user.Email != "" {
			resolvedBy = user.Email
		}
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	now := time.Now()
	row := pool.QueryRow(r.Context(),
		`UPDATE unit_problems
		 SET is_resolved = true, resolved_by = $1, resolved_at = $2, notes = COALESCE($3, notes)
		 WHERE id = $4
		 RETURNING `+problemSelectCols,
		resolvedBy, now, body.Notes, id,
	)
	p, err := scanProblem(row)
	if err != nil {
		log.Printf("[problems] resolve: %v", err)
		respond.Error(w, http.StatusNotFound, "Problem not found")
		return
	}

	respond.JSON(w, http.StatusOK, p)
}

// ─── DELETE /api/problems/{id} ───────────────────────────────────────────────

func handleProblemsDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(),
		`DELETE FROM unit_problems WHERE id = $1`, id)
	if err != nil || tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Problem not found")
		return
	}

	respond.Success(w, nil, "Problem deleted successfully")
}

// ─── POST /api/problems/bulk-import ─────────────────────────────────────────

func handleProblemsBulkImport(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body struct {
		Items []struct {
			UnitNumber  string  `json:"unitNumber"`
			Description string  `json:"description"`
			ReportedBy  string  `json:"reportedBy"`
			ReportedAt  *string `json:"reportedAt"`
		} `json:"items"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if len(body.Items) == 0 {
		respond.Error(w, http.StatusBadRequest, "items must have at least 1 entry")
		return
	}
	if len(body.Items) > 50 {
		respond.Error(w, http.StatusBadRequest, "items must not exceed 50 entries")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	created := 0
	errors := []string{}

	for _, item := range body.Items {
		unitNumber := strings.ToUpper(strings.TrimSpace(item.UnitNumber))
		description := strings.TrimSpace(item.Description)
		reportedBy := strings.TrimSpace(item.ReportedBy)

		if unitNumber == "" || len(description) < 5 || reportedBy == "" {
			errors = append(errors, unitNumber+": validation failed")
			continue
		}

		var insertErr error
		if item.ReportedAt != nil && *item.ReportedAt != "" {
			_, insertErr = pool.Exec(r.Context(),
				`INSERT INTO unit_problems (unit_number, description, reported_by, reported_at)
				 VALUES ($1, $2, $3, $4::timestamptz)`,
				unitNumber, description, reportedBy, *item.ReportedAt,
			)
		} else {
			_, insertErr = pool.Exec(r.Context(),
				`INSERT INTO unit_problems (unit_number, description, reported_by)
				 VALUES ($1, $2, $3)`,
				unitNumber, description, reportedBy,
			)
		}

		if insertErr != nil {
			log.Printf("[problems] bulk-import item %s: %v", unitNumber, insertErr)
			errors = append(errors, unitNumber+": "+insertErr.Error())
		} else {
			created++
		}
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"created": created,
		"errors":  errors,
	})
}
