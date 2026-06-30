package main

// Ports GET /api/housekeeping from server/routes/housekeeping.ts (US-547).
//
// The Node handler:
//  1. Seeds missing unit_housekeeping_statuses rows (INSERT … WHERE NOT EXISTS)
//  2. LEFT JOINs units + unit_housekeeping_statuses + users WHERE to_rent=true
//  3. Returns via sendSuccess({ data: rows })
//
// The POST /:unitId/status mutation remains on Node.

import (
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/housekeeping", auth.Middleware(http.HandlerFunc(handleHousekeepingList)))
	})
}

type housekeepingRow struct {
	UnitID          string     `json:"unitId"`
	UnitName        string     `json:"unitName"`
	Section         string     `json:"section"`
	Status          *string    `json:"status"`
	UpdatedAt       *time.Time `json:"updatedAt"`
	UpdatedByUserID *string    `json:"updatedByUserId"`
	UpdatedByName   *string    `json:"updatedByName"`
}

func handleHousekeepingList(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch housekeeping statuses")
		return
	}

	// Seed missing rows (matches Node's ensureHousekeepingRows)
	_, _ = pool.Exec(r.Context(), `
		INSERT INTO unit_housekeeping_statuses (id, unit_id, status, updated_at)
		SELECT gen_random_uuid(), u.id, 'DIRTY', NOW()
		FROM units u
		WHERE NOT EXISTS (
			SELECT 1 FROM unit_housekeeping_statuses h WHERE h.unit_id = u.id
		)
	`)

	rows, err := pool.Query(r.Context(), `
		SELECT
			u.id                                                     AS unit_id,
			u.unit_number                                            AS unit_name,
			u.section,
			h.status,
			h.updated_at,
			h.updated_by                                             AS updated_by_user_id,
			usr.first_name || ' ' || COALESCE(usr.last_name, '')    AS updated_by_name
		FROM units u
		LEFT JOIN unit_housekeeping_statuses h ON h.unit_id = u.id
		LEFT JOIN users usr ON usr.id = h.updated_by
		WHERE u.to_rent = true
		ORDER BY u.unit_number
	`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch housekeeping statuses")
		return
	}
	defer rows.Close()

	result := []housekeepingRow{}
	for rows.Next() {
		var row housekeepingRow
		if err := rows.Scan(
			&row.UnitID, &row.UnitName, &row.Section,
			&row.Status, &row.UpdatedAt, &row.UpdatedByUserID, &row.UpdatedByName,
		); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch housekeeping statuses")
			return
		}
		result = append(result, row)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch housekeeping statuses")
		return
	}

	respond.Success(w, result, "")
}
