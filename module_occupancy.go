package main

// Ports GET /api/occupancy from server/routes/dashboard.ts.
//
// Node implementation fetches all units + all checked-in guests in-process and
// computes the counts. We collapse that into a single correlated SQL statement
// for efficiency while producing the identical JSON response.

import (
	"net/http"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/occupancy", auth.Middleware(http.HandlerFunc(handleOccupancy)))
	})
}

type occupancyResp struct {
	Total         int `json:"total"`
	Occupied      int `json:"occupied"`
	Available     int `json:"available"`
	OccupancyRate int `json:"occupancyRate"`
}

// handleOccupancy ports GET /api/occupancy.
// Returns { total, occupied, available, occupancyRate } for rentable units only.
//
// "occupied" mirrors Node: count of checked-in guests whose unit is rentable,
// NOT distinct occupied units. occupancyRate = min(100, round(occupied/total×100)).
func handleOccupancy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=30")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get occupancy data")
		return
	}

	var total, occupied int
	err = pool.QueryRow(r.Context(), `
		SELECT
			(SELECT COUNT(*) FROM units WHERE to_rent = true) AS total,
			(SELECT COUNT(*) FROM guests g
			 WHERE g.is_checked_in = true
			   AND g.is_archived   = false
			   AND g.deleted_at   IS NULL
			   AND EXISTS (
				   SELECT 1 FROM units u
				   WHERE u.unit_number = g.unit_number
				     AND u.to_rent = true
			   )
			) AS occupied
	`).Scan(&total, &occupied)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get occupancy data")
		return
	}

	available := total - occupied
	if available < 0 {
		available = 0
	}
	rate := 0
	if total > 0 {
		rate = int(float64(occupied) / float64(total) * 100)
		if rate > 100 {
			rate = 100
		}
	}

	respond.JSON(w, http.StatusOK, occupancyResp{
		Total:         total,
		Occupied:      occupied,
		Available:     available,
		OccupancyRate: rate,
	})
}
