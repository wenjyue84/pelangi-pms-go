package main

// Ports GET /api/dashboard from server/routes/dashboard.ts.
//
// Node makes 6 storage calls concurrently. We replicate that with goroutines.
// Cache-Control: public, max-age=15 (same as Node).
//
// Sub-queries:
//   1. occupancy — reuses the module_occupancy SQL (total/occupied/available/rate)
//   2. guests — all checked-in guests, paginated as { data, pagination }
//   3. activeTokens — guest_tokens where is_used=false AND expires_at > now
//   4. unreadNotifications — admin_notifications where is_read=false (graceful fallback)
//   5. todayArrivals — reservations check_in_date=today, status confirmed/pending
//   6. upcomingReservations — next 7 days confirmed/pending (count only)
//
// Other dashboard routes (/storage/info, /calendar/occupancy/:year/:month,
// /dashboard/forecast) remain on Node.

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
		mux.HandleFunc("GET /api/storage/info", handleStorageInfo)
		mux.Handle("GET /api/dashboard", auth.Middleware(http.HandlerFunc(handleDashboard)))
	})
}

// handleStorageInfo ports GET /api/storage/info.
// No auth required. Always returns DatabaseStorage since Go only runs with a real DB.
func handleStorageInfo(w http.ResponseWriter, r *http.Request) {
	respond.JSON(w, http.StatusOK, map[string]any{
		"type":       "DatabaseStorage",
		"isDatabase": true,
		"label":      "Database",
	})
}

// ─── Sub-query result types ───────────────────────────────────────────────

type dashPagMeta struct {
	Page       int  `json:"page"`
	Limit      int  `json:"limit"`
	Total      int  `json:"total"`
	TotalPages int  `json:"totalPages"`
	HasMore    bool `json:"hasMore"`
}

// paginateAll wraps a full slice (no slicing) matching Node's paginate(data, undefined).
func paginateAll[T any](items []T) map[string]any {
	n := len(items)
	return map[string]any{
		"data": items,
		"pagination": dashPagMeta{
			Page: 1, Limit: n, Total: n, TotalPages: 1, HasMore: false,
		},
	}
}

// ─── Handler ─────────────────────────────────────────────────────────────

func handleDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=15")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch dashboard data")
		return
	}

	type result[T any] struct {
		v   T
		err error
	}

	// 1. Occupancy
	type occupancyResult struct {
		Total         int     `json:"total"`
		Occupied      int     `json:"occupied"`
		Available     int     `json:"available"`
		OccupancyRate float64 `json:"occupancyRate"`
	}
	occCh := make(chan result[occupancyResult], 1)
	go func() {
		var total, occupied int
		err := pool.QueryRow(r.Context(), `
			SELECT
				(SELECT COUNT(*) FROM units WHERE to_rent = true),
				(SELECT COUNT(*) FROM guests
				 WHERE is_checked_in = true
				   AND is_archived = false
				   AND deleted_at IS NULL
				   AND unit_number IN (SELECT unit_number FROM units WHERE to_rent = true))`).
			Scan(&total, &occupied)
		if err != nil {
			occCh <- result[occupancyResult]{err: err}
			return
		}
		available := total - occupied
		rate := 0.0
		if total > 0 {
			rate = float64(occupied) / float64(total)
		}
		occCh <- result[occupancyResult]{v: occupancyResult{total, occupied, available, rate}}
	}()

	// 2. Checked-in guests (full list, no pagination args)
	type guestListResult = map[string]any
	guestCh := make(chan result[guestListResult], 1)
	go func() {
		rows, err := pool.Query(r.Context(),
			guestSelectSQL+` WHERE is_checked_in = true AND is_archived = false AND deleted_at IS NULL`)
		if err != nil {
			guestCh <- result[guestListResult]{err: err}
			return
		}
		defer rows.Close()
		var items []guestCheckedInItem
		for rows.Next() {
			g, err := scanGuestRow(rows)
			if err != nil {
				guestCh <- result[guestListResult]{err: err}
				return
			}
			g.decryptPII()
			items = append(items, toCheckedInItem(g))
		}
		if rows.Err() != nil {
			guestCh <- result[guestListResult]{err: rows.Err()}
			return
		}
		if items == nil {
			items = []guestCheckedInItem{}
		}
		guestCh <- result[guestListResult]{v: paginateAll(items)}
	}()

	// 3. Active guest tokens (is_used=false AND expires_at > now)
	type tokenRow struct {
		ID                   string     `json:"id"`
		Token                string     `json:"token"`
		UnitNumber           *string    `json:"unitNumber"`
		AutoAssign           bool       `json:"autoAssign"`
		GuestName            *string    `json:"guestName"`
		PhoneNumber          *string    `json:"phoneNumber"`
		Email                *string    `json:"email"`
		ExpectedCheckoutDate *string    `json:"expectedCheckoutDate"`
		CreatedBy            string     `json:"createdBy"`
		IsUsed               bool       `json:"isUsed"`
		UsedAt               *time.Time `json:"usedAt"`
		ExpiresAt            time.Time  `json:"expiresAt"`
		CreatedAt            time.Time  `json:"createdAt"`
	}
	tokenCh := make(chan result[map[string]any], 1)
	go func() {
		rows, err := pool.Query(r.Context(), `
			SELECT id, token, unit_number, auto_assign, guest_name, phone_number, email,
			       expected_checkout_date, created_by, is_used, used_at, expires_at, created_at
			FROM guest_tokens
			WHERE is_used = false AND expires_at IS NOT NULL
			ORDER BY created_at`)
		if err != nil {
			tokenCh <- result[map[string]any]{err: err}
			return
		}
		defer rows.Close()
		now := time.Now()
		var tokens []tokenRow
		for rows.Next() {
			var t tokenRow
			if err := rows.Scan(&t.ID, &t.Token, &t.UnitNumber, &t.AutoAssign, &t.GuestName,
				&t.PhoneNumber, &t.Email, &t.ExpectedCheckoutDate, &t.CreatedBy,
				&t.IsUsed, &t.UsedAt, &t.ExpiresAt, &t.CreatedAt); err != nil {
				tokenCh <- result[map[string]any]{err: err}
				return
			}
			if t.ExpiresAt.After(now) {
				tokens = append(tokens, t)
			}
		}
		if rows.Err() != nil {
			tokenCh <- result[map[string]any]{err: rows.Err()}
			return
		}
		if tokens == nil {
			tokens = []tokenRow{}
		}
		tokenCh <- result[map[string]any]{v: paginateAll(tokens)}
	}()

	// 4. Unread admin notifications (graceful fallback if table missing)
	type notifRow struct {
		ID         string     `json:"id"`
		Type       string     `json:"type"`
		Title      string     `json:"title"`
		Message    string     `json:"message"`
		GuestID    *string    `json:"guestId"`
		UnitNumber *string    `json:"unitNumber"`
		IsRead     bool       `json:"isRead"`
		CreatedAt  time.Time  `json:"createdAt"`
	}
	notifCh := make(chan result[map[string]any], 1)
	go func() {
		rows, err := pool.Query(r.Context(), `
			SELECT id, type, title, message, guest_id, unit_number, is_read, created_at
			FROM admin_notifications
			WHERE is_read = false
			ORDER BY created_at`)
		if err != nil {
			// Graceful fallback: return empty if table doesn't exist yet
			if strings.Contains(err.Error(), "admin_notifications") ||
				strings.Contains(err.Error(), "does not exist") {
				notifCh <- result[map[string]any]{v: map[string]any{
					"data":       []any{},
					"pagination": map[string]any{"total": 0, "page": 1, "limit": 10, "pages": 0},
				}}
				return
			}
			notifCh <- result[map[string]any]{err: err}
			return
		}
		defer rows.Close()
		var notifs []notifRow
		for rows.Next() {
			var n notifRow
			if err := rows.Scan(&n.ID, &n.Type, &n.Title, &n.Message, &n.GuestID,
				&n.UnitNumber, &n.IsRead, &n.CreatedAt); err != nil {
				notifCh <- result[map[string]any]{err: err}
				return
			}
			notifs = append(notifs, n)
		}
		if rows.Err() != nil {
			notifCh <- result[map[string]any]{err: rows.Err()}
			return
		}
		if notifs == nil {
			notifs = []notifRow{}
		}
		notifCh <- result[map[string]any]{v: paginateAll(notifs)}
	}()

	// 5. Today arrivals (same SQL as getTodayArrivals)
	type arrivalsResult = []reservationRow
	arrivalsCh := make(chan result[arrivalsResult], 1)
	go func() {
		today := time.Now().UTC().Format("2006-01-02")
		rows, err := pool.Query(r.Context(),
			`SELECT `+resvSelectCols+` FROM reservations
			 WHERE deleted_at IS NULL
			   AND check_in_date = $1
			   AND status IN ('confirmed','pending')
			 ORDER BY guest_name`, today)
		if err != nil {
			arrivalsCh <- result[arrivalsResult]{v: []reservationRow{}}
			return
		}
		defer rows.Close()
		var arr []reservationRow
		for rows.Next() {
			row, err := scanReservation(rows)
			if err != nil {
				arrivalsCh <- result[arrivalsResult]{v: []reservationRow{}}
				return
			}
			arr = append(arr, row)
		}
		if arr == nil {
			arr = []reservationRow{}
		}
		arrivalsCh <- result[arrivalsResult]{v: arr}
	}()

	// 6. Upcoming reservations count (next 7 days, confirmed/pending)
	upcomingCh := make(chan result[int], 1)
	go func() {
		today := time.Now().UTC().Format("2006-01-02")
		future := time.Now().UTC().AddDate(0, 0, 7).Format("2006-01-02")
		var cnt int
		err := pool.QueryRow(r.Context(), `
			SELECT COUNT(*) FROM reservations
			WHERE deleted_at IS NULL
			  AND check_in_date >= $1
			  AND check_in_date <= $2
			  AND status IN ('confirmed','pending')`, today, future).Scan(&cnt)
		if err != nil {
			cnt = 0
		}
		upcomingCh <- result[int]{v: cnt}
	}()

	// Collect all results
	occ := <-occCh
	guests := <-guestCh
	tokens := <-tokenCh
	notifs := <-notifCh
	arrivals := <-arrivalsCh
	upcoming := <-upcomingCh

	if occ.err != nil || guests.err != nil || tokens.err != nil || notifs.err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch dashboard data")
		return
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"occupancy":             occ.v,
		"guests":                guests.v,
		"activeTokens":          tokens.v,
		"unreadNotifications":   notifs.v,
		"todayArrivals":         arrivals.v,
		"upcomingReservationCount": upcoming.v,
		"timestamp":             time.Now().UTC().Format(time.RFC3339),
	})
}

