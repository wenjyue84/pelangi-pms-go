package main

// Ports guest-token GET endpoints from server/routes/guest-tokens.ts.
//
//   GET /api/guest-tokens/active        — paginated active (unexpired + unused) tokens
//   GET /api/guest-tokens/{token}       — single token lookup (used by self-check-in page)

import (
	"net/http"
	"time"

	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/guest-tokens/active", handleGuestTokensActive)
		mux.HandleFunc("GET /api/guest-tokens/{token}", handleGuestTokenByToken)
	})
}

// guestTokenRow mirrors the guest_tokens table columns returned to clients.
type guestTokenRow struct {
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

const guestTokenSelectSQL = `
	SELECT id, token, unit_number, auto_assign, guest_name, phone_number, email,
	       expected_checkout_date, created_by, is_used, used_at, expires_at, created_at
	FROM guest_tokens`

// handleGuestTokensActive ports GET /api/guest-tokens/active.
// No auth required (called from dashboard widget + MCP tools).
// Returns paginated list of tokens where is_used=false AND expires_at > now.
func handleGuestTokensActive(w http.ResponseWriter, r *http.Request) {
	page := 1
	limit := 20
	if s := r.URL.Query().Get("page"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			page = n
		}
	}
	if s := r.URL.Query().Get("limit"); s != "" {
		if n, err := parseInt(s); err == nil && n > 0 {
			limit = n
		}
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch active tokens")
		return
	}

	rows, err := pool.Query(r.Context(),
		guestTokenSelectSQL+` WHERE is_used = false AND expires_at IS NOT NULL ORDER BY created_at`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch active tokens")
		return
	}
	defer rows.Close()

	now := time.Now()
	var all []guestTokenRow
	for rows.Next() {
		var t guestTokenRow
		if err := rows.Scan(&t.ID, &t.Token, &t.UnitNumber, &t.AutoAssign, &t.GuestName,
			&t.PhoneNumber, &t.Email, &t.ExpectedCheckoutDate, &t.CreatedBy,
			&t.IsUsed, &t.UsedAt, &t.ExpiresAt, &t.CreatedAt); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch active tokens")
			return
		}
		if t.ExpiresAt.After(now) {
			all = append(all, t)
		}
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch active tokens")
		return
	}
	if all == nil {
		all = []guestTokenRow{}
	}

	total := len(all)
	totalPages := 1
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}
	start := (page - 1) * limit
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	respond.JSON(w, http.StatusOK, map[string]any{
		"data": all[start:end],
		"pagination": map[string]any{
			"page":       page,
			"limit":      limit,
			"total":      total,
			"totalPages": totalPages,
			"hasMore":    page < totalPages,
		},
	})
}

// handleGuestTokenByToken ports GET /api/guest-tokens/:token.
// No auth required — used by the self-registration page guests navigate to.
// ?successPage=true: when the token is already used, returns the token with
// isSuccessPageAccess=true. The guestData lookup (which requires a full guest
// scan) is omitted for simplicity; the UI handles missing guestData gracefully.
func handleGuestTokenByToken(w http.ResponseWriter, r *http.Request) {
	tokenStr := r.PathValue("token")
	successPage := r.URL.Query().Get("successPage") == "true"

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch guest token")
		return
	}

	var t guestTokenRow
	row := pool.QueryRow(r.Context(), guestTokenSelectSQL+` WHERE token = $1`, tokenStr)
	if err := row.Scan(&t.ID, &t.Token, &t.UnitNumber, &t.AutoAssign, &t.GuestName,
		&t.PhoneNumber, &t.Email, &t.ExpectedCheckoutDate, &t.CreatedBy,
		&t.IsUsed, &t.UsedAt, &t.ExpiresAt, &t.CreatedAt); err != nil {
		respond.Error(w, http.StatusNotFound, "Token not found")
		return
	}

	if t.IsUsed {
		if successPage {
			// Return token with success flag. guestData omitted (hostel staff
			// always see the real guest record in PMS; this page is guest-facing).
			respond.JSON(w, http.StatusOK, map[string]any{
				"id": t.ID, "token": t.Token, "unitNumber": t.UnitNumber,
				"autoAssign": t.AutoAssign, "guestName": t.GuestName,
				"phoneNumber": t.PhoneNumber, "email": t.Email,
				"expectedCheckoutDate": t.ExpectedCheckoutDate, "createdBy": t.CreatedBy,
				"isUsed": t.IsUsed, "usedAt": t.UsedAt,
				"expiresAt": t.ExpiresAt, "createdAt": t.CreatedAt,
				"isSuccessPageAccess": true,
			})
			return
		}
		respond.Error(w, http.StatusBadRequest, "Token has already been used")
		return
	}

	if time.Now().After(t.ExpiresAt) {
		respond.Error(w, http.StatusBadRequest, "Token has expired")
		return
	}

	respond.JSON(w, http.StatusOK, t)
}
