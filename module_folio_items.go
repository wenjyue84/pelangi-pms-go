package main

// Ports GET /api/folio-items/:guestId from server/routes/folio-items.ts.
//
// Returns all folio items for a given guest via sendSuccess envelope.
// The paymentToken field is returned encrypted (not decrypted) — matching
// Node's behaviour for this endpoint. The decrypt-for-display endpoint
// (GET /:itemId/payment-token) remains on Node as it is a stub anyway.
//
// POST / (create) remains on Node.

import (
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/folio-items/{guestId}", auth.Middleware(http.HandlerFunc(handleFolioItemsByGuest)))
	})
}

type folioItemRow struct {
	ID           string     `json:"id"`
	GuestID      string     `json:"guestId"`
	Description  string     `json:"description"`
	Amount       string     `json:"amount"`
	Tax          string     `json:"tax"`
	Category     string     `json:"category"`
	PaymentToken *string    `json:"paymentToken"`
	CreatedBy    *string    `json:"createdBy"`
	CreatedAt    time.Time  `json:"createdAt"`
}

func handleFolioItemsByGuest(w http.ResponseWriter, r *http.Request) {
	guestID := r.PathValue("guestId")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch folio items")
		return
	}

	rows, err := pool.Query(r.Context(),
		`SELECT id, guest_id, description, amount, tax, category, payment_token, created_by, created_at
		 FROM folio_items
		 WHERE guest_id = $1
		 ORDER BY created_at`, guestID,
	)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch folio items")
		return
	}
	defer rows.Close()

	items := []folioItemRow{}
	for rows.Next() {
		var item folioItemRow
		if err := rows.Scan(
			&item.ID, &item.GuestID, &item.Description, &item.Amount, &item.Tax,
			&item.Category, &item.PaymentToken, &item.CreatedBy, &item.CreatedAt,
		); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch folio items")
			return
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch folio items")
		return
	}

	respond.Success(w, items, "")
}
