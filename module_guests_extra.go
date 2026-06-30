package main

// Ports additional guest GET endpoints.
//
//   GET /api/guests/{id}/communication-preferences — per-guest comm opt-ins (auth required)

import (
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/guests/{id}/communication-preferences",
			auth.Middleware(http.HandlerFunc(handleGuestCommPrefs)))
	})
}

// commPrefs mirrors one guest_communication_preferences row.
type commPrefs struct {
	ID                     string    `json:"id"`
	GuestID                string    `json:"guestId"`
	PropertyID             string    `json:"propertyId"`
	EmailOptIn             bool      `json:"emailOptIn"`
	SmsOptIn               bool      `json:"smsOptIn"`
	WhatsappOptIn          bool      `json:"whatsappOptIn"`
	ReminderNotifications  bool      `json:"reminderNotifications"`
	PromotionalEmails      bool      `json:"promotionalEmails"`
	MarketingEmails        bool      `json:"marketingEmails"`
	LastUpdated            time.Time `json:"lastUpdated"`
	CreatedAt              time.Time `json:"createdAt"`
}

// handleGuestCommPrefs ports GET /api/guests/{id}/communication-preferences.
// Auth required. Returns stored prefs or default values if none exist.
func handleGuestCommPrefs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		respond.Error(w, http.StatusBadRequest, "Guest ID is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch communication preferences")
		return
	}

	// Verify guest exists.
	var guestExists bool
	var guestPropertyID *string
	_ = pool.QueryRow(r.Context(),
		`SELECT true, property_id FROM guests WHERE id = $1 AND deleted_at IS NULL LIMIT 1`,
		id).Scan(&guestExists, &guestPropertyID)
	if !guestExists {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}

	propertyID := ptrStr(guestPropertyID)
	if propertyID == "" {
		propertyID = "pelangi"
	}

	// Try to load stored prefs.
	var prefs commPrefs
	err = pool.QueryRow(r.Context(),
		`SELECT id, guest_id, property_id, email_opt_in, sms_opt_in, whatsapp_opt_in,
		        reminder_notifications, promotional_emails, marketing_emails,
		        last_updated, created_at
		 FROM guest_communication_preferences WHERE guest_id = $1 LIMIT 1`, id).
		Scan(&prefs.ID, &prefs.GuestID, &prefs.PropertyID,
			&prefs.EmailOptIn, &prefs.SmsOptIn, &prefs.WhatsappOptIn,
			&prefs.ReminderNotifications, &prefs.PromotionalEmails, &prefs.MarketingEmails,
			&prefs.LastUpdated, &prefs.CreatedAt)

	if err != nil {
		// Return defaults — matches the Node in-memory fallback behaviour.
		now := time.Now().UTC()
		prefs = commPrefs{
			ID:                    "mem-" + id,
			GuestID:               id,
			PropertyID:            propertyID,
			EmailOptIn:            true,
			SmsOptIn:              false,
			WhatsappOptIn:         true,
			ReminderNotifications: true,
			PromotionalEmails:     false,
			MarketingEmails:       false,
			LastUpdated:           now,
			CreatedAt:             now,
		}
	}

	respond.JSON(w, http.StatusOK, prefs)
}
