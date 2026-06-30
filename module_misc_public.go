package main

// Ports miscellaneous public and light utility GET endpoints.
//
//   GET /api/settings/export              — all app_settings as CSV download (no auth)
//   GET /api/settings/csv-path            — static path to settings CSV file (auth required)
//   GET /api/folio-items/{itemId}/payment-token — stub: 501 Not Implemented
//   GET /api/self-register/{token}        — pre-arrival self-registration token lookup (public)

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/settings/export", handleSettingsExport)
		mux.Handle("GET /api/settings/csv-path", auth.Middleware(http.HandlerFunc(handleSettingsCSVPath)))
		mux.HandleFunc("GET /api/folio-items/{itemId}/payment-token", handleFolioItemPaymentToken)
		mux.HandleFunc("GET /api/self-register/{token}", handleSelfRegisterToken)
	})
}

// handleSettingsExport ports GET /api/settings/export.
// No auth. Generates a CSV download of all app_settings key/value pairs.
func handleSettingsExport(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to export settings")
		return
	}

	rows, err := pool.Query(r.Context(), `SELECT key, value FROM app_settings ORDER BY key`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to export settings")
		return
	}
	defer rows.Close()

	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	_ = cw.Write([]string{"key", "value"})
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			_ = cw.Write([]string{k, v})
		}
	}
	cw.Flush()

	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="settings.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// handleSettingsCSVPath ports GET /api/settings/csv-path.
// Auth required. Returns the filesystem path where settings.csv is written.
func handleSettingsCSVPath(w http.ResponseWriter, r *http.Request) {
	respond.JSON(w, http.StatusOK, map[string]any{"path": "/app/settings.csv"})
}

// handleFolioItemPaymentToken ports GET /api/folio-items/{itemId}/payment-token.
// Returns 501 Not Implemented — payment token generation lives in a separate service.
func handleFolioItemPaymentToken(w http.ResponseWriter, r *http.Request) {
	respond.Error(w, http.StatusNotImplemented, "Payment token generation is not yet implemented")
}

// selfRegisterData is the response for a valid self-registration token.
type selfRegisterData struct {
	GuestName          string  `json:"guestName"`
	Phone              string  `json:"phone"`
	Email              string  `json:"email"`
	PassportNumber     string  `json:"passportNumber"`
	EmergencyContact   string  `json:"emergencyContact"`
	SpecialRequests    string  `json:"specialRequests"`
	CheckInDate        string  `json:"checkInDate"`
	CheckOutDate       string  `json:"checkOutDate"`
	ConfirmationNumber *string `json:"confirmationNumber"`
	AlreadySubmitted   bool    `json:"alreadySubmitted"`
}

// handleSelfRegisterToken ports GET /api/self-register/{token}.
// Public endpoint. Validates the token, checks expiry, and returns pre-filled reservation data.
func handleSelfRegisterToken(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		respond.Error(w, http.StatusBadRequest, "Token is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database not available")
		return
	}

	// Look up the token record.
	var tokenID, reservationID string
	var expiresAt time.Time
	var usedAt *time.Time

	err = pool.QueryRow(r.Context(),
		`SELECT id, reservation_id, expires_at, used_at
		 FROM self_register_tokens WHERE token = $1 LIMIT 1`, token).
		Scan(&tokenID, &reservationID, &expiresAt, &usedAt)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Registration link not found")
		return
	}

	if time.Now().After(expiresAt) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"error":"Registration link has expired"}`))
		return
	}

	// Look up the linked reservation.
	var guestName, checkInDate, checkOutDate string
	var guestPhone, guestEmail, specialRequests, confirmationNumber *string

	err = pool.QueryRow(r.Context(),
		`SELECT guest_name, guest_phone, guest_email, special_requests,
		        check_in_date, check_out_date, confirmation_number
		 FROM reservations WHERE id = $1 LIMIT 1`, reservationID).
		Scan(&guestName, &guestPhone, &guestEmail, &specialRequests,
			&checkInDate, &checkOutDate, &confirmationNumber)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Reservation not found")
		return
	}

	data := selfRegisterData{
		GuestName:          guestName,
		Phone:              ptrStr(guestPhone),
		Email:              ptrStr(guestEmail),
		PassportNumber:     "",
		EmergencyContact:   "",
		SpecialRequests:    ptrStr(specialRequests),
		CheckInDate:        checkInDate,
		CheckOutDate:       checkOutDate,
		ConfirmationNumber: confirmationNumber,
		AlreadySubmitted:   usedAt != nil,
	}

	respond.Success(w, data, "")
}
