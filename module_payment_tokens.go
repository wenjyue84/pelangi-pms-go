package main

// Ports GET /api/payment-tokens/:token — public (unauthenticated) pay-page endpoint.
//
// Token format: base64url(guestId).<hmac-sha256-hex>
// Secret priority: PAYMENT_TOKEN_SECRET > SURVEY_SECRET > "dev-payment-secret"
//
// Response mirrors Node's sendSuccess: { success:true, data:{ guestName, unitNumber,
// outstandingBalance, isPaid, payInfo:{ businessName, bankDetails, duitnowQrUrl } } }

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"strings"

	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/payment-tokens/{token}", handlePaymentTokenLookup)
	})
}

// pmtSecret mirrors Node's getSecret() in server/lib/paymentToken.ts.
func pmtSecret() string {
	if s := os.Getenv("PAYMENT_TOKEN_SECRET"); s != "" {
		return s
	}
	if s := os.Getenv("SURVEY_SECRET"); s != "" {
		return s
	}
	return "dev-payment-secret"
}

// verifyPmtToken mirrors Node's verifyPaymentToken() — HMAC-SHA256 + base64url.
// Returns guestId on success, empty string if token is invalid/forged.
func verifyPmtToken(token string) string {
	if token == "" {
		return ""
	}
	idx := strings.LastIndex(token, ".")
	if idx <= 0 || idx >= len(token)-1 {
		return ""
	}
	payload := token[:idx]
	sig := token[idx+1:]

	mac := hmac.New(sha256.New, []byte(pmtSecret()))
	mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))

	a := []byte(sig)
	b := []byte(expected)
	if len(a) != len(b) || subtle.ConstantTimeCompare(a, b) != 1 {
		return ""
	}

	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || len(decoded) == 0 {
		return ""
	}
	return string(decoded)
}

// pmtOutstandingBalance mirrors Node's getOutstandingBalance(): positive float or 0.
func pmtOutstandingBalance(balanceText string) float64 {
	n, err := strconv.ParseFloat(balanceText, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// pmtSettingValue looks up a single setting key from the settings table.
// Returns nil if the key is missing or an error occurs.
func pmtSettingValue(r *http.Request, key string) *string {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return nil
	}
	var val string
	if err := pool.QueryRow(r.Context(), `SELECT value FROM app_settings WHERE key = $1`, key).Scan(&val); err != nil {
		return nil
	}
	return &val
}

// handlePaymentTokenLookup ports GET /api/payment-tokens/:token.
// No auth required — used by the public guest pay-page.
func handlePaymentTokenLookup(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	guestId := verifyPmtToken(token)
	if guestId == "" {
		respond.Error(w, http.StatusNotFound, "Invalid or expired payment link")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to load payment details")
		return
	}

	row := pool.QueryRow(r.Context(),
		guestSelectSQL+` WHERE id = $1 AND is_archived = false AND deleted_at IS NULL`, guestId)
	g, err := scanGuestRow(row)
	if err != nil {
		// No matching guest → token expired or guest archived.
		respond.Error(w, http.StatusNotFound, "Invalid or expired payment link")
		return
	}

	balance := pmtOutstandingBalance(g.OutstandingBalance)

	businessName := os.Getenv("BUSINESS_NAME")
	if businessName == "" {
		businessName = "Pelangi Capsule Hostel"
	}

	respond.Success(w, map[string]any{
		"guestName":          g.Name,
		"unitNumber":         g.UnitNumber,
		"outstandingBalance": balance,
		"isPaid":             balance <= 0,
		"payInfo": map[string]any{
			"businessName": businessName,
			"bankDetails":  pmtSettingValue(r, "bankDetails"),
			"duitnowQrUrl": pmtSettingValue(r, "duitnowQrUrl"),
		},
	}, "")
}
