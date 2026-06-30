// Package csrf implements the double-submit cookie CSRF protection pattern,
// mirroring server/middleware/csrf.ts (csrf-csrf library).
//
// Flow:
//  1. Client calls GET /api/csrf-token → Go sets __csrf_sid cookie + csrf_token
//     cookie, returns token in JSON body.
//  2. Client includes the token value in x-csrf-token header (or _csrf body)
//     on all state-changing requests.
//  3. Check(w, r) validates the token on mutations; returns false + 403 on failure.
//
// Token = HMAC-SHA256(CSRF_SECRET, __csrf_sid), base64url-encoded.
// Validation: HMAC(secret, sid from __csrf_sid cookie) == x-csrf-token header.
package csrf

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// secret is loaded once at startup from CSRF_SECRET env var.
var secret = func() []byte {
	s := os.Getenv("CSRF_SECRET")
	if s == "" {
		if os.Getenv("NODE_ENV") == "production" {
			panic("CSRF_SECRET must be set in production")
		}
		s = "pms2-csrf-dev-secret-change-in-production"
	}
	return []byte(s)
}()

// skipPaths mirrors csrf.ts SKIP_PATHS + SKIP_PREFIXES.
var skipPrefixes = []string{
	"/api/csrf-token",
	"/api/health",
	"/api/public/",
	"/api/admin/daily-report",
	"/api/mcp",
	"/api/guests/cron/",
	"/api/reservations/cron/",
	"/api/webhooks/",
	"/api/payments/",
}

// sign computes HMAC-SHA256(secret, sid) and returns base64url-encoded digest.
func sign(sid string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(sid))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// newSid generates a UUID v4 string (matches Node's randomUUID()).
func newSid() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand unavailable: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// shouldSkip returns true when CSRF validation is not required for this request.
func shouldSkip(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	p := r.URL.Path
	for _, prefix := range skipPrefixes {
		if p == prefix || strings.HasPrefix(p, prefix) {
			return true
		}
	}
	if os.Getenv("NODE_ENV") == "test" {
		return true
	}
	return false
}

// EnsureSid guarantees a __csrf_sid cookie exists on the response.
// Returns the current (or newly created) sid value.
func EnsureSid(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("__csrf_sid"); err == nil && c.Value != "" {
		return c.Value
	}
	sid := newSid()
	isProduction := os.Getenv("NODE_ENV") == "production"
	http.SetCookie(w, &http.Cookie{
		Name:     "__csrf_sid",
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		Secure:   isProduction,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 60 * 60, // 7 days
	})
	return sid
}

// Token computes and returns the CSRF token for the given session ID.
// Also sets the csrf_token httpOnly cookie so the browser carries it.
func Token(w http.ResponseWriter, sid string) string {
	token := sign(sid)
	isProduction := os.Getenv("NODE_ENV") == "production"
	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isProduction,
		SameSite: http.SameSiteLaxMode,
	})
	return token
}

// Check validates the CSRF token for mutation requests.
// Returns true if the request is valid (or CSRF is not required for this request).
// On failure, writes a 403 JSON response and returns false — the caller must
// return immediately without processing the request further.
func Check(w http.ResponseWriter, r *http.Request) bool {
	if shouldSkip(r) {
		return true
	}

	c, err := r.Cookie("__csrf_sid")
	if err != nil || c.Value == "" {
		writeForbidden(w)
		return false
	}

	expected := sign(c.Value)

	provided := r.Header.Get("x-csrf-token")
	if provided == "" {
		provided = r.FormValue("_csrf")
	}

	if !hmac.Equal([]byte(provided), []byte(expected)) {
		writeForbidden(w)
		return false
	}
	return true
}

func writeForbidden(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"success":false,"error":"Invalid or missing CSRF token"}`))
}
