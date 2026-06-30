// Package cookie mirrors server/lib/cookieConfig.ts — returns http.Cookie
// values that match the Node app's pms_token cookie options exactly so a
// browser that logged in via Node is still authenticated on Go endpoints.
package cookie

import (
	"net/http"
	"os"
)

// isSecure mirrors isCookieSecure(): honours COOKIE_SECURE override, then
// falls back to NODE_ENV === 'production'.
func isSecure() bool {
	if v := os.Getenv("COOKIE_SECURE"); v != "" {
		return v == "true" || v == "1"
	}
	return os.Getenv("NODE_ENV") == "production"
}

// Session returns a new pms_token cookie with the given value and max-age.
// maxAgeSecs mirrors Node's maxAge (in ms) converted: maxAge / 1000.
func Session(token string, maxAgeSecs int) *http.Cookie {
	return &http.Cookie{
		Name:     "pms_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAgeSecs,
	}
}

// Clear returns a cookie that instructs the browser to delete pms_token.
func Clear() *http.Cookie {
	return &http.Cookie{
		Name:   "pms_token",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	}
}
