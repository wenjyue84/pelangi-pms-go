// Package mw provides the global middleware chain for Go-ported PMS2 routes,
// matching the Node/Express stack so ported endpoints return the same security,
// CORS, and tracing headers as their Node counterparts.
//
// Usage: wrap every ported handler with mw.Secure before registering it on the
// mux. The catch-all reverse proxy is NOT wrapped — Node's headers pass through
// unchanged.
//
//	mux.Handle("GET /api/foo", mw.Secure(auth.Middleware(http.HandlerFunc(h))))
//
// The secureMux in main.go applies this automatically.
package mw

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
)

// helmetHeaders are the exact static values helmet() adds to every Node
// response. Measured 2026-06-28 against the live prod API on pms-capsule.
var helmetHeaders = [][2]string{
	{"Content-Security-Policy", "default-src 'self';script-src 'self';style-src 'self' 'unsafe-inline';img-src 'self' data: blob:;connect-src 'self';object-src 'none';base-uri 'self';font-src 'self' https: data:;form-action 'self';frame-ancestors 'self';script-src-attr 'none'"},
	{"Cross-Origin-Opener-Policy", "same-origin"},
	{"Cross-Origin-Resource-Policy", "same-origin"},
	{"Origin-Agent-Cluster", "?1"},
	{"Referrer-Policy", "no-referrer"},
	{"Strict-Transport-Security", "max-age=31536000; includeSubDomains"},
	{"X-Content-Type-Options", "nosniff"},
	{"X-DNS-Prefetch-Control", "off"},
	{"X-Download-Options", "noopen"},
	{"X-Frame-Options", "SAMEORIGIN"},
	{"X-Permitted-Cross-Domain-Policies", "none"},
	{"X-XSS-Protection", "0"},
}

// corsAllowedOrigins builds the allowlist from env vars, matching Node's corsOptions
// in vercel-entry.ts. Called once at package init.
func corsAllowedOrigins() []string {
	bases := []string{
		"https://pms-capsule.vercel.app",
		"https://pms-pelangi.vercel.app",
		"https://pms-southern.vercel.app",
	}
	for _, env := range []string{"VERCEL_URL", "PRODUCTION_URL", "CORS_ORIGIN"} {
		if v := os.Getenv(env); v != "" {
			for _, o := range strings.Split(v, ",") {
				if o = strings.TrimSpace(o); o != "" {
					if env == "VERCEL_URL" {
						o = "https://" + o
					}
					bases = append(bases, o)
				}
			}
		}
	}
	return bases
}

var allowedOrigins = corsAllowedOrigins()

// originAllowed mirrors Node's cors origin function in vercel-entry.ts.
func originAllowed(origin string) bool {
	if origin == "" {
		return true
	}
	if strings.Contains(origin, "localhost") || strings.Contains(origin, "127.0.0.1") {
		return true
	}
	for _, allowed := range allowedOrigins {
		if strings.HasPrefix(origin, allowed) || strings.Contains(origin, allowed) {
			return true
		}
	}
	return false
}

// reqID returns a random hex request-ID (24 hex chars ≈ UUID without hyphens).
func reqID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Secure is the global middleware for every Go-ported handler. It adds:
//  1. Helmet static security headers (measured vs live Node 2026-06-28)
//  2. CORS headers matching Node's corsOptions (credentials:true, origin allowlist)
//  3. X-Request-Id (mirrors express-request-id)
//
// Rate-limit headers (express-rate-limit) and CSRF-sid cookie (csrf-csrf) are
// deferred: rate-limit will get its own in-process counter per route when needed;
// CSRF-sid is only refreshed via /api/csrf-token which stays on Node.
func Secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Helmet: static security headers on every response.
		for _, kv := range helmetHeaders {
			w.Header().Set(kv[0], kv[1])
		}

		// 2. CORS.
		origin := r.Header.Get("Origin")
		if origin != "" && originAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		// Vary must be set even when origin is absent so caches split correctly.
		w.Header().Add("Vary", "Origin")
		w.Header().Add("Vary", "Accept-Encoding")

		// Preflight: respond immediately without hitting the handler.
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Admin-Key, x-csrf-token")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// 3. Request-ID (mirrors X-Request-Id from express-request-id).
		w.Header().Set("X-Request-Id", reqID())

		next.ServeHTTP(w, r)
	})
}
