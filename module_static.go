package main

// module_static.go — SPA static file serving + CSRF token endpoint.
//
// Registers:
//   GET /api/csrf-token  — issues a CSRF token (no auth required)
//
// Static file serving (non-API paths → dist/) is wired directly into main.go's
// catch-all handler so the secureMux wrapping is not applied to asset responses.

import (
	"net/http"
	"os"

	"pms-gateway/internal/csrf"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/csrf-token", handleCsrfToken)
	})
}

// handleCsrfToken ports the GET /api/csrf-token endpoint.
// Ensures a __csrf_sid cookie exists, computes and sets the csrf_token cookie,
// and returns the token value in the response body for the client to cache.
func handleCsrfToken(w http.ResponseWriter, r *http.Request) {
	sid := csrf.EnsureSid(w, r)
	token := csrf.Token(w, sid)

	type csrfResp struct {
		CsrfToken string `json:"csrfToken"`
	}
	respond.Success(w, csrfResp{CsrfToken: token}, "")
}

// newSPAHandler returns an http.Handler that serves static files from dir.
// For paths where the file doesn't exist it falls back to dir/index.html
// so that client-side routing (React Router / Wouter) works correctly.
// If DIST_DIR is not set or the directory doesn't exist, returns nil.
func newSPAHandler() http.Handler {
	dir := os.Getenv("DIST_DIR")
	if dir == "" {
		dir = "dist"
	}
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil
	}
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Try the exact path first.
		if _, err := os.Stat(dir + r.URL.Path); err == nil {
			fs.ServeHTTP(w, r)
			return
		}
		// SPA fallback: unknown paths → index.html.
		http.ServeFile(w, r, dir+"/index.html")
	})
}
