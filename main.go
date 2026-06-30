// Command pms-gateway is a strangler-fig gateway in front of the Node PMS2 app.
//
// It transparently reverse-proxies ALL requests to the live Node backend
// (UPSTREAM_URL, default http://127.0.0.1:5001), preserving method, headers,
// cookies, body, streaming (SSE) and WebSocket upgrades. As individual PMS2
// endpoints are reimplemented in Go they self-register in the route table and
// take precedence over the catch-all proxy; everything not yet ported keeps
// hitting Node. Node is only retired once every endpoint is ported + verified.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pms-gateway/internal/mw"
)

// secureMux wraps *http.ServeMux so that every handler registered via Handle
// or HandleFunc is automatically wrapped with mw.Secure (helmet, CORS,
// request-id). The catch-all proxy is registered directly on the inner mux
// and is NOT wrapped — Node's headers pass through unchanged.
type secureMux struct {
	inner *http.ServeMux
}

func (s *secureMux) Handle(pattern string, h http.Handler) {
	s.inner.Handle(pattern, mw.Secure(h))
}

func (s *secureMux) HandleFunc(pattern string, fn func(http.ResponseWriter, *http.Request)) {
	s.inner.Handle(pattern, mw.Secure(http.HandlerFunc(fn)))
}

func main() {
	port := getenv("PORT", "5002")
	upstreamURL := getenv("UPSTREAM_URL", "http://127.0.0.1:5001")

	upstream, err := url.Parse(upstreamURL)
	if err != nil {
		log.Fatalf("invalid UPSTREAM_URL %q: %v", upstreamURL, err)
	}

	proxy := newReverseProxy(upstream)

	mux := http.NewServeMux()

	// Gateway's own health check (namespaced so it never shadows an app route).
	// Registered directly on the raw mux — no security headers needed here.
	mux.HandleFunc("GET /__gw/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"gateway":"ok","ported":` + itoa(len(portedRoutes)) + `}`))
	})

	// Ported endpoints register via secureMux so mw.Secure wraps each handler.
	smux := &secureMux{inner: mux}
	for _, reg := range portedRoutes {
		reg(smux, proxy)
	}

	// Static SPA handler: serves dist/ for non-API paths.
	// Registered before the Node proxy so Go can serve the React app
	// independently once Node is retired.  When DIST_DIR is not set or
	// the directory doesn't exist, falls through to the Node proxy.
	spaHandler := newSPAHandler()

	// Catch-all: non-API paths → SPA static files (if available); API paths
	// and any unported routes → Node proxy.
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if spaHandler != nil && !strings.HasPrefix(r.URL.Path, "/api") {
			spaHandler.ServeHTTP(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	}))

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           logging(mux),
		ReadHeaderTimeout: 15 * time.Second,
		// No write timeout: long-poll/SSE/WebSocket connections to PMS2 must stay open.
		IdleTimeout: 120 * time.Second,
	}

	go func() {
		log.Printf("pms-gateway listening on :%s → upstream %s (%d ported routes)", port, upstreamURL, len(portedRoutes))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Println("shutting down…")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// newReverseProxy builds a transparent proxy to the upstream Node app.
func newReverseProxy(upstream *url.URL) *httputil.ReverseProxy {
	p := httputil.NewSingleHostReverseProxy(upstream)
	// NewSingleHostReverseProxy rewrites the URL scheme/host but keeps req.Host,
	// so the Node app still sees the original Host header. It also appends
	// X-Forwarded-For. FlushInterval -1 streams responses immediately (SSE).
	p.FlushInterval = -1
	p.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("proxy error %s %s: %v", r.Method, r.URL.Path, err)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("Bad Gateway"))
	}
	return p
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
