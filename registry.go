package main

import "net/http"

// RouteRegistry is the minimal mux surface that module init() functions use
// to register ported endpoints. The concrete value passed at startup is a
// *secureMux (defined in main.go) which applies mw.Secure to every handler
// before forwarding to the underlying *http.ServeMux — security headers are
// applied automatically without touching the catch-all proxy.
type RouteRegistry interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, fn func(http.ResponseWriter, *http.Request))
}

// portedRoutes holds per-module route registrations. Each ported PMS2 module
// adds a func (in its own file) via an init() calling registerPorted; the func
// registers its specific path patterns on the mux. Anything not registered
// falls through to the catch-all reverse proxy (Node). `fallback` is the proxy,
// so a partially-ported module can still delegate edge cases to Node.
var portedRoutes []func(mux RouteRegistry, fallback http.Handler)

func registerPorted(f func(mux RouteRegistry, fallback http.Handler)) {
	portedRoutes = append(portedRoutes, f)
}
