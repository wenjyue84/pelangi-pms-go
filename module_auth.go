package main

import (
	"net/http"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/respond"
)

// First ported PMS2 module (proof of the strangler loop):
//   GET /api/auth/me  (server/routes/auth.ts) — auth-protected; returns the
//   current user. Registered behind auth.Middleware so unauthenticated requests
//   get the same {success:false,error:"No token provided"} 401 as Node, and
//   authenticated requests resolve the same DB session as Node.
func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/auth/me", auth.Middleware(http.HandlerFunc(handleAuthMe)))
	})
}

// meUser mirrors the EXACT field order Node's GET /api/auth/me emits:
//
//	res.json({ user: { id, email, firstName, lastName, role } })
//
// firstName/lastName are pointers so a null DB value serializes to JSON null
// (present, not omitted) — matching Node, where an undefined-vs-null distinction
// keeps the keys but with a null value.
type meUser struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	FirstName *string `json:"firstName"`
	LastName  *string `json:"lastName"`
	Role      string  `json:"role"`
}

type meResponse struct {
	User meUser `json:"user"`
}

func handleAuthMe(w http.ResponseWriter, r *http.Request) {
	u, ok := auth.UserFromContext(r.Context())
	if !ok {
		respond.Error(w, 401, "No token provided")
		return
	}
	respond.JSON(w, http.StatusOK, meResponse{User: meUser{
		ID:        u.ID,
		Email:     u.Email,
		FirstName: u.FirstName,
		LastName:  u.LastName,
		Role:      u.Role,
	}})
}
