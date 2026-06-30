package main

// Ports GET /api/users from server/routes/users.ts.
//
// Mutation endpoints (POST, PATCH, DELETE) remain on Node — they involve
// password hashing, uniqueness checks, and role-escalation guards that
// are better kept in one place while the strangler migration proceeds.
//
// GET /api/users behaviour:
//   - Admin: returns all users (same columns as Drizzle select().from(users))
//   - Staff: returns only the requesting user
//
// Node sends ALL DB columns via res.json(users) — including password hash.
// The Go port mirrors this exactly for byte-compatibility.

import (
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/users", auth.Middleware(http.HandlerFunc(handleUsersGet)))
	})
}

// dbUserRow mirrors every column Drizzle returns from the users table.
// JSON field names match Drizzle's camelCase output exactly.
type dbUserRow struct {
	ID                  string     `json:"id"`
	Email               string     `json:"email"`
	Username            *string    `json:"username"`
	Password            *string    `json:"password"`
	GoogleID            *string    `json:"googleId"`
	FirstName           *string    `json:"firstName"`
	LastName            *string    `json:"lastName"`
	ProfileImage        *string    `json:"profileImage"`
	Role                string     `json:"role"`
	FailedLoginAttempts int        `json:"failedLoginAttempts"`
	LockedUntil         *time.Time `json:"lockedUntil"`
	TOTPSecret          *string    `json:"totpSecret"`
	TOTPEnabled         bool       `json:"totpEnabled"`
	PasswordChangedAt   *time.Time `json:"passwordChangedAt"`
	CreatedAt           time.Time  `json:"createdAt"`
	UpdatedAt           time.Time  `json:"updatedAt"`
}

const userSelectSQL = `
	SELECT id, email, username, password, google_id,
	       first_name, last_name, profile_image, role,
	       failed_login_attempts, locked_until,
	       totp_secret, totp_enabled,
	       password_changed_at, created_at, updated_at
	FROM users`

func handleUsersGet(w http.ResponseWriter, r *http.Request) {
	caller, _ := auth.UserFromContext(r.Context())
	isAdmin := caller.Role == "admin"

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get users")
		return
	}

	var (
		rows interface{ Next() bool; Scan(...any) error; Close(); Err() error }
		qErr error
	)

	if isAdmin {
		rows, qErr = pool.Query(r.Context(), userSelectSQL)
	} else {
		rows, qErr = pool.Query(r.Context(), userSelectSQL+` WHERE id = $1`, caller.ID)
	}
	if qErr != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get users")
		return
	}
	defer rows.Close()

	result := []dbUserRow{}
	for rows.Next() {
		var u dbUserRow
		if err := rows.Scan(
			&u.ID, &u.Email, &u.Username, &u.Password, &u.GoogleID,
			&u.FirstName, &u.LastName, &u.ProfileImage, &u.Role,
			&u.FailedLoginAttempts, &u.LockedUntil,
			&u.TOTPSecret, &u.TOTPEnabled,
			&u.PasswordChangedAt, &u.CreatedAt, &u.UpdatedAt,
		); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to get users")
			return
		}
		result = append(result, u)
	}
	if err := rows.Err(); err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get users")
		return
	}

	respond.JSON(w, http.StatusOK, result)
}
