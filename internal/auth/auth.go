// Package auth ports server/routes/middleware/auth.ts (authenticateToken).
// It validates the opaque pms_token against the shared `sessions` table, applies
// the same idle/absolute timeout + rolling-renewal + password-change rules, and
// loads the user from `users`. Because it hits the same Postgres as Node, a user
// logged in via the Node app is authenticated on Go endpoints too (and vice
// versa) throughout the strangler migration.
package auth

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

const (
	standardIdle     = 8 * time.Hour
	standardAbsolute = 24 * time.Hour
	rememberIdle     = 30 * 24 * time.Hour
	rememberAbsolute = 90 * 24 * time.Hour
)

// User mirrors the columns of the users table that downstream handlers use.
type User struct {
	ID                string
	Email             string
	Username          *string
	FirstName         *string
	LastName          *string
	Role              string
	TOTPEnabled       bool
	PasswordChangedAt *time.Time
	CreatedAt         time.Time
}

// Session mirrors the sessions table.
type Session struct {
	UserID     string
	Token      string
	ExpiresAt  time.Time
	CreatedAt  time.Time
	RememberMe bool
}

// AuthError carries the HTTP status + message to mirror Node's sendError.
type AuthError struct {
	Status  int
	Message string
}

func (e *AuthError) Error() string { return e.Message }

type ctxKey int

const userKey ctxKey = 0

// UserFromContext returns the authenticated user set by Middleware.
func UserFromContext(ctx context.Context) (*User, bool) {
	u, ok := ctx.Value(userKey).(*User)
	return u, ok
}

// TokenFromRequest extracts the bearer token or pms_token cookie.
func TokenFromRequest(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("pms_token"); err == nil {
		return c.Value
	}
	return ""
}

// Authenticate validates a token and returns the user, mirroring authenticateToken.
func Authenticate(ctx context.Context, token string) (*User, error) {
	if token == "" {
		return nil, &AuthError{401, "No token provided"}
	}

	pool, err := db.Pool(ctx)
	if err != nil {
		return nil, &AuthError{500, "Token validation failed"}
	}

	// MCP bot token bypass → first admin user.
	if bot := os.Getenv("MCP_BOT_TOKEN"); bot != "" && token == bot {
		u, uerr := loadAdminUser(ctx)
		if uerr == nil && u != nil {
			return u, nil
		}
	}

	var s Session
	err = pool.QueryRow(ctx,
		`SELECT user_id, token, expires_at, created_at, remember_me FROM sessions WHERE token = $1`, token,
	).Scan(&s.UserID, &s.Token, &s.ExpiresAt, &s.CreatedAt, &s.RememberMe)
	if err != nil {
		return nil, &AuthError{401, "Invalid or expired token"}
	}

	now := time.Now()
	idle, absolute := standardIdle, standardAbsolute
	if s.RememberMe {
		idle, absolute = rememberIdle, rememberAbsolute
	}

	if s.ExpiresAt.Before(now) {
		_, _ = pool.Exec(ctx, `DELETE FROM sessions WHERE token = $1`, token)
		return nil, &AuthError{401, "Session expired (idle timeout)"}
	}
	absoluteExpiry := s.CreatedAt.Add(absolute)
	if now.After(absoluteExpiry) {
		_, _ = pool.Exec(ctx, `DELETE FROM sessions WHERE token = $1`, token)
		return nil, &AuthError{401, "Session expired (maximum duration reached)"}
	}

	// Roll idle window forward, capped at absolute expiry.
	newExpiry := now.Add(idle)
	if newExpiry.After(absoluteExpiry) {
		newExpiry = absoluteExpiry
	}
	_, _ = pool.Exec(ctx, `UPDATE sessions SET expires_at = $1 WHERE token = $2`, newExpiry, token)

	u, uerr := loadUser(ctx, s.UserID)
	if uerr != nil || u == nil {
		return nil, &AuthError{401, "User not found"}
	}

	// Session freshness: invalidate if issued before last password change.
	if u.PasswordChangedAt != nil && s.CreatedAt.Before(*u.PasswordChangedAt) {
		_, _ = pool.Exec(ctx, `DELETE FROM sessions WHERE token = $1`, token)
		return nil, &AuthError{401, "Session invalidated due to password change. Please log in again."}
	}

	return u, nil
}

func loadUser(ctx context.Context, id string) (*User, error) {
	pool, err := db.Pool(ctx)
	if err != nil {
		return nil, err
	}
	var u User
	err = pool.QueryRow(ctx,
		`SELECT id, email, username, first_name, last_name, role, totp_enabled, password_changed_at, created_at FROM users WHERE id = $1`, id,
	).Scan(&u.ID, &u.Email, &u.Username, &u.FirstName, &u.LastName, &u.Role, &u.TOTPEnabled, &u.PasswordChangedAt, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func loadAdminUser(ctx context.Context) (*User, error) {
	pool, err := db.Pool(ctx)
	if err != nil {
		return nil, err
	}
	var u User
	err = pool.QueryRow(ctx,
		`SELECT id, email, username, first_name, last_name, role, totp_enabled, password_changed_at, created_at
		 FROM users ORDER BY (role = 'admin') DESC, created_at ASC LIMIT 1`,
	).Scan(&u.ID, &u.Email, &u.Username, &u.FirstName, &u.LastName, &u.Role, &u.TOTPEnabled, &u.PasswordChangedAt, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// Middleware requires a valid token; on success injects the user into context.
// On failure it writes a Node-compatible error JSON and stops the chain.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := Authenticate(r.Context(), TokenFromRequest(r))
		if err != nil {
			ae, ok := err.(*AuthError)
			if !ok {
				ae = &AuthError{500, "Token validation failed"}
			}
			respond.Error(w, ae.Status, ae.Message)
			return
		}
		ctx := context.WithValue(r.Context(), userKey, u)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
