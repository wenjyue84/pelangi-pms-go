package main

// Ports server/routes/auth.ts — login, logout, dev-login, 2fa/verify-login.
//
// Skipped (still proxied to Node, rarely changed):
//   POST /api/auth/register, /forgot-password, /reset-password,
//   /2fa/enroll, /2fa/verify, /2fa/disable, /google
//
// Because the pending OTP sessions live in THIS process's memory, 2fa/verify-login
// is ported alongside login so the two handlers share the same pendingSessions map.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/cookie"
	"pms-gateway/internal/db"
	"pms-gateway/internal/password"
	"pms-gateway/internal/respond"
	"pms-gateway/internal/totp"
)

// ─── Pending 2FA sessions ─────────────────────────────────────────────────
//
// Node keeps these in a module-scoped Map; we replicate the same in-process
// store. The cleanup goroutine runs every 5 min, matching Node's setInterval.

type pendingOTPSession struct {
	userID     string
	expiresAt  time.Time
	rememberMe bool
}

var (
	pendingMu       sync.Mutex
	pendingSessions = map[string]pendingOTPSession{}
)

func init() {
	go cleanupPendingSessions()

	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("POST /api/auth/login", handleLogin)
		mux.Handle("POST /api/auth/logout", auth.Middleware(http.HandlerFunc(handleLogout)))
		mux.HandleFunc("POST /api/auth/2fa/verify-login", handleVerifyLogin)

		// Dev-only: guarded by NODE_ENV at register time AND in the handler.
		if os.Getenv("NODE_ENV") != "production" {
			mux.HandleFunc("POST /api/auth/dev-login", handleDevLogin)
		}
	})
}

func cleanupPendingSessions() {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		pendingMu.Lock()
		for k, v := range pendingSessions {
			if v.expiresAt.Before(now) {
				delete(pendingSessions, k)
			}
		}
		pendingMu.Unlock()
	}
}

// ─── Shared types ─────────────────────────────────────────────────────────

// authUserPayload mirrors the inline user object returned by login / logout:
//
//	{ id, email, firstName, lastName, role }
//
// Pointer fields serialize as JSON null when the DB value is NULL — matching
// Node where undefined object properties are serialized as null by res.json.
type authUserPayload struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	FirstName *string `json:"firstName"`
	LastName  *string `json:"lastName"`
	Role      string  `json:"role"`
}

// authLoginData is the `data` envelope for login / dev-login / 2fa/verify-login.
type authLoginData struct {
	Token string          `json:"token"`
	User  authUserPayload `json:"user"`
}

// ─── Session duration helpers ─────────────────────────────────────────────

type authDurations struct {
	cookieMaxAge  int           // seconds (for http.Cookie.MaxAge)
	initialExpiry time.Duration // for sessions.expires_at
}

// sessionDurations mirrors sessionDurations() in auth.ts.
func sessionDurations(rememberMe bool) authDurations {
	if rememberMe {
		return authDurations{
			cookieMaxAge:  int((90 * 24 * time.Hour).Seconds()),
			initialExpiry: 30 * 24 * time.Hour,
		}
	}
	return authDurations{
		cookieMaxAge:  int((24 * time.Hour).Seconds()),
		initialExpiry: 24 * time.Hour,
	}
}

// ─── DB helpers ───────────────────────────────────────────────────────────

// loginUser extends the auth.User with the fields needed only during login.
type loginUser struct {
	ID                string
	Email             string
	FirstName         *string
	LastName          *string
	Role              string
	PasswordHash      *string
	TOTPEnabled       bool
	TOTPSecret        *string
	PasswordChangedAt *time.Time
}

// loadLoginUserByIdentifier fetches a user by email OR username (the Node
// storage.getUserByEmail → getUserByUsername two-step, collapsed into one query).
func loadLoginUserByIdentifier(ctx context.Context, identifier string) (*loginUser, error) {
	pool, err := db.Pool(ctx)
	if err != nil {
		return nil, err
	}
	var u loginUser
	err = pool.QueryRow(ctx,
		`SELECT id, email, first_name, last_name, role,
		        password, totp_enabled, totp_secret, password_changed_at
		 FROM users
		 WHERE email = $1 OR (username IS NOT NULL AND username = $1)
		 LIMIT 1`,
		identifier,
	).Scan(&u.ID, &u.Email, &u.FirstName, &u.LastName, &u.Role,
		&u.PasswordHash, &u.TOTPEnabled, &u.TOTPSecret, &u.PasswordChangedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// loadLoginUserByID is used by the 2FA verify-login path to look up a user
// by their UUID after the pending session resolves the ID.
func loadLoginUserByID(ctx context.Context, id string) (*loginUser, error) {
	pool, err := db.Pool(ctx)
	if err != nil {
		return nil, err
	}
	var u loginUser
	err = pool.QueryRow(ctx,
		`SELECT id, email, first_name, last_name, role,
		        password, totp_enabled, totp_secret, password_changed_at
		 FROM users WHERE id = $1`,
		id,
	).Scan(&u.ID, &u.Email, &u.FirstName, &u.LastName, &u.Role,
		&u.PasswordHash, &u.TOTPEnabled, &u.TOTPSecret, &u.PasswordChangedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func createSession(ctx context.Context, userID, token string, expiresAt time.Time, rememberMe bool) error {
	pool, err := db.Pool(ctx)
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx,
		`INSERT INTO sessions (user_id, token, expires_at, remember_me) VALUES ($1, $2, $3, $4)`,
		userID, token, expiresAt, rememberMe,
	)
	return err
}

func deleteSessionToken(ctx context.Context, token string) {
	pool, err := db.Pool(ctx)
	if err != nil {
		return
	}
	_, _ = pool.Exec(ctx, `DELETE FROM sessions WHERE token = $1`, token)
}

func migratePassword(userID, plain string) {
	hashed, err := password.Hash(plain)
	if err != nil {
		return
	}
	pool, err := db.Pool(context.Background())
	if err != nil {
		return
	}
	_, _ = pool.Exec(context.Background(),
		`UPDATE users SET password = $1 WHERE id = $2`, hashed, userID)
}

// newToken generates a UUID v4 string, matching Node's randomUUID().
func newToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand unavailable: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ─── Handlers ─────────────────────────────────────────────────────────────

// handleLogin ports POST /api/auth/login.
func handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email      string `json:"email"`
		Password   string `json:"password"`
		RememberMe bool   `json:"rememberMe"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" || body.Password == "" {
		respond.Error(w, http.StatusBadRequest, "Invalid data")
		return
	}

	u, err := loadLoginUserByIdentifier(r.Context(), body.Email)
	if err != nil || u.PasswordHash == nil {
		respond.Error(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	ok, err := password.Verify(body.Password, *u.PasswordHash)
	if err != nil || !ok {
		respond.Error(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	// Auto-migrate legacy plaintext passwords to bcrypt (fire-and-forget).
	if !password.IsHashed(*u.PasswordHash) {
		go migratePassword(u.ID, body.Password)
	}

	// 2FA gate: issue a pending OTP session and return 401 so the client
	// shows the TOTP input. The rememberMe flag is carried through.
	if u.TOTPEnabled {
		pendingToken := newToken()
		pendingMu.Lock()
		pendingSessions[pendingToken] = pendingOTPSession{
			userID:     u.ID,
			expiresAt:  time.Now().Add(5 * time.Minute),
			rememberMe: body.RememberMe,
		}
		pendingMu.Unlock()
		respond.ErrorDetails(w, http.StatusUnauthorized, "OTP required",
			map[string]string{"pending_otp_token": pendingToken})
		return
	}

	token := newToken()
	dur := sessionDurations(body.RememberMe)
	if err := createSession(r.Context(), u.ID, token, time.Now().Add(dur.initialExpiry), body.RememberMe); err != nil {
		log.Printf("[auth/login] createSession: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Login failed")
		return
	}

	http.SetCookie(w, cookie.Session(token, dur.cookieMaxAge))
	respond.Success(w, authLoginData{
		Token: token,
		User:  authUserPayload{ID: u.ID, Email: u.Email, FirstName: u.FirstName, LastName: u.LastName, Role: u.Role},
	}, "")
}

// handleLogout ports POST /api/auth/logout (wrapped with auth.Middleware in init).
func handleLogout(w http.ResponseWriter, r *http.Request) {
	token := auth.TokenFromRequest(r)
	if token != "" {
		deleteSessionToken(r.Context(), token)
	}
	http.SetCookie(w, cookie.Clear())
	respond.Success(w, nil, "Logged out successfully")
}

// handleVerifyLogin ports POST /api/auth/2fa/verify-login.
// It shares the in-process pendingSessions map with handleLogin.
func handleVerifyLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TOTPCode        string `json:"totp_code"`
		PendingOTPToken string `json:"pending_otp_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil ||
		len(body.TOTPCode) != 6 || body.PendingOTPToken == "" {
		respond.Error(w, http.StatusUnauthorized, "Invalid or expired OTP")
		return
	}

	pendingMu.Lock()
	sess, ok := pendingSessions[body.PendingOTPToken]
	if ok {
		delete(pendingSessions, body.PendingOTPToken)
	}
	pendingMu.Unlock()

	if !ok || sess.expiresAt.Before(time.Now()) {
		respond.Error(w, http.StatusUnauthorized, "Invalid or expired OTP")
		return
	}

	u, err := loadLoginUserByID(r.Context(), sess.userID)
	if err != nil || !u.TOTPEnabled || u.TOTPSecret == nil {
		respond.Error(w, http.StatusUnauthorized, "Invalid or expired OTP")
		return
	}

	if !totp.Verify(*u.TOTPSecret, body.TOTPCode, 1) {
		respond.Error(w, http.StatusUnauthorized, "Invalid or expired OTP")
		return
	}

	token := newToken()
	dur := sessionDurations(sess.rememberMe)
	if err := createSession(r.Context(), u.ID, token, time.Now().Add(dur.initialExpiry), sess.rememberMe); err != nil {
		log.Printf("[auth/2fa/verify-login] createSession: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Login failed")
		return
	}

	http.SetCookie(w, cookie.Session(token, dur.cookieMaxAge))
	respond.Success(w, authLoginData{
		Token: token,
		User:  authUserPayload{ID: u.ID, Email: u.Email, FirstName: u.FirstName, LastName: u.LastName, Role: u.Role},
	}, "")
}

// handleDevLogin ports POST /api/auth/dev-login (non-production only).
// Double-guarded: route is never registered in production (see init), and the
// handler re-checks NODE_ENV + that the request is genuinely localhost.
func handleDevLogin(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("NODE_ENV") == "production" {
		respond.Error(w, http.StatusNotFound, "Not found")
		return
	}

	// Determine real remote IP (strip port; respect X-Forwarded-For from loopback).
	remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	xff := r.Header.Get("X-Forwarded-For")
	isLocal := remoteIP == "127.0.0.1" || remoteIP == "::1" ||
		xff == "127.0.0.1" || xff == "::1"
	if !isLocal {
		respond.Error(w, http.StatusNotFound, "Not found")
		return
	}

	devUser := os.Getenv("DEV_LOGIN_USER")
	if devUser == "" {
		devUser = "jay"
	}

	u, err := loadLoginUserByIdentifier(r.Context(), devUser)
	if err != nil {
		respond.Error(w, http.StatusNotFound,
			fmt.Sprintf("Dev login user %q not found", devUser))
		return
	}

	token := newToken()
	dur := sessionDurations(true) // long-lived, matches Node dev-login behaviour
	if err := createSession(r.Context(), u.ID, token, time.Now().Add(dur.initialExpiry), true); err != nil {
		log.Printf("[auth/dev-login] createSession: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Dev login failed")
		return
	}

	http.SetCookie(w, cookie.Session(token, dur.cookieMaxAge))
	respond.Success(w, authLoginData{
		Token: token,
		User:  authUserPayload{ID: u.ID, Email: u.Email, FirstName: u.FirstName, LastName: u.LastName, Role: u.Role},
	}, "")
}

