package main

// Ports server/routes/auth.ts — register, forgot-password, reset-password,
// 2fa/enroll, 2fa/verify, 2fa/disable.
// POST /api/auth/google is proxied to the Node fallback unchanged.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/cookie"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/password"
	"pms-gateway/internal/respond"
	"pms-gateway/internal/totp"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Public endpoints — no auth required.
		mux.HandleFunc("POST /api/auth/register", handleRegister)
		mux.HandleFunc("POST /api/auth/forgot-password", handleForgotPassword)
		mux.HandleFunc("POST /api/auth/reset-password", handleResetPassword)

		// Protected 2FA endpoints.
		mux.Handle("POST /api/auth/2fa/enroll", auth.Middleware(http.HandlerFunc(handle2FAEnroll)))
		mux.Handle("POST /api/auth/2fa/verify", auth.Middleware(http.HandlerFunc(handle2FAVerify)))
		mux.Handle("POST /api/auth/2fa/disable", auth.Middleware(http.HandlerFunc(handle2FADisable)))

		// Google OAuth — Node handles all the OAuth2 logic; proxy unchanged.
		mux.HandleFunc("POST /api/auth/google", func(w http.ResponseWriter, r *http.Request) {
			fallback.ServeHTTP(w, r)
		})
	})
}

// ─── Register ─────────────────────────────────────────────────────────────

// handleRegister ports POST /api/auth/register.
// Checks duplicate email/username, hashes password, inserts user, opens session.
func handleRegister(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body struct {
		Email     string  `json:"email"`
		Password  string  `json:"password"`
		Username  *string `json:"username"`
		FirstName *string `json:"firstName"`
		LastName  *string `json:"lastName"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Email == "" || body.Password == "" {
		respond.Error(w, http.StatusBadRequest, "Email and password are required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Reject duplicate email (409 matches Node).
	var exists bool
	_ = pool.QueryRow(r.Context(),
		`SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, body.Email,
	).Scan(&exists)
	if exists {
		respond.Error(w, http.StatusConflict, "An account with this email already exists.")
		return
	}

	// Reject duplicate username if one was supplied.
	if body.Username != nil && *body.Username != "" {
		_ = pool.QueryRow(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)`, *body.Username,
		).Scan(&exists)
		if exists {
			respond.Error(w, http.StatusConflict, "This username is already taken.")
			return
		}
	}

	hashed, err := password.Hash(body.Password)
	if err != nil {
		log.Printf("[auth/register] hash: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Registration failed.")
		return
	}

	var userID string
	var userFirstName, userLastName *string
	var userRole string
	err = pool.QueryRow(r.Context(),
		`INSERT INTO users (email, password, username, first_name, last_name, role)
		 VALUES ($1, $2, $3, $4, $5, 'staff')
		 RETURNING id, first_name, last_name, role`,
		body.Email, hashed, body.Username, body.FirstName, body.LastName,
	).Scan(&userID, &userFirstName, &userLastName, &userRole)
	if err != nil {
		log.Printf("[auth/register] INSERT user: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Registration failed.")
		return
	}

	token := newToken()
	dur := sessionDurations(false)
	if err := createSession(r.Context(), userID, token, time.Now().Add(dur.initialExpiry), false); err != nil {
		log.Printf("[auth/register] createSession: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Registration failed.")
		return
	}

	http.SetCookie(w, cookie.Session(token, dur.cookieMaxAge))
	respond.Success(w, authLoginData{
		Token: token,
		User: authUserPayload{
			ID:        userID,
			Email:     body.Email,
			FirstName: userFirstName,
			LastName:  userLastName,
			Role:      userRole,
		},
	}, "Account created successfully.")
}

// ─── Forgot Password ───────────────────────────────────────────────────────

// handleForgotPassword ports POST /api/auth/forgot-password.
// Always returns the same success message to prevent user enumeration.
func handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	const genericMsg = "If that email is registered you will receive a reset link shortly."

	var body struct {
		Email string `json:"email"`
	}
	// Silently swallow decode errors — return the generic message regardless.
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Email == "" {
		respond.Success(w, nil, genericMsg)
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Success(w, nil, genericMsg)
		return
	}

	var userID string
	err = pool.QueryRow(r.Context(),
		`SELECT id FROM users WHERE email = $1`, body.Email,
	).Scan(&userID)
	if err == nil && userID != "" {
		// Generate a 32-byte raw token, store only its SHA-256 hash (matching Node).
		rawBytes := make([]byte, 32)
		if _, rErr := rand.Read(rawBytes); rErr == nil {
			rawToken := hex.EncodeToString(rawBytes)
			sum := sha256.Sum256([]byte(rawToken))
			tokenHash := hex.EncodeToString(sum[:])
			expiresAt := time.Now().Add(time.Hour)

			_, dbErr := pool.Exec(r.Context(),
				`INSERT INTO password_reset_tokens (token_hash, user_id, expires_at)
				 VALUES ($1, $2, $3)`,
				tokenHash, userID, expiresAt,
			)
			if dbErr != nil {
				log.Printf("[auth/forgot-password] INSERT token: %v", dbErr)
			}
			// TODO: send password reset email — call sendPasswordReset(body.Email, rawToken)
		}
	}

	respond.Success(w, nil, genericMsg)
}

// ─── Reset Password ────────────────────────────────────────────────────────

// handleResetPassword ports POST /api/auth/reset-password.
// Validates token freshness, hashes new password, marks token used.
func handleResetPassword(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Token == "" || body.Password == "" {
		respond.Error(w, http.StatusBadRequest, "Invalid request")
		return
	}

	sum := sha256.Sum256([]byte(body.Token))
	tokenHash := hex.EncodeToString(sum[:])

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	var recordID, userID string
	var usedAt *time.Time
	var expiresAt time.Time
	err = pool.QueryRow(r.Context(),
		`SELECT id, user_id, used_at, expires_at
		 FROM password_reset_tokens
		 WHERE token_hash = $1`,
		tokenHash,
	).Scan(&recordID, &userID, &usedAt, &expiresAt)
	if err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid or expired reset token.")
		return
	}
	if usedAt != nil {
		respond.Error(w, http.StatusBadRequest, "Reset token has already been used.")
		return
	}
	if expiresAt.Before(time.Now()) {
		respond.Error(w, http.StatusBadRequest, "Reset token has expired.")
		return
	}

	hashed, err := password.Hash(body.Password)
	if err != nil {
		log.Printf("[auth/reset-password] hash: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Password reset failed.")
		return
	}

	_, err = pool.Exec(r.Context(),
		`UPDATE users SET password = $1, password_changed_at = $2 WHERE id = $3`,
		hashed, time.Now(), userID,
	)
	if err != nil {
		log.Printf("[auth/reset-password] UPDATE user: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Password reset failed.")
		return
	}

	_, _ = pool.Exec(r.Context(),
		`UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1`, recordID)

	// Audit log — fire-and-forget; use Background so it survives the handler return.
	go func() {
		bgPool, bgErr := db.Pool(context.Background())
		if bgErr != nil {
			return
		}
		_, _ = bgPool.Exec(context.Background(),
			`INSERT INTO audit_logs (action, user_id, entity_type, entity_id)
			 VALUES ($1, $2, $3, $4)`,
			"password_changed", userID, "users", userID)
	}()

	respond.Success(w, nil, "Password updated successfully.")
}

// ─── 2FA Enroll ────────────────────────────────────────────────────────────

// handle2FAEnroll ports POST /api/auth/2fa/enroll.
// Generates a fresh TOTP secret (base64 for storage/verify, base32 for QR URI)
// plus 10 backup codes.  The client must call /2fa/verify to activate 2FA.
func handle2FAEnroll(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	user, ok := auth.UserFromContext(r.Context())
	if !ok || user == nil {
		respond.Error(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// 10 random bytes → 80 bits of entropy → 16 base32 chars (standard TOTP size).
	rawBytes := make([]byte, 10)
	if _, err := rand.Read(rawBytes); err != nil {
		log.Printf("[auth/2fa/enroll] rand: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to generate 2FA credentials")
		return
	}

	// base64 is what totp.Verify / handleVerifyLogin expect when reading from the DB.
	secretB64 := base64.StdEncoding.EncodeToString(rawBytes)

	// base32 (no padding) is what authenticator apps expect in the otpauth URI.
	secretB32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawBytes)

	qrURI := "otpauth://totp/PMS2:" + url.QueryEscape(user.Email) +
		"?secret=" + secretB32 + "&issuer=PMS2"

	// 10 backup codes matching Node's generateBackupCodes(10): "XXXX-XXXX" uppercase hex.
	backupCodes := make([]string, 10)
	for i := range backupCodes {
		codeBytes := make([]byte, 4)
		if _, err := rand.Read(codeBytes); err != nil {
			log.Printf("[auth/2fa/enroll] rand backup: %v", err)
			respond.Error(w, http.StatusInternalServerError, "Failed to generate 2FA credentials")
			return
		}
		c := strings.ToUpper(hex.EncodeToString(codeBytes))
		backupCodes[i] = c[:4] + "-" + c[4:]
	}

	respond.Success(w, map[string]any{
		"qr_code_uri":  qrURI,
		"secret":       secretB64, // client echoes this back to /2fa/verify
		"backup_codes": backupCodes,
		"message":      "Scan the QR code with Google Authenticator or another TOTP app. Save backup codes in a secure location.",
	}, "")
}

// ─── 2FA Verify (enrollment confirmation) ─────────────────────────────────

// handle2FAVerify ports POST /api/auth/2fa/verify.
// Confirms the TOTP code matches the supplied secret, then enables 2FA on the account.
func handle2FAVerify(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	user, ok := auth.UserFromContext(r.Context())
	if !ok || user == nil {
		respond.Error(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var body struct {
		TOTPCode string `json:"totp_code"`
		Secret   string `json:"secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.TOTPCode) != 6 || body.Secret == "" {
		respond.Error(w, http.StatusBadRequest, "Invalid request")
		return
	}

	// Verify against the supplied secret (base64-encoded, as returned by /2fa/enroll).
	if !totp.Verify(body.Secret, body.TOTPCode, 1) {
		respond.Error(w, http.StatusUnauthorized, "Invalid or expired OTP")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	_, err = pool.Exec(r.Context(),
		`UPDATE users SET totp_enabled = true, totp_secret = $1 WHERE id = $2`,
		body.Secret, user.ID,
	)
	if err != nil {
		log.Printf("[auth/2fa/verify] UPDATE user: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to verify 2FA code")
		return
	}

	respond.Success(w, map[string]string{"message": "2FA enabled successfully"}, "")
}

// ─── 2FA Disable ──────────────────────────────────────────────────────────

// handle2FADisable ports POST /api/auth/2fa/disable.
// Requires the current account password before clearing totp_secret / totp_enabled.
func handle2FADisable(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	user, ok := auth.UserFromContext(r.Context())
	if !ok || user == nil {
		respond.Error(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Password == "" {
		respond.Error(w, http.StatusBadRequest, "Password is required")
		return
	}

	// Reload the user row to get the current password hash.
	u, err := loadLoginUserByID(r.Context(), user.ID)
	if err != nil || u.PasswordHash == nil {
		respond.Error(w, http.StatusUnauthorized, "Invalid password")
		return
	}

	pwOk, err := password.Verify(body.Password, *u.PasswordHash)
	if err != nil || !pwOk {
		respond.Error(w, http.StatusUnauthorized, "Invalid password")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	_, err = pool.Exec(r.Context(),
		`UPDATE users SET totp_enabled = false, totp_secret = NULL WHERE id = $1`, user.ID,
	)
	if err != nil {
		log.Printf("[auth/2fa/disable] UPDATE user: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to disable 2FA")
		return
	}

	respond.Success(w, map[string]string{"message": "2FA disabled successfully"}, "")
}
