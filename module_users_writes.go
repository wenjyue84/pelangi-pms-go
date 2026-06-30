package main

// Ports write endpoints for /api/users from server/routes/users.ts.
//
// POST   /api/users           — create user (admin only)
// PATCH  /api/users/{id}      — update user (admin: any field; staff: own account, limited fields)
// PATCH  /api/users/{id}/unlock — unlock locked account (admin only)
// DELETE /api/users/{id}      — hard-delete user (admin only)

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/password"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// More-specific /unlock must be registered before the bare /{id} pattern.
		mux.Handle("PATCH /api/users/{id}/unlock", auth.Middleware(http.HandlerFunc(handleUsersUnlock)))
		mux.Handle("POST /api/users", auth.Middleware(http.HandlerFunc(handleUsersCreate)))
		mux.Handle("PATCH /api/users/{id}", auth.Middleware(http.HandlerFunc(handleUsersPatch)))
		mux.Handle("DELETE /api/users/{id}", auth.Middleware(http.HandlerFunc(handleUsersDelete)))
	})
}

// ---------------------------------------------------------------------------
// POST /api/users — create new staff/admin user (admin only)
// ---------------------------------------------------------------------------

func handleUsersCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	caller, _ := auth.UserFromContext(r.Context())
	if caller.Role != "admin" {
		respond.Error(w, http.StatusForbidden, "Only admin can create new users")
		return
	}

	var body struct {
		Email     string  `json:"email"`
		Username  *string `json:"username"`
		Password  *string `json:"password"`
		FirstName *string `json:"firstName"`
		LastName  *string `json:"lastName"`
		Role      *string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Email == "" {
		respond.Error(w, http.StatusBadRequest, "Email is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to create user")
		return
	}

	// Check email uniqueness.
	var existingID string
	emailErr := pool.QueryRow(r.Context(),
		`SELECT id FROM users WHERE email = $1 LIMIT 1`, body.Email,
	).Scan(&existingID)
	if emailErr == nil {
		respond.Error(w, http.StatusConflict, "User with this email already exists")
		return
	}
	if !errors.Is(emailErr, pgx.ErrNoRows) {
		log.Printf("[users] create email check: %v", emailErr)
		respond.Error(w, http.StatusInternalServerError, "Failed to create user")
		return
	}

	// Check username uniqueness.
	if body.Username != nil && *body.Username != "" {
		unErr := pool.QueryRow(r.Context(),
			`SELECT id FROM users WHERE username = $1 LIMIT 1`, *body.Username,
		).Scan(&existingID)
		if unErr == nil {
			respond.Error(w, http.StatusConflict, "User with this username already exists")
			return
		}
		if !errors.Is(unErr, pgx.ErrNoRows) {
			log.Printf("[users] create username check: %v", unErr)
			respond.Error(w, http.StatusInternalServerError, "Failed to create user")
			return
		}
	}

	// Hash password if provided.
	var hashedPw *string
	if body.Password != nil && *body.Password != "" {
		h, hErr := password.Hash(*body.Password)
		if hErr != nil {
			log.Printf("[users] create hash: %v", hErr)
			respond.Error(w, http.StatusInternalServerError, "Failed to create user")
			return
		}
		hashedPw = &h
	}

	role := "staff"
	if body.Role != nil && *body.Role != "" {
		role = *body.Role
	}

	var newID string
	err = pool.QueryRow(r.Context(),
		`INSERT INTO users (email, username, password, first_name, last_name, role)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 RETURNING id`,
		body.Email, body.Username, hashedPw, body.FirstName, body.LastName, role,
	).Scan(&newID)
	if err != nil {
		log.Printf("[users] create insert: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to create user")
		return
	}

	u, fetchErr := fetchUserByID(r, newID)
	if fetchErr != nil {
		log.Printf("[users] create fetch: %v", fetchErr)
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch created user")
		return
	}

	// Node returns res.json(user) — plain 200, no envelope.
	respond.JSON(w, http.StatusOK, u)
}

// ---------------------------------------------------------------------------
// PATCH /api/users/{id} — update user fields (role-based permissions)
// ---------------------------------------------------------------------------

func handleUsersPatch(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	id := r.PathValue("id")
	caller, _ := auth.UserFromContext(r.Context())

	isAdmin := caller.Role == "admin"
	isOwnAccount := caller.ID == id

	if !isAdmin && !isOwnAccount {
		respond.Error(w, http.StatusForbidden, "You can only edit your own account")
		return
	}

	var body struct {
		Email     *string `json:"email"`
		Username  *string `json:"username"`
		FirstName *string `json:"firstName"`
		LastName  *string `json:"lastName"`
		Password  *string `json:"password"`
		Role      *string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	// Staff can only update own account; strip role escalation.
	if !isAdmin {
		body.Role = nil
	}

	// Skip empty password string (treat as "no change").
	if body.Password != nil && *body.Password == "" {
		body.Password = nil
	}

	// Hash new password if provided.
	if body.Password != nil {
		h, hErr := password.Hash(*body.Password)
		if hErr != nil {
			log.Printf("[users] patch hash: %v", hErr)
			respond.Error(w, http.StatusInternalServerError, "Failed to update user")
			return
		}
		body.Password = &h
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to update user")
		return
	}

	// Validate email uniqueness if changing.
	if body.Email != nil && *body.Email != "" {
		var conflictID string
		eErr := pool.QueryRow(r.Context(),
			`SELECT id FROM users WHERE email = $1 LIMIT 1`, *body.Email,
		).Scan(&conflictID)
		if eErr == nil && conflictID != id {
			respond.Error(w, http.StatusConflict, "Email is already in use")
			return
		}
		if eErr != nil && !errors.Is(eErr, pgx.ErrNoRows) {
			log.Printf("[users] patch email check: %v", eErr)
			respond.Error(w, http.StatusInternalServerError, "Failed to update user")
			return
		}
	}

	// Validate username uniqueness if changing.
	if body.Username != nil && *body.Username != "" {
		var conflictID string
		uErr := pool.QueryRow(r.Context(),
			`SELECT id FROM users WHERE username = $1 LIMIT 1`, *body.Username,
		).Scan(&conflictID)
		if uErr == nil && conflictID != id {
			respond.Error(w, http.StatusConflict, "Username is already in use")
			return
		}
		if uErr != nil && !errors.Is(uErr, pgx.ErrNoRows) {
			log.Printf("[users] patch username check: %v", uErr)
			respond.Error(w, http.StatusInternalServerError, "Failed to update user")
			return
		}
	}

	// Build the SET clause dynamically — only touch provided fields.
	setClauses := []string{}
	args := []any{}
	argIdx := 1

	addField := func(col string, val any) {
		setClauses = append(setClauses, col+" = $"+itoa(argIdx))
		args = append(args, val)
		argIdx++
	}

	if body.Email != nil {
		addField("email", *body.Email)
	}
	if body.Username != nil {
		addField("username", *body.Username)
	}
	if body.FirstName != nil {
		addField("first_name", *body.FirstName)
	}
	if body.LastName != nil {
		addField("last_name", *body.LastName)
	}
	if body.Password != nil {
		addField("password", *body.Password)
		addField("password_changed_at", time.Now())
	}
	if body.Role != nil && isAdmin {
		addField("role", *body.Role)
	}

	if len(setClauses) == 0 {
		respond.Error(w, http.StatusBadRequest, "No valid fields to update")
		return
	}

	// Always bump updated_at.
	setClauses = append(setClauses, "updated_at = NOW()")

	query := "UPDATE users SET "
	for i, c := range setClauses {
		if i > 0 {
			query += ", "
		}
		query += c
	}
	query += " WHERE id = $" + itoa(argIdx)
	args = append(args, id)

	tag, execErr := pool.Exec(r.Context(), query, args...)
	if execErr != nil {
		log.Printf("[users] patch exec: %v", execErr)
		respond.Error(w, http.StatusInternalServerError, "Failed to update user")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "User not found")
		return
	}

	u, fetchErr := fetchUserByID(r, id)
	if fetchErr != nil {
		log.Printf("[users] patch fetch: %v", fetchErr)
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch updated user")
		return
	}

	// Node returns res.json(user) — plain 200, no envelope.
	respond.JSON(w, http.StatusOK, u)
}

// ---------------------------------------------------------------------------
// PATCH /api/users/{id}/unlock — reset failed login count (admin only)
// ---------------------------------------------------------------------------

func handleUsersUnlock(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	caller, _ := auth.UserFromContext(r.Context())
	if caller.Role != "admin" {
		respond.Error(w, http.StatusForbidden, "Only admin can unlock user accounts")
		return
	}

	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to unlock user account")
		return
	}

	tag, execErr := pool.Exec(r.Context(),
		`UPDATE users
		 SET failed_login_attempts = 0, locked_until = NULL, updated_at = NOW()
		 WHERE id = $1`,
		id,
	)
	if execErr != nil {
		log.Printf("[users] unlock: %v", execErr)
		respond.Error(w, http.StatusInternalServerError, "Failed to unlock user account")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "User not found")
		return
	}

	respond.Success(w, nil, "User account unlocked successfully")
}

// ---------------------------------------------------------------------------
// DELETE /api/users/{id} — hard-delete user (admin only)
// ---------------------------------------------------------------------------

func handleUsersDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	caller, _ := auth.UserFromContext(r.Context())
	if caller.Role != "admin" {
		respond.Error(w, http.StatusForbidden, "Only admin can delete users")
		return
	}

	id := r.PathValue("id")

	// Prevent self-deletion.
	if caller.ID == id {
		respond.Error(w, http.StatusBadRequest, "You cannot delete your own account")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to delete user")
		return
	}

	tag, execErr := pool.Exec(r.Context(), `DELETE FROM users WHERE id = $1`, id)
	if execErr != nil {
		log.Printf("[users] delete: %v", execErr)
		respond.Error(w, http.StatusInternalServerError, "Failed to delete user")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "User not found")
		return
	}

	respond.Success(w, nil, "User deleted successfully")
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// fetchUserByID selects a full dbUserRow by primary key.
func fetchUserByID(r *http.Request, id string) (dbUserRow, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return dbUserRow{}, err
	}
	var u dbUserRow
	err = pool.QueryRow(r.Context(), userSelectSQL+` WHERE id = $1`, id).Scan(
		&u.ID, &u.Email, &u.Username, &u.Password, &u.GoogleID,
		&u.FirstName, &u.LastName, &u.ProfileImage, &u.Role,
		&u.FailedLoginAttempts, &u.LockedUntil,
		&u.TOTPSecret, &u.TOTPEnabled,
		&u.PasswordChangedAt, &u.CreatedAt, &u.UpdatedAt,
	)
	return u, err
}

