package main

// Ports the write (mutation) endpoints from server/routes/units.ts.
//
// Ported:
//   POST   /api/units                         — create new unit
//   PATCH  /api/units/{id}                    — update unit by ID
//   DELETE /api/units/{id}                    — delete unit by ID (hard delete — schema has no deleted_at/is_active)
//   POST   /api/units/mark-cleaned-all        — mark all to_be_cleaned units as clean (auth required)
//   POST   /api/units/switch                  — move guest between units (auth required)
//   POST   /api/units/{number}/mark-cleaned   — mark a single unit as clean (no auth — matches Node)

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Static sub-paths must be registered before wildcard patterns so
		// Go's mux doesn't swallow "mark-cleaned-all" / "switch" as a {number}.
		mux.Handle("POST /api/units/mark-cleaned-all", auth.Middleware(http.HandlerFunc(handleUnitsMarkCleanedAll)))
		mux.Handle("POST /api/units/switch", auth.Middleware(http.HandlerFunc(handleUnitsSwitch)))
		mux.HandleFunc("POST /api/units/{number}/mark-cleaned", handleUnitMarkCleaned)
		mux.Handle("POST /api/units", auth.Middleware(http.HandlerFunc(handleUnitCreate)))
		mux.Handle("PATCH /api/units/{id}", auth.Middleware(http.HandlerFunc(handleUnitPatch)))
		mux.Handle("DELETE /api/units/{id}", auth.Middleware(http.HandlerFunc(handleUnitDelete)))
	})
}

// ─── helpers ──────────────────────────────────────────────────────────────────

// fetchUnitByID returns the single unit with the given UUID, or nil if not found.
func fetchUnitByID(r *http.Request, id string) (*dbUnit, error) {
	units, err := fetchUnits(r, "id = $1", id)
	if err != nil {
		return nil, err
	}
	if len(units) == 0 {
		return nil, nil
	}
	return &units[0], nil
}

// fetchUnitByNumber returns the single unit with the given unit_number, or nil.
func fetchUnitByNumber(r *http.Request, number string) (*dbUnit, error) {
	units, err := fetchUnits(r, "unit_number = $1", number)
	if err != nil {
		return nil, err
	}
	if len(units) == 0 {
		return nil, nil
	}
	return &units[0], nil
}

// queryRowUnit executes q with args, scans a single unit row and returns it.
// Used after INSERT ... RETURNING or UPDATE ... RETURNING.
func queryRowUnit(r *http.Request, q string, args ...any) (dbUnit, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return dbUnit{}, err
	}
	row := pool.QueryRow(r.Context(), q, args...)
	return scanUnit(row)
}

// ─── POST /api/units ──────────────────────────────────────────────────────────

type unitCreateBody struct {
	Number           string  `json:"number"`
	Section          string  `json:"section"`
	IsAvailable      *bool   `json:"isAvailable"`
	CleaningStatus   *string `json:"cleaningStatus"`
	ToRent           *bool   `json:"toRent"`
	Color            *string `json:"color"`
	PurchaseDate     *string `json:"purchaseDate"`
	Position         *string `json:"position"`
	Remark           *string `json:"remark"`
	Branch           *string `json:"branch"`
	UnitType         *string `json:"unitType"`
	MaxOccupancy     *int    `json:"maxOccupancy"`
	PricePerNight    *string `json:"pricePerNight"`
	RentalPeriodType *string `json:"rentalPeriodType"`
	PricePerWeek     *string `json:"pricePerWeek"`
	PricePerMonth    *string `json:"pricePerMonth"`
}

// handleUnitCreate ports POST /api/units.
// Node returns res.json(unit) — raw unit object, HTTP 200.
func handleUnitCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body unitCreateBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Number == "" {
		respond.Error(w, http.StatusBadRequest, "Unit number is required")
		return
	}
	if body.Section == "" {
		respond.Error(w, http.StatusBadRequest, "Section is required")
		return
	}

	// COALESCE applies the same defaults the DB column defaults would apply
	// when the caller omits the field, matching Drizzle's insertUnitSchema defaults.
	q := `INSERT INTO units (
		unit_number, section, is_available, cleaning_status, to_rent,
		color, purchase_date, position, remark, branch, unit_type,
		max_occupancy, price_per_night, rental_period_type, price_per_week, price_per_month
	) VALUES (
		$1, $2,
		COALESCE($3, true),
		COALESCE($4, 'cleaned'),
		COALESCE($5, true),
		$6, $7, $8, $9, $10, $11, $12, $13,
		COALESCE($14, 'daily'),
		$15, $16
	) RETURNING` + unitSelectCols

	unit, err := queryRowUnit(r, q,
		body.Number,
		body.Section,
		body.IsAvailable,
		body.CleaningStatus,
		body.ToRent,
		body.Color,
		body.PurchaseDate,
		body.Position,
		body.Remark,
		body.Branch,
		body.UnitType,
		body.MaxOccupancy,
		body.PricePerNight,
		body.RentalPeriodType,
		body.PricePerWeek,
		body.PricePerMonth,
	)
	if err != nil {
		log.Printf("[units] create: %v", err)
		respond.Error(w, http.StatusBadRequest, "Failed to create unit")
		return
	}

	go rainbowNotify("/api/rainbow/units/refresh", map[string]any{})
	respond.JSON(w, http.StatusOK, unit)
}

// ─── PATCH /api/units/{id} ────────────────────────────────────────────────────

// handleUnitPatch ports PATCH /api/units/:id.
// Node looks up by ID, then updates by number; here we update by ID directly.
// Returns res.json(updatedUnit) — raw unit object, HTTP 200.
func handleUnitPatch(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")

	// Parse body into a raw map so we know exactly which fields were provided.
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	// Build SET clause dynamically from provided fields.
	type setEntry struct {
		col string
		val any
	}
	var sets []setEntry

	applyStr := func(jsonKey, col string) {
		if v, ok := raw[jsonKey]; ok {
			var s *string
			if err := json.Unmarshal(v, &s); err == nil {
				sets = append(sets, setEntry{col, s})
			}
		}
	}
	applyBool := func(jsonKey, col string) {
		if v, ok := raw[jsonKey]; ok {
			var b *bool
			if err := json.Unmarshal(v, &b); err == nil {
				sets = append(sets, setEntry{col, b})
			}
		}
	}
	applyInt := func(jsonKey, col string) {
		if v, ok := raw[jsonKey]; ok {
			var n *int
			if err := json.Unmarshal(v, &n); err == nil {
				sets = append(sets, setEntry{col, n})
			}
		}
	}

	applyStr("number", "unit_number")
	applyStr("section", "section")
	applyBool("isAvailable", "is_available")
	applyStr("cleaningStatus", "cleaning_status")
	applyBool("toRent", "to_rent")
	applyStr("color", "color")
	applyStr("purchaseDate", "purchase_date")
	applyStr("position", "position")
	applyStr("remark", "remark")
	applyStr("branch", "branch")
	applyStr("unitType", "unit_type")
	applyInt("maxOccupancy", "max_occupancy")
	applyStr("pricePerNight", "price_per_night")
	applyStr("rentalPeriodType", "rental_period_type")
	applyStr("pricePerWeek", "price_per_week")
	applyStr("pricePerMonth", "price_per_month")
	applyStr("lastCleanedBy", "last_cleaned_by")
	// lastCleanedAt — accept as ISO string
	if v, ok := raw["lastCleanedAt"]; ok {
		var s *string
		if err := json.Unmarshal(v, &s); err == nil {
			sets = append(sets, setEntry{"last_cleaned_at", s})
		}
	}

	if len(sets) == 0 {
		respond.Error(w, http.StatusBadRequest, "No fields to update")
		return
	}

	// Verify unit exists.
	existing, err := fetchUnitByID(r, id)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	if existing == nil {
		respond.Error(w, http.StatusNotFound, "Unit not found")
		return
	}

	// Build parameterised UPDATE.
	clauses := make([]string, len(sets))
	args := make([]any, len(sets)+1)
	for i, s := range sets {
		clauses[i] = fmt.Sprintf("%s = $%d", s.col, i+1)
		args[i] = s.val
	}
	args[len(sets)] = id
	q := fmt.Sprintf(
		`UPDATE units SET %s WHERE id = $%d RETURNING%s`,
		strings.Join(clauses, ", "),
		len(sets)+1,
		unitSelectCols,
	)

	unit, err := queryRowUnit(r, q, args...)
	if err != nil {
		log.Printf("[units] patch %s: %v", id, err)
		respond.Error(w, http.StatusBadRequest, "Failed to update unit")
		return
	}

	go rainbowNotify("/api/rainbow/units/refresh", map[string]any{})
	respond.JSON(w, http.StatusOK, unit)
}

// ─── DELETE /api/units/{id} ───────────────────────────────────────────────────

// handleUnitDelete ports DELETE /api/units/:id.
// Schema has no deleted_at / is_active on units — hard delete.
// Returns sendSuccess(res, undefined, "Unit deleted successfully").
func handleUnitDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(), `DELETE FROM units WHERE id = $1`, id)
	if err != nil {
		log.Printf("[units] delete %s: %v", id, err)
		respond.Error(w, http.StatusBadRequest, "Failed to delete unit")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Unit not found")
		return
	}

	go rainbowNotify("/api/rainbow/units/refresh", map[string]any{})
	respond.Success(w, nil, "Unit deleted successfully")
}

// ─── POST /api/units/{number}/mark-cleaned ────────────────────────────────────

// handleUnitMarkCleaned ports POST /api/units/:number/mark-cleaned.
// No auth required (matches Node — only securityValidationMiddleware, not authenticateToken).
// Returns res.json(updatedUnit) — raw unit object, HTTP 200.
func handleUnitMarkCleaned(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}
	number := r.PathValue("number")

	var body struct {
		CleanedBy *string `json:"cleanedBy"`
	}
	// Ignore decode error — body is optional (cleanedBy defaults to "Staff").
	_ = json.NewDecoder(r.Body).Decode(&body)

	cleanedBy := "Staff"
	if body.CleanedBy != nil && strings.TrimSpace(*body.CleanedBy) != "" {
		s := strings.TrimSpace(*body.CleanedBy)
		if len(s) > 50 {
			respond.Error(w, http.StatusBadRequest, "Cleaner name must not exceed 50 characters")
			return
		}
		cleanedBy = s
	}

	now := time.Now()
	q := `UPDATE units
	      SET cleaning_status = 'cleaned', last_cleaned_at = $1, last_cleaned_by = $2
	      WHERE unit_number = $3
	      RETURNING` + unitSelectCols

	unit, err := queryRowUnit(r, q, now, cleanedBy, number)
	if err != nil {
		log.Printf("[units] mark-cleaned %s: %v", number, err)
		respond.Error(w, http.StatusNotFound, "Unit not found")
		return
	}

	respond.JSON(w, http.StatusOK, unit)
}

// ─── POST /api/units/mark-cleaned-all ────────────────────────────────────────

// handleUnitsMarkCleanedAll ports POST /api/units/mark-cleaned-all.
// Marks every unit with cleaning_status='to_be_cleaned' as 'cleaned'.
// Returns res.json({ count }) — raw object, HTTP 200.
func handleUnitsMarkCleanedAll(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	user, _ := auth.UserFromContext(r.Context())
	cleanedBy := "Unknown"
	if user != nil && user.Email != "" {
		cleanedBy = user.Email
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(),
		`UPDATE units
		 SET cleaning_status = 'cleaned', last_cleaned_at = NOW(), last_cleaned_by = $1
		 WHERE cleaning_status = 'to_be_cleaned'`,
		cleanedBy,
	)
	if err != nil {
		log.Printf("[units] mark-cleaned-all: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to mark all as cleaned")
		return
	}

	respond.JSON(w, http.StatusOK, map[string]int64{"count": tag.RowsAffected()})
}

// ─── POST /api/units/switch ───────────────────────────────────────────────────

// handleUnitsSwitch ports POST /api/units/switch.
// Moves a checked-in guest from one unit to another, marks old unit as needing
// cleaning, and optionally appends a maintenance remark to the old unit.
// Returns sendSuccess with a data object.
func handleUnitsSwitch(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body struct {
		GuestID            string  `json:"guestId"`
		OldUnitNumber      string  `json:"oldUnitNumber"`
		NewUnitNumber      string  `json:"newUnitNumber"`
		MaintenanceRemark  *string `json:"maintenanceRemark"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.GuestID == "" {
		respond.Error(w, http.StatusBadRequest, "Guest ID is required")
		return
	}
	if body.OldUnitNumber == "" {
		respond.Error(w, http.StatusBadRequest, "Old unit number is required")
		return
	}
	if body.NewUnitNumber == "" {
		respond.Error(w, http.StatusBadRequest, "New unit number is required")
		return
	}
	if body.OldUnitNumber == body.NewUnitNumber {
		respond.Error(w, http.StatusBadRequest, "Cannot switch to the same unit")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	ctx := r.Context()

	// 1. Verify guest exists and is currently in the old unit.
	var guestUnitNumber string
	err = pool.QueryRow(ctx,
		`SELECT unit_number FROM guests WHERE id = $1 AND deleted_at IS NULL`,
		body.GuestID,
	).Scan(&guestUnitNumber)
	if err != nil {
		respond.Error(w, http.StatusNotFound, "Guest not found")
		return
	}
	if guestUnitNumber != body.OldUnitNumber {
		respond.Error(w, http.StatusBadRequest,
			fmt.Sprintf("Guest is not currently in unit %s. Current unit: %s",
				body.OldUnitNumber, guestUnitNumber))
		return
	}

	// 2. Verify new unit exists.
	var newUnitExists bool
	err = pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM units WHERE unit_number = $1)`,
		body.NewUnitNumber,
	).Scan(&newUnitExists)
	if err != nil || !newUnitExists {
		respond.Error(w, http.StatusNotFound,
			fmt.Sprintf("Unit %s not found", body.NewUnitNumber))
		return
	}

	// 3. Check new unit is not occupied by another checked-in guest.
	var occupantCount int
	err = pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM guests
		 WHERE unit_number = $1 AND is_checked_in = true AND is_archived = false AND deleted_at IS NULL`,
		body.NewUnitNumber,
	).Scan(&occupantCount)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	if occupantCount > 0 {
		respond.Error(w, http.StatusBadRequest,
			fmt.Sprintf("Unit %s is already occupied by another guest", body.NewUnitNumber))
		return
	}

	// 4. Perform the three updates atomically in a transaction.
	tx, err := pool.Begin(ctx)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	// 4a. Move guest to new unit.
	if _, err = tx.Exec(ctx,
		`UPDATE guests SET unit_number = $1 WHERE id = $2`,
		body.NewUnitNumber, body.GuestID,
	); err != nil {
		log.Printf("[units] switch guest update: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to complete unit switch operation")
		return
	}
	// 4b. Release old unit — mark as needing cleaning and available.
	if _, err = tx.Exec(ctx,
		`UPDATE units SET cleaning_status = 'to_be_cleaned', is_available = true WHERE unit_number = $1`,
		body.OldUnitNumber,
	); err != nil {
		log.Printf("[units] switch old-unit update: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to complete unit switch operation")
		return
	}
	// 4c. Mark new unit as occupied.
	if _, err = tx.Exec(ctx,
		`UPDATE units SET is_available = false WHERE unit_number = $1`,
		body.NewUnitNumber,
	); err != nil {
		log.Printf("[units] switch new-unit update: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to complete unit switch operation")
		return
	}

	if err = tx.Commit(ctx); err != nil {
		log.Printf("[units] switch commit: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to complete unit switch operation")
		return
	}

	// 5. Append maintenance remark to old unit (best-effort, non-fatal).
	var sanitizedRemark *string
	if body.MaintenanceRemark != nil {
		s := strings.TrimSpace(*body.MaintenanceRemark)
		// Strip potentially harmful characters (mirrors Node's sanitisation).
		s = strings.NewReplacer("<", "", ">", "", `"`, "", "'", "", "&", "").Replace(s)
		if len(s) > 500 {
			s = s[:500]
		}
		if s != "" {
			sanitizedRemark = &s
			go func() {
				timestamp := time.Now().Format("2006-01-02")
				withTS := fmt.Sprintf("[%s] %s", timestamp, s)

				var existing *string
				if scanErr := pool.QueryRow(ctx,
					`SELECT remark FROM units WHERE unit_number = $1`,
					body.OldUnitNumber,
				).Scan(&existing); scanErr != nil {
					log.Printf("[units] switch remark read: %v", scanErr)
					return
				}
				var combined string
				if existing != nil && *existing != "" {
					combined = *existing + "\n" + withTS
				} else {
					combined = withTS
				}
				if len(combined) > 2000 {
					combined = combined[:2000] + "..."
				}
				if _, execErr := pool.Exec(ctx,
					`UPDATE units SET remark = $1 WHERE unit_number = $2`,
					combined, body.OldUnitNumber,
				); execErr != nil {
					log.Printf("[units] switch remark write: %v", execErr)
				}
			}()
		}
	}

	var remarkVal *string
	if sanitizedRemark != nil {
		sanitizedRemark = sanitizedRemark // already set
		remarkVal = sanitizedRemark
	}

	respond.Success(w, map[string]any{
		"guestId":           body.GuestID,
		"oldUnitNumber":     body.OldUnitNumber,
		"newUnitNumber":     body.NewUnitNumber,
		"maintenanceRemark": remarkVal,
	}, fmt.Sprintf("Guest successfully moved from %s to %s", body.OldUnitNumber, body.NewUnitNumber))
}
