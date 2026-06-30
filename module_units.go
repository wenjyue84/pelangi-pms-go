package main

// Ports the read-only GET endpoints of server/routes/units.ts.
// Mutation endpoints (POST/PATCH/DELETE, mark-cleaned, switch, sync-rainbow)
// remain on Node for now — the strangler proxy forwards them transparently.
//
// Ported:
//   GET /api/units                   — all units (no auth required in Node)
//   GET /api/units/available          — is_available=true AND to_rent=true
//   GET /api/units/needs-attention    — cleaning_status='to_be_cleaned', numeric sort

import (
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/encryption"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// NOTE: Go's net/http mux matches the most specific pattern first, so
		// specific sub-paths (/available, /needs-attention) must be registered
		// before the catch-all /api/units/ pattern.
		mux.Handle("GET /api/units/available-with-status", auth.Middleware(http.HandlerFunc(handleUnitsAvailableWithStatus)))
		mux.Handle("GET /api/units/occupancy-rank", auth.Middleware(http.HandlerFunc(handleUnitsOccupancyRank)))
		mux.HandleFunc("GET /api/units/available", handleUnitsAvailable)
		mux.HandleFunc("GET /api/units/needs-attention", handleUnitsNeedsAttention)
		mux.HandleFunc("GET /api/units/cleaning-status/{status}", handleUnitsByCleaningStatus)
		mux.HandleFunc("GET /api/units", handleUnitsAll)
	})
}

// ─── Types ────────────────────────────────────────────────────────────────

// dbUnit mirrors the Drizzle ORM camelCase JSON shape that Node emits for
// each row in the units table. Field names and nullability match exactly so
// a ported Go response is byte-compatible with Node for the same data.
type dbUnit struct {
	ID               string     `json:"id"`
	Number           string     `json:"number"`           // DB col: unit_number
	Section          string     `json:"section"`
	IsAvailable      bool       `json:"isAvailable"`
	CleaningStatus   string     `json:"cleaningStatus"`
	ToRent           bool       `json:"toRent"`
	LastCleanedAt    *time.Time `json:"lastCleanedAt"`
	LastCleanedBy    *string    `json:"lastCleanedBy"`
	Color            *string    `json:"color"`
	PurchaseDate     unitDate   `json:"purchaseDate"`     // Postgres date → "YYYY-MM-DD"
	Position         *string    `json:"position"`
	Remark           *string    `json:"remark"`
	Branch           *string    `json:"branch"`
	UnitType         *string    `json:"unitType"`
	MaxOccupancy     *int       `json:"maxOccupancy"`
	PricePerNight    *string    `json:"pricePerNight"`
	RentalPeriodType string     `json:"rentalPeriodType"`
	PricePerWeek     *string    `json:"pricePerWeek"`
	PricePerMonth    *string    `json:"pricePerMonth"`
}

// unitDate is a custom scan target for Postgres `date` columns that serializes
// as "YYYY-MM-DD" (matching Drizzle's output) or JSON null when the DB value
// is NULL. pgx calls Scan() with a time.Time value for date columns.
type unitDate struct {
	s     string
	valid bool
}

func (d *unitDate) Scan(src any) error {
	if src == nil {
		d.valid = false
		return nil
	}
	switch v := src.(type) {
	case time.Time:
		d.s = v.Format("2006-01-02")
		d.valid = true
	default:
		return fmt.Errorf("unitDate: cannot scan %T", src)
	}
	return nil
}

func (d unitDate) MarshalJSON() ([]byte, error) {
	if !d.valid {
		return []byte("null"), nil
	}
	return []byte(`"` + d.s + `"`), nil
}

// ─── DB helpers ───────────────────────────────────────────────────────────

const unitSelectCols = `
	id, unit_number, section, is_available, cleaning_status, to_rent,
	last_cleaned_at, last_cleaned_by, color, purchase_date, position,
	remark, branch, unit_type, max_occupancy, price_per_night,
	rental_period_type, price_per_week, price_per_month`

func scanUnit(rows interface {
	Scan(dest ...any) error
}) (dbUnit, error) {
	var u dbUnit
	return u, rows.Scan(
		&u.ID, &u.Number, &u.Section, &u.IsAvailable, &u.CleaningStatus, &u.ToRent,
		&u.LastCleanedAt, &u.LastCleanedBy, &u.Color, &u.PurchaseDate, &u.Position,
		&u.Remark, &u.Branch, &u.UnitType, &u.MaxOccupancy, &u.PricePerNight,
		&u.RentalPeriodType, &u.PricePerWeek, &u.PricePerMonth,
	)
}

func fetchUnits(r *http.Request, where string, args ...any) ([]dbUnit, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return nil, err
	}
	q := `SELECT` + unitSelectCols + ` FROM units`
	if where != "" {
		q += ` WHERE ` + where
	}
	rows, err := pool.Query(r.Context(), q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var units []dbUnit
	for rows.Next() {
		u, err := scanUnit(rows)
		if err != nil {
			return nil, err
		}
		units = append(units, u)
	}
	return units, rows.Err()
}

// ─── Numeric sort (matches Node's Array.sort on numeric portion of unit number) ──

var unitNumRe = regexp.MustCompile(`\d+`)

func unitSortKey(number string) int {
	if m := unitNumRe.FindString(number); m != "" {
		n, _ := strconv.Atoi(m)
		return n
	}
	return 0
}

func sortUnitsByNumber(units []dbUnit) {
	sort.Slice(units, func(i, j int) bool {
		return unitSortKey(units[i].Number) < unitSortKey(units[j].Number)
	})
}

// ─── Handlers ─────────────────────────────────────────────────────────────

// handleUnitsAll ports GET /api/units — returns all units, no auth required.
func handleUnitsAll(w http.ResponseWriter, r *http.Request) {
	units, err := fetchUnits(r, "")
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get units")
		return
	}
	if units == nil {
		units = []dbUnit{}
	}
	respond.JSON(w, http.StatusOK, units)
}

// handleUnitsAvailable ports GET /api/units/available — available + rentable units.
func handleUnitsAvailable(w http.ResponseWriter, r *http.Request) {
	units, err := fetchUnits(r, "is_available = true AND to_rent = true")
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get available units")
		return
	}
	if units == nil {
		units = []dbUnit{}
	}
	respond.JSON(w, http.StatusOK, units)
}

// handleUnitsNeedsAttention ports GET /api/units/needs-attention — units with
// cleaning_status='to_be_cleaned', sorted numerically by unit number to match Node.
func handleUnitsNeedsAttention(w http.ResponseWriter, r *http.Request) {
	units, err := fetchUnits(r, "cleaning_status = 'to_be_cleaned'")
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get units needing cleaning")
		return
	}
	if units == nil {
		units = []dbUnit{}
	}
	sortUnitsByNumber(units)
	respond.JSON(w, http.StatusOK, units)
}

// handleUnitsByCleaningStatus ports GET /api/units/cleaning-status/:status.
// Validates status is one of 'cleaned' or 'to_be_cleaned'; returns plain array.
func handleUnitsByCleaningStatus(w http.ResponseWriter, r *http.Request) {
	status := r.PathValue("status")
	if status != "cleaned" && status != "to_be_cleaned" {
		respond.Error(w, http.StatusBadRequest, "Invalid cleaning status")
		return
	}
	units, err := fetchUnits(r, "cleaning_status = $1", status)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get units by cleaning status")
		return
	}
	if units == nil {
		units = []dbUnit{}
	}
	respond.JSON(w, http.StatusOK, units)
}

// ─── available-with-status ─────────────────────────────────────────────────

type dbUnitProblem struct {
	ID          string     `json:"id"`
	UnitNumber  string     `json:"unitNumber"`
	Description string     `json:"description"`
	ReportedBy  string     `json:"reportedBy"`
	ReportedAt  time.Time  `json:"reportedAt"`
	IsResolved  bool       `json:"isResolved"`
	ResolvedBy  *string    `json:"resolvedBy"`
	ResolvedAt  *time.Time `json:"resolvedAt"`
	Notes       *string    `json:"notes"`
}

type dbUnitWithStatus struct {
	dbUnit
	CanAssign       bool            `json:"canAssign"`
	WarningLevel    string          `json:"warningLevel"`
	ActiveProblems  []dbUnitProblem `json:"activeProblems"`
	CanManualAssign bool            `json:"canManualAssign"`
}

// getWarningLevel mirrors Node's getWarningLevel() in server/routes/units.ts.
func getWarningLevel(u dbUnit, probs []dbUnitProblem) string {
	if !u.IsAvailable || !u.ToRent {
		return "blocked"
	}
	if u.CleaningStatus == "to_be_cleaned" {
		return "major"
	}
	if u.ToRent && u.CleaningStatus == "cleaned" && len(probs) > 0 {
		return "minor"
	}
	return "none"
}

// handleUnitsAvailableWithStatus ports GET /api/units/available-with-status.
// Returns all non-occupied units with assignment eligibility fields added.
func handleUnitsAvailableWithStatus(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get available units with status")
		return
	}

	type occupiedRes struct {
		set map[string]bool
		err error
	}
	type unitsRes struct {
		units []dbUnit
		err   error
	}
	type probsRes struct {
		problems []dbUnitProblem
		err      error
	}

	occCh := make(chan occupiedRes, 1)
	unitsCh := make(chan unitsRes, 1)
	probCh := make(chan probsRes, 1)

	go func() {
		rows, err := pool.Query(r.Context(),
			`SELECT unit_number FROM guests
			 WHERE is_checked_in = true AND is_archived = false AND deleted_at IS NULL`)
		if err != nil {
			occCh <- occupiedRes{err: err}
			return
		}
		defer rows.Close()
		set := map[string]bool{}
		for rows.Next() {
			var num string
			if err := rows.Scan(&num); err != nil {
				occCh <- occupiedRes{err: err}
				return
			}
			set[num] = true
		}
		occCh <- occupiedRes{set: set, err: rows.Err()}
	}()

	go func() {
		units, err := fetchUnits(r, "")
		unitsCh <- unitsRes{units: units, err: err}
	}()

	go func() {
		rows, err := pool.Query(r.Context(),
			`SELECT id, unit_number, description, reported_by, reported_at,
			        is_resolved, resolved_by, resolved_at, notes
			 FROM unit_problems WHERE is_resolved = false ORDER BY reported_at`)
		if err != nil {
			probCh <- probsRes{err: err}
			return
		}
		defer rows.Close()
		var problems []dbUnitProblem
		for rows.Next() {
			var p dbUnitProblem
			if err := rows.Scan(&p.ID, &p.UnitNumber, &p.Description, &p.ReportedBy,
				&p.ReportedAt, &p.IsResolved, &p.ResolvedBy, &p.ResolvedAt, &p.Notes); err != nil {
				probCh <- probsRes{err: err}
				return
			}
			problems = append(problems, p)
		}
		probCh <- probsRes{problems: problems, err: rows.Err()}
	}()

	occ := <-occCh
	us := <-unitsCh
	pr := <-probCh

	if occ.err != nil || us.err != nil || pr.err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to get available units with status")
		return
	}

	// Index active problems by unit number for O(1) lookup.
	byUnit := map[string][]dbUnitProblem{}
	for _, p := range pr.problems {
		byUnit[p.UnitNumber] = append(byUnit[p.UnitNumber], p)
	}

	var result []dbUnitWithStatus
	for _, u := range us.units {
		if occ.set[u.Number] {
			continue // occupied — exclude
		}
		probs := byUnit[u.Number]
		if probs == nil {
			probs = []dbUnitProblem{}
		}
		result = append(result, dbUnitWithStatus{
			dbUnit:          u,
			CanAssign:       u.CleaningStatus == "cleaned" && u.IsAvailable && u.ToRent,
			WarningLevel:    getWarningLevel(u, probs),
			ActiveProblems:  probs,
			CanManualAssign: u.IsAvailable,
		})
	}

	sort.Slice(result, func(i, j int) bool {
		return unitSortKey(result[i].Number) < unitSortKey(result[j].Number)
	})
	if result == nil {
		result = []dbUnitWithStatus{}
	}
	respond.JSON(w, http.StatusOK, result)
}

// ─── occupancy-rank ────────────────────────────────────────────────────────

// occupancyRankCache mirrors Node's occupancyRankCache Map<string, {at,payload}>.
// Key: "<property>:<days>".
var occupancyRankCache sync.Map

type occupancyRankEntry struct {
	at      int64 // Unix milliseconds
	payload any
}

const occupancyRankTTL = 5 * time.Minute

// handleUnitsOccupancyRank ports GET /api/units/occupancy-rank.
// Ranks every rentable unit by distinct occupied days in the last N days.
// Serves from a 5-minute in-process cache; bypass with ?nocache=1.
func handleUnitsOccupancyRank(w http.ResponseWriter, r *http.Request) {
	days := 90
	if s := r.URL.Query().Get("days"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			if n < 7 {
				n = 7
			} else if n > 180 {
				n = 180
			}
			days = n
		}
	}

	cacheKey := encryption.CurrentProperty() + ":" + itoa(days)
	if r.URL.Query().Get("nocache") != "1" {
		if v, ok := occupancyRankCache.Load(cacheKey); ok {
			entry := v.(*occupancyRankEntry)
			if time.Since(time.UnixMilli(entry.at)) < occupancyRankTTL {
				respond.JSON(w, http.StatusOK, entry.payload)
				return
			}
		}
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to compute occupancy rank")
		return
	}

	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	windowStart := today.AddDate(0, 0, -(days - 1))
	windowEnd := time.Date(now.Year(), now.Month(), now.Day(), 23, 59, 59, 999_000_000, now.Location())

	// Query 1: rentable unit numbers.
	uRows, err := pool.Query(r.Context(), `SELECT unit_number FROM units WHERE to_rent = true`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to compute occupancy rank")
		return
	}
	var rentable []string
	for uRows.Next() {
		var num string
		if err := uRows.Scan(&num); err != nil {
			uRows.Close()
			respond.Error(w, http.StatusInternalServerError, "Failed to compute occupancy rank")
			return
		}
		rentable = append(rentable, num)
	}
	uRows.Close()
	if uRows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to compute occupancy rank")
		return
	}

	// Build per-unit sets of distinct calendar days occupied within the window.
	occupiedDays := make(map[string]map[string]bool, len(rentable))
	for _, u := range rentable {
		occupiedDays[u] = map[string]bool{}
	}

	// Query 2: stay intervals overlapping the window (lightweight — no PII columns).
	sRows, err := pool.Query(r.Context(),
		`SELECT unit_number, checkin_time, checkout_time
		 FROM guests
		 WHERE deleted_at IS NULL
		   AND checkin_time <= $1
		   AND (checkout_time >= $2 OR checkout_time IS NULL)`,
		windowEnd, windowStart)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to compute occupancy rank")
		return
	}
	for sRows.Next() {
		var unitNum string
		var checkin time.Time
		var checkout *time.Time
		if err := sRows.Scan(&unitNum, &checkin, &checkout); err != nil {
			sRows.Close()
			respond.Error(w, http.StatusInternalServerError, "Failed to compute occupancy rank")
			return
		}
		set, ok := occupiedDays[unitNum]
		if !ok {
			continue // unit no longer rentable
		}
		stayEnd := now
		if checkout != nil {
			stayEnd = *checkout
		}
		// Clamp to window.
		cursorStart := checkin
		if windowStart.After(cursorStart) {
			cursorStart = windowStart
		}
		cursorEnd := windowEnd
		if stayEnd.Before(cursorEnd) {
			cursorEnd = stayEnd
		}
		// Walk each calendar day and record it.
		cursor := time.Date(cursorStart.Year(), cursorStart.Month(), cursorStart.Day(), 0, 0, 0, 0, cursorStart.Location())
		for !cursor.After(cursorEnd) {
			set[fmt.Sprintf("%d-%d-%d", cursor.Year(), cursor.Month(), cursor.Day())] = true
			cursor = cursor.AddDate(0, 0, 1)
		}
	}
	sRows.Close()
	if sRows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to compute occupancy rank")
		return
	}

	// Build entries.
	type rankEntry struct {
		unitNumber    string
		occupiedDays  int
		occupancyRate float64
	}
	entries := make([]rankEntry, 0, len(rentable))
	for _, u := range rentable {
		od := len(occupiedDays[u])
		rate := math.Round(float64(od)/float64(days)*1000) / 1000
		entries = append(entries, rankEntry{unitNumber: u, occupiedDays: od, occupancyRate: rate})
	}

	// Sort by occupiedDays desc; tie-break by numeric unit number (mirrors localeCompare numeric).
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].occupiedDays != entries[j].occupiedDays {
			return entries[i].occupiedDays > entries[j].occupiedDays
		}
		return unitSortKey(entries[i].unitNumber) < unitSortKey(entries[j].unitNumber)
	})

	totalRanked := len(entries)
	unitsMap := make(map[string]any, totalRanked)
	for i, e := range entries {
		rank := i + 1
		var tier string
		switch {
		case e.occupiedDays == 0:
			tier = "low"
		case float64(rank) <= float64(totalRanked)/3:
			tier = "high"
		case float64(rank) <= float64(totalRanked)*2/3:
			tier = "medium"
		default:
			tier = "low"
		}
		unitsMap[e.unitNumber] = map[string]any{
			"unitNumber":    e.unitNumber,
			"occupiedDays":  e.occupiedDays,
			"occupancyRate": e.occupancyRate,
			"rank":          rank,
			"totalRanked":   totalRanked,
			"tier":          tier,
			"days":          days,
		}
	}

	payload := map[string]any{
		"days":        days,
		"windowStart": windowStart.UTC().Format("2006-01-02T15:04:05.000") + "Z",
		"windowEnd":   windowEnd.UTC().Format("2006-01-02T15:04:05.000") + "Z",
		"totalRanked": totalRanked,
		"units":       unitsMap,
	}
	occupancyRankCache.Store(cacheKey, &occupancyRankEntry{at: time.Now().UnixMilli(), payload: payload})
	respond.JSON(w, http.StatusOK, payload)
}
