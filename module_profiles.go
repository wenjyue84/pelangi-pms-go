package main

// Ports guest profile and admin DB-stats endpoints.
//
//   GET /api/guests/profiles            — canonical guest profiles (grouped by IC/idNumber)
//   GET /api/guests/profiles/{idNumber} — proxied to Node (route conflict avoidance)
//   GET /api/admin/db-stats             — PostgreSQL table row-count stats

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/guests/profiles", auth.Middleware(http.HandlerFunc(handleGuestProfiles)))
		mux.Handle("GET /api/admin/db-stats", auth.Middleware(http.HandlerFunc(handleAdminDBStats)))
	})
}

// guestProfile is the per-IC aggregate returned by the profiles endpoints.
type guestProfile struct {
	IDNumber       string     `json:"idNumber"`
	Name           string     `json:"name"`
	Nationality    *string    `json:"nationality"`
	PhoneNumber    *string    `json:"phoneNumber"`
	Email          *string    `json:"email"`
	TotalStays     int        `json:"totalStays"`
	LastSeen       *time.Time `json:"lastSeen"`
	IsBlacklisted  bool       `json:"isBlacklisted"`
	BlacklistNote  string     `json:"blacklistNote"`
}

// handleGuestProfiles ports GET /api/guests/profiles.
// Auth required. Scans all guests (with PII decryption), groups by idNumber,
// attaches blacklist flags from app_settings (single bulk query).
func handleGuestProfiles(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch profiles")
		return
	}

	// 1. Load all guests and decrypt.
	rows, err := pool.Query(r.Context(), guestSelectSQL)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch profiles")
		return
	}
	defer rows.Close()

	type entry struct {
		idNumber    string
		name        string
		nationality *string
		phone       *string
		email       *string
		lastSeen    *time.Time
		totalStays  int
	}
	profiles := map[string]*entry{}

	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			continue
		}
		g.decryptPII()
		idNum := strings.TrimSpace(ptrStr(g.IdNumber))
		if idNum == "" {
			continue
		}
		// Pick the "last seen" timestamp: checkoutTime ?? checkinTime.
		var ts *time.Time
		if g.CheckoutTime != nil {
			ts = g.CheckoutTime
		} else if !g.CheckinTime.IsZero() {
			t := g.CheckinTime
			ts = &t
		}
		cur, exists := profiles[idNum]
		if !exists {
			cur = &entry{idNumber: idNum}
			profiles[idNum] = cur
		}
		cur.totalStays++
		if ts != nil && (cur.lastSeen == nil || ts.After(*cur.lastSeen)) {
			cur.lastSeen = ts
			cur.name = g.Name
			cur.nationality = g.Nationality
			cur.phone = g.PhoneNumber
			cur.email = g.Email
		}
	}
	rows.Close()

	// 2. Bulk-load blacklist settings (one query instead of N×2).
	blMap := map[string]bool{}
	blNoteMap := map[string]string{}
	blRows, err := pool.Query(r.Context(),
		`SELECT key, value FROM app_settings WHERE key LIKE 'blacklist:%' OR key LIKE 'blacklistNote:%'`)
	if err == nil {
		defer blRows.Close()
		for blRows.Next() {
			var k, v string
			if blRows.Scan(&k, &v) == nil {
				switch {
				case strings.HasPrefix(k, "blacklistNote:"):
					blNoteMap[strings.TrimPrefix(k, "blacklistNote:")] = v
				case strings.HasPrefix(k, "blacklist:"):
					blMap[strings.TrimPrefix(k, "blacklist:")] = v == "true"
				}
			}
		}
	}

	// 3. Build response array (sorted by totalStays desc, then name).
	out := make([]guestProfile, 0, len(profiles))
	for _, e := range profiles {
		out = append(out, guestProfile{
			IDNumber:      e.idNumber,
			Name:          e.name,
			Nationality:   e.nationality,
			PhoneNumber:   e.phone,
			Email:         e.email,
			TotalStays:    e.totalStays,
			LastSeen:      e.lastSeen,
			IsBlacklisted: blMap[e.idNumber],
			BlacklistNote: blNoteMap[e.idNumber],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalStays != out[j].TotalStays {
			return out[i].TotalStays > out[j].TotalStays
		}
		return out[i].Name < out[j].Name
	})

	respond.JSON(w, http.StatusOK, map[string]any{"data": out})
}

// handleGuestProfileByID ports GET /api/guests/profiles/:idNumber.
// Auth required. Returns the aggregate for a single idNumber.
func handleGuestProfileByID(w http.ResponseWriter, r *http.Request) {
	idNumber := strings.TrimSpace(r.PathValue("idNumber"))
	if idNumber == "" {
		respond.Error(w, http.StatusBadRequest, "idNumber is required")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch profile")
		return
	}

	rows, err := pool.Query(r.Context(), guestSelectSQL)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch profile")
		return
	}
	defer rows.Close()

	var records []guestRow
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			continue
		}
		g.decryptPII()
		if strings.TrimSpace(ptrStr(g.IdNumber)) == idNumber {
			records = append(records, g)
		}
	}
	rows.Close()

	if len(records) == 0 {
		respond.Error(w, http.StatusNotFound, "Profile not found")
		return
	}

	// Latest record by checkoutTime ?? checkinTime.
	sort.Slice(records, func(i, j int) bool {
		ti := records[i].CheckoutTime
		if ti == nil {
			t := records[i].CheckinTime
			ti = &t
		}
		tj := records[j].CheckoutTime
		if tj == nil {
			t := records[j].CheckinTime
			tj = &t
		}
		return ti.After(*tj)
	})
	latest := records[0]

	var lastSeen *time.Time
	if latest.CheckoutTime != nil {
		lastSeen = latest.CheckoutTime
	} else if !latest.CheckinTime.IsZero() {
		t := latest.CheckinTime
		lastSeen = &t
	}

	// Blacklist settings.
	var blVal, blNote string
	pool.QueryRow(r.Context(), `SELECT value FROM app_settings WHERE key = $1`,
		"blacklist:"+idNumber).Scan(&blVal)
	pool.QueryRow(r.Context(), `SELECT value FROM app_settings WHERE key = $1`,
		"blacklistNote:"+idNumber).Scan(&blNote)

	respond.JSON(w, http.StatusOK, map[string]any{
		"idNumber":      idNumber,
		"name":          latest.Name,
		"nationality":   latest.Nationality,
		"phoneNumber":   latest.PhoneNumber,
		"email":         latest.Email,
		"totalStays":    len(records),
		"lastSeen":      lastSeen,
		"isBlacklisted": blVal == "true",
		"blacklistNote": blNote,
	})
}

// ─── /api/admin/db-stats ──────────────────────────────────────────────────

type dbTableStat struct {
	Name        string     `json:"name"`
	RowCount    int64      `json:"rowCount"`
	LastVacuum  *time.Time `json:"lastVacuum"`
	LastAnalyze *time.Time `json:"lastAnalyze"`
}

// handleAdminDBStats ports GET /api/admin/db-stats.
// Admin-only. Returns live row counts from pg_stat_user_tables.
func handleAdminDBStats(w http.ResponseWriter, r *http.Request) {
	if !requireAdminRole(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch database statistics")
		return
	}

	tableNames := []string{"guests", "reservations", "audit_logs", "folio_items", "rate_plans"}
	rows, err := pool.Query(r.Context(), `
		SELECT relname, n_live_tup, last_vacuum, last_autovacuum, last_analyze
		FROM pg_stat_user_tables
		WHERE relname = ANY($1)`, tableNames)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch database statistics")
		return
	}
	defer rows.Close()

	var tables []dbTableStat
	for rows.Next() {
		var name string
		var rowCount int64
		var lastVacuum, lastAutoVacuum, lastAnalyze *time.Time
		if err := rows.Scan(&name, &rowCount, &lastVacuum, &lastAutoVacuum, &lastAnalyze); err != nil {
			continue
		}
		effectiveVacuum := lastVacuum
		if effectiveVacuum == nil {
			effectiveVacuum = lastAutoVacuum
		}
		tables = append(tables, dbTableStat{
			Name: name, RowCount: rowCount,
			LastVacuum: effectiveVacuum, LastAnalyze: lastAnalyze,
		})
	}
	if tables == nil {
		tables = []dbTableStat{}
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"tables":    tables,
		"queriedAt": time.Now().UTC().Format(time.RFC3339),
	})
}
