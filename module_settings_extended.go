package main

// Ports additional settings and guest-lookup GET endpoints.
//
//   GET /api/settings/unit-rules   — unit assignment rules (no auth; read by MCP + frontend)
//   GET /api/guests/lookup         — find a repeat guest by phone or IC number

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/settings/unit-rules", handleSettingsUnitRules)
		mux.Handle("GET /api/guests/lookup", auth.Middleware(http.HandlerFunc(handleGuestLookup)))
	})
}

// ─── /api/settings/unit-rules ─────────────────────────────────────────────

// unitRules mirrors the DEFAULT_UNIT_RULES shape from server/routes/settings.ts.
type unitRules struct {
	DeckPriority         bool       `json:"deckPriority"`
	ExcludedUnits        []string   `json:"excludedUnits"`
	GenderRules          genderRule `json:"genderRules"`
	MaintenanceDepriorit bool       `json:"maintenanceDeprioritize"`
	DeprioritizedUnits   []string   `json:"deprioritizedUnits"`
}

type genderRule struct {
	Female genderSection `json:"female"`
	Male   genderSection `json:"male"`
}

type genderSection struct {
	Preferred       []string `json:"preferred"`
	FallbackToOther bool     `json:"fallbackToOther"`
}

var defaultUnitRules = unitRules{
	DeckPriority:  true,
	ExcludedUnits: []string{"J1", "J2", "J3", "J4", "R1", "R2", "R3", "R4", "R5", "R6"},
	GenderRules: genderRule{
		Female: genderSection{Preferred: []string{"C1", "C2", "C3", "C4", "C5", "C6"}, FallbackToOther: true},
		Male:   genderSection{Preferred: []string{}, FallbackToOther: true},
	},
	MaintenanceDepriorit: true,
	DeprioritizedUnits:   []string{},
}

// handleSettingsUnitRules ports GET /api/settings/unit-rules.
// No auth required — called by MCP tools and the check-in auto-assignment widget.
func handleSettingsUnitRules(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch unit rules")
		return
	}

	rules := defaultUnitRules

	// Try to load saved rules from app_settings.
	var settingVal string
	if err := pool.QueryRow(r.Context(),
		`SELECT value FROM app_settings WHERE key = 'unitAssignmentRules'`).Scan(&settingVal); err == nil {
		var saved unitRules
		if json.Unmarshal([]byte(settingVal), &saved) == nil {
			rules = saved
		}
	}

	// Auto-link units with active problems into deprioritized list.
	autoLinked := []string{}
	activeRows, err := pool.Query(r.Context(),
		`SELECT DISTINCT unit_number FROM unit_problems WHERE is_resolved = false`)
	if err == nil {
		defer activeRows.Close()
		seen := map[string]bool{}
		for activeRows.Next() {
			var u string
			if activeRows.Scan(&u) == nil && !seen[u] {
				seen[u] = true
				autoLinked = append(autoLinked, u)
			}
		}
	}

	// Merge manual + auto-linked (dedup).
	manual := rules.DeprioritizedUnits
	if manual == nil {
		manual = []string{}
	}
	mergedSet := map[string]bool{}
	for _, u := range manual {
		mergedSet[u] = true
	}
	for _, u := range autoLinked {
		mergedSet[u] = true
	}
	merged := make([]string, 0, len(mergedSet))
	for u := range mergedSet {
		merged = append(merged, u)
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"deckPriority":           rules.DeckPriority,
		"excludedUnits":          rules.ExcludedUnits,
		"genderRules":            rules.GenderRules,
		"maintenanceDeprioritize": rules.MaintenanceDepriorit,
		"deprioritizedUnits":     merged,
		"autoLinkedUnits":        autoLinked,
	})
}

// ─── /api/guests/lookup ────────────────────────────────────────────────────

// handleGuestLookup ports GET /api/guests/lookup.
// Auth required. Finds a canonical guest by phone or IC number.
// Because PII columns may be AES-256 encrypted (non-deterministic IV), we always
// scan all guests and compare after decryption — same as the Node path when
// encryptionActive=true. Feasible at hostel scale.
//
// Query params: ?phone=<e164>&ic=<id_number>  (at least one required)
// Response: { matched: bool, guest?: { id, name, totalStays, lastStayDate } }
func handleGuestLookup(w http.ResponseWriter, r *http.Request) {
	phone := strings.TrimSpace(r.URL.Query().Get("phone"))
	ic := strings.TrimSpace(strings.ToUpper(r.URL.Query().Get("ic")))

	if phone == "" && ic == "" {
		respond.Error(w, http.StatusBadRequest, "Provide at least one of: phone, ic")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to lookup guest")
		return
	}

	// Scan all rows and decrypt in-memory (safe path for encrypted PII).
	rows, err := pool.Query(r.Context(), guestSelectSQL+` ORDER BY checkin_time ASC`)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to lookup guest")
		return
	}
	defer rows.Close()

	var canonical *guestRow
	for rows.Next() {
		g, err := scanGuestRow(rows)
		if err != nil {
			continue
		}
		g.decryptPII()
		if (phone != "" && ptrStr(g.PhoneNumber) == phone) || (ic != "" && strings.ToUpper(ptrStr(g.IdNumber)) == ic) {
			canonical = &g
			break
		}
	}
	rows.Close()

	if canonical == nil {
		respond.JSON(w, http.StatusOK, map[string]any{"matched": false})
		return
	}

	// Count all stays and find last checkin for the canonical guest profile.
	stayRows, err := pool.Query(r.Context(),
		`SELECT checkin_time FROM guests WHERE id = $1 OR repeat_guest_id = $1`,
		canonical.ID)
	if err != nil {
		respond.JSON(w, http.StatusOK, map[string]any{"matched": false})
		return
	}
	defer stayRows.Close()

	totalStays := 0
	var lastStayDate *time.Time
	for stayRows.Next() {
		var t time.Time
		if stayRows.Scan(&t) == nil {
			totalStays++
			if lastStayDate == nil || t.After(*lastStayDate) {
				lastStayDate = &t
			}
		}
	}

	var lastStayStr *string
	if lastStayDate != nil {
		s := lastStayDate.UTC().Format(time.RFC3339)
		lastStayStr = &s
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"matched": true,
		"guest": map[string]any{
			"id":           canonical.ID,
			"name":         canonical.Name,
			"totalStays":   totalStays,
			"lastStayDate": lastStayStr,
		},
	})
}
