package main

// Ports write endpoints for housekeeping status and settings.
//
//   POST  /api/housekeeping/:unitId/status  — upsert unit cleaning status
//   PATCH /api/settings                     — update one or more key-value settings
//   POST  /api/settings/import              — bulk import settings from JSON array
//   POST  /api/settings/setup-complete      — mark first-run wizard as done
//   PUT   /api/settings/unit-rules          — update unit assignment rules config

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/csrf"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("POST /api/housekeeping/{unitId}/status", auth.Middleware(http.HandlerFunc(handleHousekeepingStatusUpdate)))
		mux.Handle("PATCH /api/settings", auth.Middleware(http.HandlerFunc(handleSettingsPatch)))
		mux.Handle("POST /api/settings/import", auth.Middleware(http.HandlerFunc(handleSettingsImport)))
		mux.Handle("POST /api/settings/setup-complete", auth.Middleware(http.HandlerFunc(handleSettingsSetupComplete)))
		mux.Handle("PUT /api/settings/unit-rules", auth.Middleware(http.HandlerFunc(handleSettingsUnitRulesPut)))
	})
}

// ─── Housekeeping ─────────────────────────────────────────────────────────────

var validHousekeepingStatuses = map[string]bool{
	"DIRTY": true, "CLEANING": true, "CLEAN": true, "INSPECTED": true, "OUT_OF_ORDER": true,
}

type housekeepingStatusRecord struct {
	ID        string    `json:"id"`
	UnitID    string    `json:"unitId"`
	Status    string    `json:"status"`
	UpdatedBy *string   `json:"updatedBy"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// handleHousekeepingStatusUpdate ports POST /api/housekeeping/:unitId/status.
// Upserts a row in unit_housekeeping_statuses, writes an audit entry, then
// returns the persisted row via sendSuccess.
func handleHousekeepingStatusUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	unitID := r.PathValue("unitId")
	user, _ := auth.UserFromContext(r.Context())

	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if !validHousekeepingStatuses[body.Status] {
		respond.Error(w, http.StatusBadRequest,
			"Invalid status. Must be one of: DIRTY, CLEANING, CLEAN, INSPECTED, OUT_OF_ORDER")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Verify unit exists and get its display number.
	var unitNumber string
	if err := pool.QueryRow(r.Context(),
		`SELECT unit_number FROM units WHERE id = $1`, unitID,
	).Scan(&unitNumber); err != nil {
		respond.Error(w, http.StatusNotFound, fmt.Sprintf("Unit %s not found", unitID))
		return
	}

	// Upsert housekeeping status (unit_id has a UNIQUE constraint).
	_, err = pool.Exec(r.Context(), `
		INSERT INTO unit_housekeeping_statuses (id, unit_id, status, updated_by, updated_at)
		VALUES (gen_random_uuid(), $1, $2, $3, NOW())
		ON CONFLICT (unit_id) DO UPDATE SET
			status     = EXCLUDED.status,
			updated_by = EXCLUDED.updated_by,
			updated_at = NOW()
	`, unitID, body.Status, user.ID)
	if err != nil {
		log.Printf("[housekeeping] status upsert: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to update housekeeping status")
		return
	}

	// Audit log (fire-and-forget).
	_, _ = pool.Exec(r.Context(),
		`INSERT INTO audit_logs (action, user_id, entity_type, entity_id) VALUES ($1, $2, $3, $4)`,
		"HOUSEKEEPING_STATUS_UPDATE", user.ID, "unit_housekeeping_statuses", unitID)

	// Return the persisted row (matches Node's re-select after upsert).
	var rec housekeepingStatusRecord
	if err := pool.QueryRow(r.Context(), `
		SELECT id, unit_id, status, updated_by, updated_at
		FROM unit_housekeeping_statuses WHERE unit_id = $1
	`, unitID).Scan(&rec.ID, &rec.UnitID, &rec.Status, &rec.UpdatedBy, &rec.UpdatedAt); err != nil {
		log.Printf("[housekeeping] fetch updated row: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch updated status")
		return
	}

	respond.Success(w, rec, fmt.Sprintf("Unit %s status updated to %s", unitNumber, body.Status))
}

// ─── Settings helpers ─────────────────────────────────────────────────────────

type settingResult struct {
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// anyToSettingString mirrors Node's String(value) coercion used before storage.
func anyToSettingString(v any) string {
	switch val := v.(type) {
	case bool:
		if val {
			return "true"
		}
		return "false"
	case float64:
		if val == float64(int64(val)) {
			return fmt.Sprintf("%d", int64(val))
		}
		return fmt.Sprintf("%g", val)
	case string:
		return val
	default:
		return fmt.Sprintf("%v", v)
	}
}

// ─── PATCH /api/settings ─────────────────────────────────────────────────────

// handleSettingsPatch ports PATCH /api/settings.
// Accepts a flat key→value map; upserts each pair into app_settings.
// Only keys explicitly present in the request body are written.
func handleSettingsPatch(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	results := []settingResult{}
	for key, rawVal := range body {
		if rawVal == nil {
			continue
		}
		value := anyToSettingString(rawVal)

		var res settingResult
		if err := pool.QueryRow(r.Context(), `
			INSERT INTO app_settings (id, key, value, updated_at)
			VALUES (gen_random_uuid(), $1, $2, NOW())
			ON CONFLICT (key) DO UPDATE SET
				value      = EXCLUDED.value,
				updated_at = NOW()
			RETURNING key, value, updated_at
		`, key, value).Scan(&res.Key, &res.Value, &res.UpdatedAt); err != nil {
			log.Printf("[settings] upsert key=%q: %v", key, err)
			respond.Error(w, http.StatusInternalServerError,
				fmt.Sprintf("Failed to update setting %q", key))
			return
		}
		results = append(results, res)
	}

	respond.Success(w, map[string]any{
		"updatedSettings": len(results),
		"settings":        results,
	}, "")
}

// ─── POST /api/settings/import ───────────────────────────────────────────────

// handleSettingsImport ports POST /api/settings/import.
// The Node implementation accepts a CSV multipart upload; this Go port accepts a
// JSON array of { key, value } objects instead (same semantics, simpler interface).
func handleSettingsImport(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var items []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&items); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body — expected JSON array of {key, value}")
		return
	}
	if len(items) == 0 {
		respond.Error(w, http.StatusBadRequest, "No settings provided")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	imported := 0
	errors := []string{}
	for _, item := range items {
		if item.Key == "" {
			errors = append(errors, "skipped entry with empty key")
			continue
		}
		_, err := pool.Exec(r.Context(), `
			INSERT INTO app_settings (id, key, value, updated_at)
			VALUES (gen_random_uuid(), $1, $2, NOW())
			ON CONFLICT (key) DO UPDATE SET
				value      = EXCLUDED.value,
				updated_at = NOW()
		`, item.Key, item.Value)
		if err != nil {
			log.Printf("[settings] import key=%q: %v", item.Key, err)
			errors = append(errors, fmt.Sprintf("failed to import key %q: %v", item.Key, err))
			continue
		}
		imported++
	}

	msg := "Settings imported successfully"
	if len(errors) > 0 {
		msg = "Import completed with errors"
	}
	respond.Success(w, map[string]any{
		"imported": imported,
		"errors":   errors,
	}, msg)
}

// ─── POST /api/settings/setup-complete ───────────────────────────────────────

// handleSettingsSetupComplete ports POST /api/settings/setup-complete.
// Upserts firstRunCompleted = "true" into app_settings.
func handleSettingsSetupComplete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	_, err = pool.Exec(r.Context(), `
		INSERT INTO app_settings (id, key, value, description, updated_at)
		VALUES (gen_random_uuid(), 'firstRunCompleted', 'true', 'First-run wizard completed', NOW())
		ON CONFLICT (key) DO UPDATE SET
			value       = 'true',
			description = 'First-run wizard completed',
			updated_at  = NOW()
	`)
	if err != nil {
		log.Printf("[settings] setup-complete upsert: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to save setup status")
		return
	}

	respond.Success(w, nil, "")
}

// ─── PUT /api/settings/unit-rules ────────────────────────────────────────────

// handleSettingsUnitRulesPut ports PUT /api/settings/unit-rules.
// Stores the rules JSON blob under the key "unitAssignmentRules" in app_settings.
func handleSettingsUnitRulesPut(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	// Accept any valid JSON object (passthrough schema, same as Node's z.passthrough()).
	var rules map[string]any
	if err := json.NewDecoder(r.Body).Decode(&rules); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	rulesJSON, err := json.Marshal(rules)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to encode rules")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	_, err = pool.Exec(r.Context(), `
		INSERT INTO app_settings (id, key, value, description, updated_at)
		VALUES (gen_random_uuid(), 'unitAssignmentRules', $1, 'Unit assignment rules', NOW())
		ON CONFLICT (key) DO UPDATE SET
			value       = EXCLUDED.value,
			description = 'Unit assignment rules',
			updated_at  = NOW()
	`, string(rulesJSON))
	if err != nil {
		log.Printf("[settings] unit-rules upsert: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to save unit rules")
		return
	}

	respond.Success(w, map[string]any{"rules": rules}, "")
}
