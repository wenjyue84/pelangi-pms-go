package main

// Ports the three unauthenticated finance GET endpoints from server/routes/finance.ts.
// The finance router is mounted at /api, so these paths are:
//
//   GET /api/finance/revenue          — SUM(folio_items.amount), no date filter
//   GET /api/finance/revenue-summary  — same with optional ?startDate/endDate
//   GET /api/finance/expenses         — list expenses, optional ?propertyId filter
//
// Mutation endpoints (POST) remain on Node.
// GET /api/finance/audit-log/:transactionId is low-traffic admin; stays on Node.

import (
	"net/http"
	"time"

	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/finance/revenue", handleFinanceRevenue)
		mux.HandleFunc("GET /api/finance/revenue-summary", handleFinanceRevenueSummary)
		mux.HandleFunc("GET /api/finance/expenses", handleFinanceExpenses)
		// Hash-chain audit log and reconciliation — service logic not ported; return 501 stubs.
		mux.HandleFunc("GET /api/finance/audit-log/{transactionId}", handleFinanceAuditLogChain)
		mux.HandleFunc("GET /api/admin/finance/reconciliation", handleAdminFinanceReconciliation)
	})
}

// handleFinanceAuditLogChain ports GET /api/finance/audit-log/:transactionId.
// Returns 501 — the immutable hash-chain verification service is not ported to the gateway.
func handleFinanceAuditLogChain(w http.ResponseWriter, r *http.Request) {
	respond.Error(w, http.StatusNotImplemented,
		"Finance audit log hash verification is not available in the Go gateway; use the Node backend.")
}

// handleAdminFinanceReconciliation ports GET /api/admin/finance/reconciliation.
// Returns 501 — the reconciliation report service is not ported to the gateway.
func handleAdminFinanceReconciliation(w http.ResponseWriter, r *http.Request) {
	respond.Error(w, http.StatusNotImplemented,
		"Finance reconciliation is not available in the Go gateway; use the Node backend.")
}

// handleFinanceRevenue ports GET /api/finance/revenue.
// Returns { totalRevenue: "..." } — SUM of all folio_items.amount.
func handleFinanceRevenue(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to calculate revenue")
		return
	}
	var total *string
	if err := pool.QueryRow(r.Context(), `SELECT SUM(amount::numeric)::text FROM folio_items`).Scan(&total); err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to calculate revenue")
		return
	}
	v := "0"
	if total != nil {
		v = *total
	}
	respond.JSON(w, http.StatusOK, map[string]any{"totalRevenue": v})
}

// handleFinanceRevenueSummary ports GET /api/finance/revenue-summary.
// Optional ?startDate=YYYY-MM-DD and ?endDate=YYYY-MM-DD query params.
// Returns { totalRevenue, startDate, endDate }.
func handleFinanceRevenueSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startDate := q.Get("startDate")
	endDate := q.Get("endDate")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to calculate revenue")
		return
	}

	var query string
	var args []any

	switch {
	case startDate != "" && endDate != "":
		// End date is inclusive: set to 23:59:59.999 of that day
		endDT, err := time.Parse("2006-01-02", endDate)
		if err != nil {
			respond.Error(w, http.StatusBadRequest, "Invalid endDate format (YYYY-MM-DD)")
			return
		}
		endDT = endDT.Add(24*time.Hour - time.Millisecond)
		query = `SELECT SUM(amount::numeric)::text FROM folio_items WHERE created_at >= $1 AND created_at <= $2`
		args = append(args, startDate, endDT)
	case startDate != "":
		query = `SELECT SUM(amount::numeric)::text FROM folio_items WHERE created_at >= $1`
		args = append(args, startDate)
	case endDate != "":
		endDT, err := time.Parse("2006-01-02", endDate)
		if err != nil {
			respond.Error(w, http.StatusBadRequest, "Invalid endDate format (YYYY-MM-DD)")
			return
		}
		endDT = endDT.Add(24*time.Hour - time.Millisecond)
		query = `SELECT SUM(amount::numeric)::text FROM folio_items WHERE created_at <= $1`
		args = append(args, endDT)
	default:
		query = `SELECT SUM(amount::numeric)::text FROM folio_items`
	}

	var total *string
	if err := pool.QueryRow(r.Context(), query, args...).Scan(&total); err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to calculate revenue")
		return
	}
	v := "0"
	if total != nil {
		v = *total
	}

	// Null-safe start/end for JSON (match Node: null when not provided)
	var sdVal, edVal interface{}
	if startDate != "" {
		sdVal = startDate
	}
	if endDate != "" {
		edVal = endDate
	}
	respond.JSON(w, http.StatusOK, map[string]any{
		"totalRevenue": v,
		"startDate":    sdVal,
		"endDate":      edVal,
	})
}

// financeExpenseRow mirrors the expenses table for the finance endpoint.
// Same table as module_expenses.go but returned as { data: [...] } (no pagination).
type financeExpenseRow struct {
	ID          string    `json:"id"`
	Description string    `json:"description"`
	Amount      string    `json:"amount"`
	Category    string    `json:"category"`
	PropertyID  *string   `json:"propertyId"`
	Date        unitDate  `json:"date"`
	CreatedAt   time.Time `json:"createdAt"`
}

// handleFinanceExpenses ports GET /api/finance/expenses.
// Optional ?propertyId filter. Returns { data: [...] } without pagination.
func handleFinanceExpenses(w http.ResponseWriter, r *http.Request) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
		return
	}

	query := `SELECT id, description, amount, category, property_id, date, created_at FROM expenses`
	var args []any
	if pid := r.URL.Query().Get("propertyId"); pid != "" {
		query += ` WHERE property_id = $1`
		args = append(args, pid)
	}

	rows, err := pool.Query(r.Context(), query, args...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
		return
	}
	defer rows.Close()

	result := []financeExpenseRow{}
	for rows.Next() {
		var e financeExpenseRow
		if err := rows.Scan(&e.ID, &e.Description, &e.Amount, &e.Category, &e.PropertyID, &e.Date, &e.CreatedAt); err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
			return
		}
		result = append(result, e)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
		return
	}
	respond.JSON(w, http.StatusOK, map[string]any{"data": result})
}
