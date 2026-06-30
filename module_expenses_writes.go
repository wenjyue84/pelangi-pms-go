package main

// Ports write endpoints for expenses:
//
//   POST   /api/expenses                → expenses.ts  (201 raw expense)
//   PUT    /api/expenses/{id}           → expenses.ts  (200 raw expense)
//   DELETE /api/expenses/{id}           → expenses.ts  (sendSuccess envelope)
//
//   POST   /api/finance/expenses        → finance.ts   (201 raw expense)
//   PUT    /api/finance/expenses/{id}   → finance.ts   (200 raw expense)
//   DELETE /api/finance/expenses/{id}   → finance.ts   (204 no content)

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
		mux.Handle("POST /api/expenses", auth.Middleware(http.HandlerFunc(handleExpenseCreate)))
		mux.Handle("PUT /api/expenses/{id}", auth.Middleware(http.HandlerFunc(handleExpenseUpdate)))
		mux.Handle("DELETE /api/expenses/{id}", auth.Middleware(http.HandlerFunc(handleExpenseDelete)))

		mux.Handle("POST /api/finance/expenses", auth.Middleware(http.HandlerFunc(handleFinanceExpenseCreate)))
		mux.Handle("PUT /api/finance/expenses/{id}", auth.Middleware(http.HandlerFunc(handleFinanceExpenseUpdate)))
		mux.Handle("DELETE /api/finance/expenses/{id}", auth.Middleware(http.HandlerFunc(handleFinanceExpenseDelete)))
	})
}

// ── shared request body types ────────────────────────────────────────────────

// expenseCreateBody covers all insertable columns.
// Mirrors insertExpenseSchema from shared/schema-validation.ts.
type expenseCreateBody struct {
	Description     string  `json:"description"`
	Amount          string  `json:"amount"`
	Category        string  `json:"category"`
	Subcategory     *string `json:"subcategory"`
	Date            string  `json:"date"` // YYYY-MM-DD
	Notes           *string `json:"notes"`
	ReceiptPhotoURL *string `json:"receiptPhotoUrl"`
	ItemPhotoURL    *string `json:"itemPhotoUrl"`
	PropertyID      string  `json:"propertyId"`
}

// expenseUpdateBody is fully optional — only supplied fields are SET.
// Mirrors updateExpenseSchema from shared/schema-validation.ts and
// finance.ts's inline updateExpenseSchema.
type expenseUpdateBody struct {
	Description     *string `json:"description"`
	Amount          *string `json:"amount"`
	Category        *string `json:"category"`
	Subcategory     *string `json:"subcategory"`
	Date            *string `json:"date"`
	Notes           *string `json:"notes"`
	ReceiptPhotoURL *string `json:"receiptPhotoUrl"`
	ItemPhotoURL    *string `json:"itemPhotoUrl"`
	PropertyID      *string `json:"propertyId"`
}

// financeExpenseCreateBody mirrors finance.ts createExpenseSchema.
type financeExpenseCreateBody struct {
	Description    string  `json:"description"`
	Amount         string  `json:"amount"`
	Category       string  `json:"category"`
	PropertyID     string  `json:"propertyId"`
	ReservationID  *string `json:"reservationId"` // optional dedup key
}

// ── helpers ──────────────────────────────────────────────────────────────────

// buildExpenseSetClause constructs the SET clause and args slice for a partial
// UPDATE. It always appends updated_at as the last SET item. Returns ("", nil)
// when no fields are provided. startIdx is the first $N placeholder to use.
func buildExpenseSetClause(b expenseUpdateBody, startIdx int) (string, []any) {
	var sets []string
	var args []any
	n := startIdx

	if b.Description != nil {
		sets = append(sets, fmt.Sprintf("description = $%d", n))
		args = append(args, *b.Description)
		n++
	}
	if b.Amount != nil {
		sets = append(sets, fmt.Sprintf("amount = $%d", n))
		args = append(args, *b.Amount)
		n++
	}
	if b.Category != nil {
		sets = append(sets, fmt.Sprintf("category = $%d", n))
		args = append(args, *b.Category)
		n++
	}
	if b.Subcategory != nil {
		sets = append(sets, fmt.Sprintf("subcategory = $%d", n))
		args = append(args, *b.Subcategory)
		n++
	}
	if b.Date != nil {
		sets = append(sets, fmt.Sprintf("date = $%d", n))
		args = append(args, *b.Date)
		n++
	}
	if b.Notes != nil {
		sets = append(sets, fmt.Sprintf("notes = $%d", n))
		args = append(args, *b.Notes)
		n++
	}
	if b.ReceiptPhotoURL != nil {
		sets = append(sets, fmt.Sprintf("receipt_photo_url = $%d", n))
		args = append(args, *b.ReceiptPhotoURL)
		n++
	}
	if b.ItemPhotoURL != nil {
		sets = append(sets, fmt.Sprintf("item_photo_url = $%d", n))
		args = append(args, *b.ItemPhotoURL)
		n++
	}
	if b.PropertyID != nil {
		sets = append(sets, fmt.Sprintf("property_id = $%d", n))
		args = append(args, *b.PropertyID)
		n++
	}

	if len(sets) == 0 {
		return "", nil
	}

	// Always bump updated_at
	sets = append(sets, fmt.Sprintf("updated_at = $%d", n))
	args = append(args, time.Now())

	return strings.Join(sets, ", "), args
}

// insertExpense performs the INSERT and returns the full row.
func insertExpense(r *http.Request, description, amount, category, date string,
	propertyID string, createdBy *string,
	subcategory, notes, receiptPhotoURL, itemPhotoURL *string,
) (expenseRow, error) {
	pool, err := db.Pool(r.Context())
	if err != nil {
		return expenseRow{}, err
	}

	row := pool.QueryRow(r.Context(),
		`INSERT INTO expenses
		  (description, amount, category, subcategory, date, notes,
		   receipt_photo_url, item_photo_url, property_id, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING `+expenseSelectCols,
		description, amount, category, subcategory, date, notes,
		receiptPhotoURL, itemPhotoURL, propertyID, createdBy,
	)
	return scanExpense(row)
}

// ── POST /api/expenses ───────────────────────────────────────────────────────
// expenses.ts: res.status(201).json(expense)

func handleExpenseCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body expenseCreateBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Description == "" || body.Amount == "" || body.Category == "" || body.Date == "" {
		respond.Error(w, http.StatusBadRequest, "description, amount, category and date are required")
		return
	}

	user, _ := auth.UserFromContext(r.Context())
	var createdBy *string
	if user != nil {
		createdBy = &user.ID
	}

	propertyID := body.PropertyID
	if propertyID == "" {
		propertyID = "pelangi"
	}

	expense, err := insertExpense(r,
		body.Description, body.Amount, body.Category, body.Date,
		propertyID, createdBy,
		body.Subcategory, body.Notes, body.ReceiptPhotoURL, body.ItemPhotoURL,
	)
	if err != nil {
		log.Printf("[expenses] create: %v", err)
		respond.Error(w, http.StatusBadRequest, "Failed to create expense")
		return
	}

	respond.Created(w, expense)
}

// ── PUT /api/expenses/{id} ───────────────────────────────────────────────────
// expenses.ts: res.json(expense)

func handleExpenseUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	id := r.PathValue("id")

	var body expenseUpdateBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	setClause, setArgs := buildExpenseSetClause(body, 1)
	if setClause == "" {
		respond.Error(w, http.StatusBadRequest, "No fields to update")
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// $N+1 is the id
	whereIdx := len(setArgs) + 1
	query := fmt.Sprintf(
		`UPDATE expenses SET %s WHERE id = $%d RETURNING `+expenseSelectCols,
		setClause, whereIdx,
	)
	args := append(setArgs, id) //nolint:gocritic

	row := pool.QueryRow(r.Context(), query, args...)
	expense, err := scanExpense(row)
	if err != nil {
		// pgx returns pgx.ErrNoRows when UPDATE matches nothing
		if strings.Contains(err.Error(), "no rows") {
			respond.Error(w, http.StatusNotFound, "Expense not found")
			return
		}
		log.Printf("[expenses] update %s: %v", id, err)
		respond.Error(w, http.StatusBadRequest, "Failed to update expense")
		return
	}

	respond.JSON(w, http.StatusOK, expense)
}

// ── DELETE /api/expenses/{id} ────────────────────────────────────────────────
// expenses.ts: sendSuccess(res, undefined, "Expense deleted successfully")

func handleExpenseDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	tag, err := pool.Exec(r.Context(), `DELETE FROM expenses WHERE id = $1`, id)
	if err != nil {
		log.Printf("[expenses] delete %s: %v", id, err)
		respond.Error(w, http.StatusBadRequest, "Failed to delete expense")
		return
	}
	if tag.RowsAffected() == 0 {
		respond.Error(w, http.StatusNotFound, "Expense not found")
		return
	}

	respond.Success(w, nil, "Expense deleted successfully")
}

// ── POST /api/finance/expenses ───────────────────────────────────────────────
// finance.ts: res.status(201).json(newExpense[0])
// Includes optional reservationId dedup guard from original Node code.

func handleFinanceExpenseCreate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	var body financeExpenseCreateBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Description == "" || body.Amount == "" || body.Category == "" {
		respond.JSON(w, http.StatusBadRequest,
			map[string]string{"message": "Validation failed: description, amount and category are required"})
		return
	}

	propertyID := body.PropertyID
	if propertyID == "" {
		propertyID = "pelangi"
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Concurrent dedup guard: if reservationId supplied, check for existing expense
	// with that id (mirrors the Node logic: eq(expenses.id, reservationId)).
	if body.ReservationID != nil && *body.ReservationID != "" {
		var existingID string
		_ = pool.QueryRow(r.Context(),
			`SELECT id FROM expenses WHERE id = $1 LIMIT 1`, *body.ReservationID,
		).Scan(&existingID)
		if existingID != "" {
			respond.JSON(w, http.StatusConflict,
				map[string]string{"message": "Expense already exists for this reservation"})
			return
		}
	}

	// finance.ts createExpenseSchema has no date field; default to today.
	today := time.Now().UTC().Format("2006-01-02")

	user, _ := auth.UserFromContext(r.Context())
	var createdBy *string
	if user != nil {
		createdBy = &user.ID
	}

	expense, err := insertExpense(r,
		body.Description, body.Amount, body.Category, today,
		propertyID, createdBy,
		nil, nil, nil, nil,
	)
	if err != nil {
		log.Printf("[finance/expenses] create: %v", err)
		respond.Error(w, http.StatusInternalServerError, "Failed to create expense")
		return
	}

	respond.Created(w, expense)
}

// ── PUT /api/finance/expenses/{id} ──────────────────────────────────────────
// finance.ts: res.json(updatedExpense[0])
// finance.ts updateExpenseSchema allows: description, amount, category, date, notes.

func handleFinanceExpenseUpdate(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	id := r.PathValue("id")

	// finance.ts uses a narrower schema (no receiptPhotoUrl, itemPhotoUrl, etc.)
	// We decode into the same expenseUpdateBody but only apply the allowed subset.
	var raw struct {
		Description *string `json:"description"`
		Amount      *string `json:"amount"`
		Category    *string `json:"category"`
		Date        *string `json:"date"`
		Notes       *string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		respond.JSON(w, http.StatusBadRequest,
			map[string]string{"message": "Invalid request body"})
		return
	}

	body := expenseUpdateBody{
		Description: raw.Description,
		Amount:      raw.Amount,
		Category:    raw.Category,
		Date:        raw.Date,
		Notes:       raw.Notes,
	}

	setClause, setArgs := buildExpenseSetClause(body, 1)
	if setClause == "" {
		respond.JSON(w, http.StatusBadRequest,
			map[string]string{"message": "No fields to update"})
		return
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	whereIdx := len(setArgs) + 1
	query := fmt.Sprintf(
		`UPDATE expenses SET %s WHERE id = $%d RETURNING `+expenseSelectCols,
		setClause, whereIdx,
	)
	args := append(setArgs, id) //nolint:gocritic

	row := pool.QueryRow(r.Context(), query, args...)
	expense, err := scanExpense(row)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			respond.JSON(w, http.StatusNotFound,
				map[string]string{"message": "Expense not found"})
			return
		}
		log.Printf("[finance/expenses] update %s: %v", id, err)
		respond.JSON(w, http.StatusBadRequest,
			map[string]string{"message": "Failed to update expense"})
		return
	}

	respond.JSON(w, http.StatusOK, expense)
}

// ── DELETE /api/finance/expenses/{id} ───────────────────────────────────────
// finance.ts: res.status(204).send()

func handleFinanceExpenseDelete(w http.ResponseWriter, r *http.Request) {
	if !csrf.Check(w, r) {
		return
	}

	id := r.PathValue("id")

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Database error")
		return
	}

	// Verify existence first so we can return 404 (finance.ts does a SELECT then DELETE).
	var existingID string
	_ = pool.QueryRow(r.Context(),
		`SELECT id FROM expenses WHERE id = $1`, id,
	).Scan(&existingID)
	if existingID == "" {
		respond.JSON(w, http.StatusNotFound,
			map[string]string{"message": "Expense not found"})
		return
	}

	_, err = pool.Exec(r.Context(), `DELETE FROM expenses WHERE id = $1`, id)
	if err != nil {
		log.Printf("[finance/expenses] delete %s: %v", id, err)
		respond.JSON(w, http.StatusBadRequest,
			map[string]string{"message": "Failed to delete expense"})
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
