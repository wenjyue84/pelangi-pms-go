package main

// Ports GET /api/expenses from server/routes/expenses.ts.
//
// Mutation endpoints (POST, PUT, DELETE) remain on Node.
//
// Logic mirrors DbExpenseQueries.getExpenses():
//   - Optional ?property= filter (property_id column)
//   - Order: created_at ASC (matches Drizzle's default orderBy direction)
//   - Paginated (?page=&limit=) or full list
//   - Response: { data: [...], pagination: { page, limit, total, totalPages, hasMore } }
//   - No sendSuccess envelope — plain res.json(result)

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("GET /api/expenses", auth.Middleware(http.HandlerFunc(handleExpensesList)))
	})
}

// expenseRow mirrors every column in the expenses table.
// `date` is a Postgres `date` column — uses the unitDate custom scanner.
type expenseRow struct {
	ID             string     `json:"id"`
	PropertyID     string     `json:"propertyId"`
	Description    string     `json:"description"`
	Amount         string     `json:"amount"`
	Category       string     `json:"category"`
	Subcategory    *string    `json:"subcategory"`
	Date           unitDate   `json:"date"`
	Notes          *string    `json:"notes"`
	ReceiptPhotoURL *string   `json:"receiptPhotoUrl"`
	ItemPhotoURL   *string    `json:"itemPhotoUrl"`
	CreatedBy      *string    `json:"createdBy"`
	CreatedAt      time.Time  `json:"createdAt"`
	UpdatedAt      time.Time  `json:"updatedAt"`
}

type expensePagination struct {
	Page       int  `json:"page"`
	Limit      int  `json:"limit"`
	Total      int  `json:"total"`
	TotalPages int  `json:"totalPages"`
	HasMore    bool `json:"hasMore"`
}

type expenseListResponse struct {
	Data       []expenseRow      `json:"data"`
	Pagination expensePagination `json:"pagination"`
}

const expenseSelectCols = `
	id, property_id, description, amount, category, subcategory,
	date, notes, receipt_photo_url, item_photo_url,
	created_by, created_at, updated_at`

func scanExpense(scanner interface{ Scan(...any) error }) (expenseRow, error) {
	var e expenseRow
	return e, scanner.Scan(
		&e.ID, &e.PropertyID, &e.Description, &e.Amount, &e.Category, &e.Subcategory,
		&e.Date, &e.Notes, &e.ReceiptPhotoURL, &e.ItemPhotoURL,
		&e.CreatedBy, &e.CreatedAt, &e.UpdatedAt,
	)
}

func handleExpensesList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	propertyID := q.Get("property") // matches Node's req.query.property
	hasPagination := q.Get("page") != "" || q.Get("limit") != ""
	page, limit := 1, 20
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 0 {
		page = p
	}
	if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 {
		limit = l
	}

	pool, err := db.Pool(r.Context())
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
		return
	}

	// Build optional WHERE clause
	baseWhere := ""
	var baseArgs []any
	if propertyID != "" {
		baseWhere = " WHERE property_id = $1"
		baseArgs = []any{propertyID}
	}

	baseSQL := `SELECT` + expenseSelectCols + ` FROM expenses` + baseWhere + ` ORDER BY created_at`

	if !hasPagination {
		rows, err := pool.Query(r.Context(), baseSQL, baseArgs...)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
			return
		}
		defer rows.Close()

		data := []expenseRow{}
		for rows.Next() {
			row, err := scanExpense(rows)
			if err != nil {
				respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
				return
			}
			data = append(data, row)
		}
		if rows.Err() != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
			return
		}
		respond.JSON(w, http.StatusOK, expenseListResponse{
			Data: data,
			Pagination: expensePagination{
				Page: 1, Limit: len(data), Total: len(data), TotalPages: 1, HasMore: false,
			},
		})
		return
	}

	// Paginated: COUNT + data concurrently
	n := len(baseArgs) + 1
	offset := (page - 1) * limit

	type countResult struct {
		n   int
		err error
	}
	countCh := make(chan countResult, 1)
	go func() {
		var cnt int
		err := pool.QueryRow(r.Context(),
			`SELECT COUNT(*) FROM expenses`+baseWhere, baseArgs...,
		).Scan(&cnt)
		countCh <- countResult{cnt, err}
	}()

	pagedSQL := fmt.Sprintf(baseSQL+` LIMIT $%d OFFSET $%d`, n, n+1)
	pagedArgs := append(baseArgs, limit, offset)

	rows, err := pool.Query(r.Context(), pagedSQL, pagedArgs...)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
		return
	}
	defer rows.Close()

	data := []expenseRow{}
	for rows.Next() {
		row, err := scanExpense(rows)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
			return
		}
		data = append(data, row)
	}
	if rows.Err() != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
		return
	}

	cr := <-countCh
	if cr.err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to fetch expenses")
		return
	}
	total := cr.n
	totalPages := (total + limit - 1) / limit

	respond.JSON(w, http.StatusOK, expenseListResponse{
		Data: data,
		Pagination: expensePagination{
			Page: page, Limit: limit, Total: total,
			TotalPages: totalPages, HasMore: page < totalPages,
		},
	})
}
