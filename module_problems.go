package main

// Ports GET /api/problems and GET /api/problems/active from server/routes/problems.ts.
//
// Node fetches all rows then paginates in-process (DbProblemQueries uses the
// paginate() helper). The Go port pushes pagination to SQL (COUNT + LIMIT/OFFSET)
// which produces the same observable result with less memory overhead.
//
// Ported:
//   GET /api/problems         — all problems, ordered by reported_at ASC, paginated
//   GET /api/problems/active  — is_resolved=false, same order + pagination
//
// Mutation endpoints (POST, PATCH /:id/resolve, DELETE /:id) remain on Node.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"pms-gateway/internal/auth"
	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		// Specific sub-paths before the generic handler to avoid shadowing.
		mux.Handle("GET /api/problems/active",
			auth.Middleware(problemsHandler(" WHERE is_resolved = false")))
		mux.Handle("GET /api/problems/whatsapp-messages",
			auth.Middleware(http.HandlerFunc(handleProblemsWhatsAppMessages)))
		mux.Handle("GET /api/problems", auth.Middleware(problemsHandler("")))
	})
}

// problemRow mirrors every column in the unit_problems table.
type problemRow struct {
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

type problemPagination struct {
	Page       int  `json:"page"`
	Limit      int  `json:"limit"`
	Total      int  `json:"total"`
	TotalPages int  `json:"totalPages"`
	HasMore    bool `json:"hasMore"`
}

type problemListResponse struct {
	Data       []problemRow      `json:"data"`
	Pagination problemPagination `json:"pagination"`
}

const problemSelectCols = `
	id, unit_number, description, reported_by, reported_at,
	is_resolved, resolved_by, resolved_at, notes`

func scanProblem(scanner interface{ Scan(...any) error }) (problemRow, error) {
	var p problemRow
	return p, scanner.Scan(
		&p.ID, &p.UnitNumber, &p.Description, &p.ReportedBy, &p.ReportedAt,
		&p.IsResolved, &p.ResolvedBy, &p.ResolvedAt, &p.Notes,
	)
}

// ─── handleProblemsWhatsAppMessages ─────────────────────────────────────────

const periskopeBaseURL = "https://api.periskope.app/v1"
const periskopeTargetChat = "PIC -Capsule hostel - Maya Ayu meeting"

// handleProblemsWhatsAppMessages ports GET /api/problems/whatsapp-messages.
// Auth required. Fetches up to 100 messages from the Periskope maintenance WhatsApp group.
func handleProblemsWhatsAppMessages(w http.ResponseWriter, r *http.Request) {
	apiKey := os.Getenv("PERISKOPE_API_KEY")
	if apiKey == "" {
		respond.Error(w, http.StatusServiceUnavailable, "PERISKOPE_API_KEY is not configured")
		return
	}

	client := &http.Client{}

	// Step 1: find the target chat by name.
	chatID, err := periskopeGetChatID(client, apiKey, periskopeTargetChat)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, fmt.Sprintf("Failed to fetch chats: %v", err))
		return
	}
	if chatID == "" {
		respond.Error(w, http.StatusNotFound,
			fmt.Sprintf("WhatsApp group %q not found in Periskope", periskopeTargetChat))
		return
	}

	// Step 2: fetch messages.
	messages, err := periskopeGetMessages(client, apiKey, chatID, 100)
	if err != nil {
		respond.Error(w, http.StatusInternalServerError, fmt.Sprintf("Failed to fetch messages: %v", err))
		return
	}
	respond.JSON(w, http.StatusOK, map[string]any{"messages": messages})
}

func periskopeGet(client *http.Client, apiKey, path string) (map[string]any, error) {
	req, err := http.NewRequest(http.MethodGet, periskopeBaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("Periskope API error %d: %s", resp.StatusCode, string(body))
	}
	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func periskopeGetChatID(client *http.Client, apiKey, name string) (string, error) {
	data, err := periskopeGet(client, apiKey, "/chats?limit=200")
	if err != nil {
		return "", err
	}
	var chats []any
	if v, ok := data["chats"]; ok {
		if s, ok := v.([]any); ok {
			chats = s
		}
	} else if v, ok := data["data"]; ok {
		if s, ok := v.([]any); ok {
			chats = s
		}
	}
	nameLower := strings.ToLower(name)
	for _, c := range chats {
		if cm, ok := c.(map[string]any); ok {
			if n, ok := cm["name"].(string); ok {
				if strings.Contains(strings.ToLower(n), nameLower) {
					if id, ok := cm["id"].(string); ok {
						return id, nil
					}
				}
			}
		}
	}
	return "", nil
}

func periskopeGetMessages(client *http.Client, apiKey, chatID string, limit int) ([]map[string]any, error) {
	data, err := periskopeGet(client, apiKey, fmt.Sprintf("/chats/%s/messages?limit=%d", chatID, limit))
	if err != nil {
		return nil, err
	}
	var rawMsgs []any
	if v, ok := data["messages"]; ok {
		if s, ok := v.([]any); ok {
			rawMsgs = s
		}
	} else if v, ok := data["data"]; ok {
		if s, ok := v.([]any); ok {
			rawMsgs = s
		}
	}
	messages := make([]map[string]any, 0, len(rawMsgs))
	for _, m := range rawMsgs {
		if mm, ok := m.(map[string]any); ok {
			messages = append(messages, map[string]any{
				"id":         strVal(mm, "id", "_id"),
				"text":       strVal(mm, "text", "body", "content"),
				"senderName": strVal(mm, "senderName", "from"),
				"timestamp":  strVal(mm, "timestamp", "createdAt", "date"),
			})
		}
	}
	return messages, nil
}

// strVal extracts the first non-empty string value from mm matching one of the given keys.
func strVal(mm map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := mm[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// problemsHandler returns an http.HandlerFunc that queries unit_problems with the
// given optional WHERE clause (e.g. " WHERE is_resolved = false").
func problemsHandler(where string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		page, limit := 1, 20
		if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 0 {
			page = p
		}
		if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 {
			limit = l
		}
		offset := (page - 1) * limit

		pool, err := db.Pool(r.Context())
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch problems")
			return
		}

		fromClause := `FROM unit_problems` + where

		type countResult struct {
			n   int
			err error
		}
		countCh := make(chan countResult, 1)
		go func() {
			var n int
			err := pool.QueryRow(r.Context(), `SELECT COUNT(*) `+fromClause).Scan(&n)
			countCh <- countResult{n, err}
		}()

		dataSQL := `SELECT` + problemSelectCols + ` ` + fromClause +
			` ORDER BY reported_at LIMIT $1 OFFSET $2`
		rows, err := pool.Query(r.Context(), dataSQL, limit, offset)
		if err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch problems")
			return
		}
		defer rows.Close()

		data := []problemRow{}
		for rows.Next() {
			row, err := scanProblem(rows)
			if err != nil {
				respond.Error(w, http.StatusInternalServerError, "Failed to fetch problems")
				return
			}
			data = append(data, row)
		}
		if rows.Err() != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch problems")
			return
		}

		cr := <-countCh
		if cr.err != nil {
			respond.Error(w, http.StatusInternalServerError, "Failed to fetch problems")
			return
		}
		total := cr.n
		totalPages := (total + limit - 1) / limit

		respond.JSON(w, http.StatusOK, problemListResponse{
			Data: data,
			Pagination: problemPagination{
				Page: page, Limit: limit, Total: total,
				TotalPages: totalPages, HasMore: page < totalPages,
			},
		})
	}
}
