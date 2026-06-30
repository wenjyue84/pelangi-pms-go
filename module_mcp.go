package main

// module_mcp.go — ports the MCP JSON-RPC 2.0 endpoint used by Rainbow AI.
//
// POST /api/mcp       — JSON-RPC 2.0 dispatcher (auth: x-api-key header)
// GET  /api/mcp/health — unauthenticated health check
//
// Authentication: x-api-key header must match MCP_API_KEY env var.
// If MCP_API_KEY is unset (dev), auth is skipped.
//
// Tool call pattern:
//  - REST-proxy tools: forward to the Go API itself at 127.0.0.1:PORT
//    with Authorization: Bearer MCP_BOT_TOKEN (bypasses session auth).
//  - Direct-DB tools: run pgx queries and return shaped results.
//
// 47 tools ported:
//   analytics    : pelangi_unit_utilization, pelangi_guest_statistics, pelangi_export_guests_csv
//   briefing     : pelangi_get_daily_briefing
//   dashboard    : pelangi_get_dashboard, pelangi_get_overdue_guests, pelangi_operational_snapshot
//   expenses     : pelangi_list_expenses, pelangi_create_expense, pelangi_update_expense, pelangi_delete_expense
//   guest-enquiry: pelangi_check_date_availability, pelangi_get_rates, pelangi_lookup_reservation, pelangi_get_property_info
//   guests       : pelangi_list_guests, pelangi_get_guest, pelangi_search_guests
//   guests-write : pelangi_checkin_guest, pelangi_checkout_guest, pelangi_bulk_checkout
//   guest-updates: pelangi_update_guest, pelangi_get_guest_folio, pelangi_add_folio_charge
//   health       : pelangi_ping
//   problems     : pelangi_list_problems, pelangi_export_whatsapp_issues
//   problems-write:pelangi_get_problem_summary, pelangi_report_problem, pelangi_resolve_problem, pelangi_update_problem
//   reservations : pelangi_list_reservations, pelangi_get_reservation, pelangi_create_reservation,
//                  pelangi_update_reservation, pelangi_cancel_reservation,
//                  pelangi_check_reservation_availability, pelangi_list_today_arrivals,
//                  pelangi_list_upcoming_reservations, pelangi_convert_reservation
//   settings     : pelangi_get_unit_rules
//   units        : pelangi_list_units, pelangi_get_occupancy, pelangi_check_availability
//   units-write  : pelangi_mark_cleaned, pelangi_bulk_mark_cleaned
//   whatsapp     : pelangi_whatsapp_status, pelangi_whatsapp_qrcode, pelangi_whatsapp_send

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"pms-gateway/internal/db"
	"pms-gateway/internal/respond"
)

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("POST /api/mcp", http.HandlerFunc(handleMCPEndpoint))
		mux.Handle("GET /api/mcp/health", http.HandlerFunc(handleMCPHealth))
	})
}

// ─── Auth ─────────────────────────────────────────────────────────────────────

func mcpAPIKey() string { return getenv("MCP_API_KEY", "") }

func mcpCheckAuth(w http.ResponseWriter, r *http.Request) bool {
	key := mcpAPIKey()
	if key == "" {
		return true // dev mode — skip auth
	}
	if r.Header.Get("x-api-key") != key {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32001,"message":"Unauthorized"},"id":null}`))
		return false
	}
	return true
}

// ─── JSON-RPC types ───────────────────────────────────────────────────────────

type mcpRequest struct {
	Jsonrpc string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	ID      any             `json:"id"`
}

type mcpToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolResult struct {
	Content []mcpContent `json:"content"`
	IsError bool         `json:"isError,omitempty"`
}

func mcpOK(w http.ResponseWriter, id any, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"result":  result,
		"id":      id,
	})
}

func mcpErr(w http.ResponseWriter, id any, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"error":   map[string]any{"code": code, "message": msg},
		"id":      id,
	})
}

func mcpToolErr(msg string) mcpToolResult {
	return mcpToolResult{
		Content: []mcpContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func mcpToolText(v any) mcpToolResult {
	var s string
	switch t := v.(type) {
	case string:
		s = t
	default:
		b, _ := json.Marshal(v)
		s = string(b)
	}
	return mcpToolResult{Content: []mcpContent{{Type: "text", Text: s}}}
}

// ─── Main handler ─────────────────────────────────────────────────────────────

func handleMCPEndpoint(w http.ResponseWriter, r *http.Request) {
	if !mcpCheckAuth(w, r) {
		return
	}
	var req mcpRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		mcpErr(w, nil, -32700, "Parse error")
		return
	}
	if req.Jsonrpc != "" && req.Jsonrpc != "2.0" {
		mcpErr(w, nil, -32600, "Only JSON-RPC 2.0 is supported")
		return
	}
	if req.Method == "" {
		mcpErr(w, nil, -32600, "Invalid Request: missing method")
		return
	}

	switch req.Method {
	case "tools/list":
		mcpOK(w, req.ID, map[string]any{"tools": mcpToolList()})
	case "tools/call":
		var p mcpToolCallParams
		_ = json.Unmarshal(req.Params, &p)
		result := mcpDispatch(r.Context(), r, p.Name, p.Arguments)
		if result.IsError {
			mcpErr(w, req.ID, -32000, result.Content[0].Text)
			return
		}
		mcpOK(w, req.ID, result)
	case "initialize":
		mcpOK(w, req.ID, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "pms2", "version": "1.0.0"},
			"instructions":    "Property management server for Pelangi Capsule Hostel. Use pelangi_* tools to read and write guests, reservations, units, housekeeping, expenses, and WhatsApp messages.",
		})
	case "ping":
		mcpOK(w, req.ID, map[string]any{})
	default:
		mcpErr(w, req.ID, -32601, "Method not found")
	}
}

func handleMCPHealth(w http.ResponseWriter, r *http.Request) {
	respond.JSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"version":    "go-1.0.0",
		"tools_count": len(mcpToolList()),
		"uptime_secs": 0,
	})
}

// ─── callSelf: forward to this server's own REST API ─────────────────────────

func selfPort() string { return getenv("PORT", "5002") }

func callSelf(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	botToken := getenv("MCP_BOT_TOKEN", "")
	baseURL := fmt.Sprintf("http://127.0.0.1:%s", selfPort())

	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, reqBody)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if botToken != "" {
		req.Header.Set("Authorization", "Bearer "+botToken)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return data, resp.StatusCode, err
}

func callSelfGet(ctx context.Context, path string) (any, error) {
	data, _, err := callSelf(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	var v any
	_ = json.Unmarshal(data, &v)
	return v, nil
}

func callSelfPost(ctx context.Context, path string, body any) (any, error) {
	data, _, err := callSelf(ctx, "POST", path, body)
	if err != nil {
		return nil, err
	}
	var v any
	_ = json.Unmarshal(data, &v)
	return v, nil
}

// ─── Rainbow AI proxy helper ──────────────────────────────────────────────────

func rainbowAdminKey() string { return getenv("RAINBOW_ADMIN_KEY", "") }
func rainbowBaseURL() string  { return getenv("RAINBOW_URL", "http://localhost:3002") }

func callRainbow(ctx context.Context, method, path string, body any) (any, error) {
	var reqBody io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rainbowBaseURL()+path, reqBody)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if k := rainbowAdminKey(); k != "" {
		req.Header.Set("X-Admin-Key", k)
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var v any
	_ = json.Unmarshal(data, &v)
	return v, nil
}

// ─── Tool dispatcher ──────────────────────────────────────────────────────────

func mcpDispatch(ctx context.Context, r *http.Request, name string, args map[string]any) mcpToolResult {
	if args == nil {
		args = map[string]any{}
	}
	str := func(k string) string {
		if v, ok := args[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
		return ""
	}
	boolVal := func(k string, def bool) bool {
		if v, ok := args[k]; ok {
			switch t := v.(type) {
			case bool:
				return t
			case string:
				return t == "true"
			}
		}
		return def
	}
	intVal := func(k string, def int) int {
		if v, ok := args[k]; ok {
			switch t := v.(type) {
			case float64:
				return int(t)
			case int:
				return t
			case string:
				if n, err := strconv.Atoi(t); err == nil {
					return n
				}
			}
		}
		return def
	}
	buildQS := func(pairs ...string) string {
		q := url.Values{}
		for i := 0; i+1 < len(pairs); i += 2 {
			if pairs[i+1] != "" {
				q.Set(pairs[i], pairs[i+1])
			}
		}
		if s := q.Encode(); s != "" {
			return "?" + s
		}
		return ""
	}

	switch name {
	// ── analytics ──────────────────────────────────────────────────────────────
	case "pelangi_unit_utilization":
		occ, _ := callSelfGet(ctx, "/api/occupancy")
		units, _ := callSelfGet(ctx, "/api/units")
		return mcpToolText(map[string]any{"occupancy": occ, "units": units})

	case "pelangi_guest_statistics":
		checked, _ := callSelfGet(ctx, "/api/guests/checked-in?limit=10000")
		hist, _ := callSelfGet(ctx, "/api/guests/history?limit=10000")
		return mcpToolText(map[string]any{"checkedIn": checked, "history": hist})

	case "pelangi_export_guests_csv":
		checkedIn := boolVal("checkedIn", true)
		apiPath := "/api/guests/checked-in?limit=10000"
		if !checkedIn {
			apiPath = "/api/guests/history?limit=10000"
		}
		data, _, err := callSelf(ctx, "GET", apiPath, nil)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var resp struct {
			Data []map[string]any `json:"data"`
		}
		_ = json.Unmarshal(data, &resp)
		var sb strings.Builder
		sb.WriteString("Name,ID Number,Nationality,Phone,Email,Unit,Check-in,Expected Checkout,Payment Amount,Payment Method\n")
		for _, g := range resp.Data {
			row := []string{
				fmt.Sprint(g["name"]), fmt.Sprint(g["idNumber"]), fmt.Sprint(g["nationality"]),
				fmt.Sprint(g["phoneNumber"]), fmt.Sprint(g["email"]), fmt.Sprint(g["unitNumber"]),
				fmt.Sprint(g["checkinTime"]), fmt.Sprint(g["expectedCheckoutDate"]),
				fmt.Sprint(g["paymentAmount"]), fmt.Sprint(g["paymentMethod"]),
			}
			sb.WriteString(strings.Join(row, ",") + "\n")
		}
		return mcpToolText(sb.String())

	// ── briefing (direct DB) ───────────────────────────────────────────────────
	case "pelangi_get_daily_briefing":
		return mcpGetDailyBriefing(ctx)

	// ── dashboard ──────────────────────────────────────────────────────────────
	case "pelangi_get_dashboard":
		occ, _ := callSelfGet(ctx, "/api/occupancy")
		guests, _ := callSelfGet(ctx, "/api/guests/checked-in?limit=100")
		units, _ := callSelfGet(ctx, "/api/units")
		return mcpToolText(map[string]any{
			"occupancy": occ, "guests": guests, "units": units,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})

	case "pelangi_get_overdue_guests":
		data, _, err := callSelf(ctx, "GET", "/api/guests/checked-in?limit=100", nil)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var resp struct {
			Data []map[string]any `json:"data"`
		}
		_ = json.Unmarshal(data, &resp)
		today := time.Now().UTC().Add(8 * time.Hour).Format("2006-01-02")
		var overdue []map[string]any
		for _, g := range resp.Data {
			if co, ok := g["expectedCheckoutDate"].(string); ok && co != "" && co < today {
				overdue = append(overdue, g)
			}
		}
		return mcpToolText(overdue)

	case "pelangi_operational_snapshot":
		return mcpOperationalSnapshot(ctx)

	// ── expenses ───────────────────────────────────────────────────────────────
	case "pelangi_list_expenses":
		qs := buildQS("page", str("page"), "limit", str("limit"))
		v, err := callSelfGet(ctx, "/api/expenses"+qs)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_create_expense":
		v, err := callSelfPost(ctx, "/api/expenses", args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_update_expense":
		id := str("expenseId")
		if id == "" {
			return mcpToolErr("expenseId is required")
		}
		data, _, err := callSelf(ctx, "PUT", "/api/expenses/"+id, args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var v any
		_ = json.Unmarshal(data, &v)
		return mcpToolText(v)

	case "pelangi_delete_expense":
		id := str("expenseId")
		if id == "" {
			return mcpToolErr("expenseId is required")
		}
		data, _, err := callSelf(ctx, "DELETE", "/api/expenses/"+id, nil)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var v any
		_ = json.Unmarshal(data, &v)
		return mcpToolText(v)

	// ── guest-enquiry ──────────────────────────────────────────────────────────
	case "pelangi_check_date_availability":
		ci, co := str("checkInDate"), str("checkOutDate")
		if ci == "" || co == "" {
			return mcpToolErr("checkInDate and checkOutDate are required")
		}
		qs := buildQS("checkInDate", ci, "checkOutDate", co)
		v, err := callSelfGet(ctx, "/api/reservations/availability"+qs)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_get_rates":
		ci, co := str("checkInDate"), str("checkOutDate")
		if ci == "" || co == "" {
			return mcpToolErr("checkInDate and checkOutDate are required")
		}
		qs := buildQS("checkInDate", ci, "checkOutDate", co)
		v, err := callSelfGet(ctx, "/api/pricing-rules/calculate"+qs)
		if err != nil {
			return mcpToolErr(fmt.Sprintf("rates unavailable: %v", err))
		}
		return mcpToolText(v)

	case "pelangi_lookup_reservation":
		return mcpLookupReservation(ctx, args)

	case "pelangi_get_property_info":
		v, err := callSelfGet(ctx, "/api/settings")
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(map[string]any{
			"propertyName": getenv("BUSINESS_NAME", "Pelangi Capsule Hostel"),
			"settings":     v,
		})

	// ── guests ─────────────────────────────────────────────────────────────────
	case "pelangi_list_guests":
		limit := intVal("limit", 50)
		page := intVal("page", 1)
		qs := buildQS("limit", strconv.Itoa(limit), "page", strconv.Itoa(page))
		v, err := callSelfGet(ctx, "/api/guests/checked-in"+qs)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_get_guest":
		guestID := str("guestId")
		if guestID == "" {
			return mcpToolErr("guestId is required")
		}
		v, err := callSelfGet(ctx, "/api/guests/profiles/"+url.PathEscape(guestID))
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_search_guests":
		query := str("query")
		if query == "" {
			return mcpToolErr("query is required")
		}
		qs := buildQS("search", query, "field", str("field"))
		v, err := callSelfGet(ctx, "/api/guests/history"+qs)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	// ── guests-write ───────────────────────────────────────────────────────────
	case "pelangi_checkin_guest":
		v, err := callSelfPost(ctx, "/api/guests/checkin", args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_checkout_guest":
		v, err := callSelfPost(ctx, "/api/guests/checkout", args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_bulk_checkout":
		t := str("type")
		paths := map[string]string{
			"overdue": "/api/guests/checkout-overdue",
			"today":   "/api/guests/checkout-today",
			"all":     "/api/guests/checkout-all",
		}
		p, ok := paths[t]
		if !ok {
			return mcpToolErr("type must be overdue, today, or all")
		}
		v, err := callSelfPost(ctx, p, map[string]any{})
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	// ── guest-updates ──────────────────────────────────────────────────────────
	case "pelangi_update_guest":
		guestID := str("guestId")
		if guestID == "" {
			return mcpToolErr("guestId is required")
		}
		data, _, err := callSelf(ctx, "PATCH", "/api/guests/"+guestID, args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var v any
		_ = json.Unmarshal(data, &v)
		return mcpToolText(v)

	case "pelangi_get_guest_folio":
		guestID := str("guestId")
		if guestID == "" {
			return mcpToolErr("guestId is required")
		}
		v, err := callSelfGet(ctx, "/api/folio-items/"+guestID)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_add_folio_charge":
		guestID := str("guestId")
		if guestID == "" {
			return mcpToolErr("guestId is required")
		}
		if args["createdBy"] == nil {
			args["createdBy"] = "mcp-bot"
		}
		v, err := callSelfPost(ctx, "/api/folio-items", args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	// ── health ─────────────────────────────────────────────────────────────────
	case "pelangi_ping":
		return mcpToolText(map[string]any{
			"pong":      true,
			"property":  getenv("BUSINESS_NAME", "Pelangi Capsule Hostel"),
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"version":   "go-1.0.0",
		})

	// ── problems ───────────────────────────────────────────────────────────────
	case "pelangi_list_problems":
		v, err := callSelfGet(ctx, "/api/problems/active")
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_export_whatsapp_issues":
		data, _, err := callSelf(ctx, "GET", "/api/problems/active", nil)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var problems []map[string]any
		_ = json.Unmarshal(data, &problems)
		var sb strings.Builder
		sb.WriteString("🔧 *Active Maintenance Issues*\n\n")
		for i, p := range problems {
			sb.WriteString(fmt.Sprintf("%d. *Unit %v*: %v\n", i+1, p["unitNumber"], p["description"]))
		}
		if len(problems) == 0 {
			sb.WriteString("✅ No active maintenance issues.")
		}
		return mcpToolText(sb.String())

	// ── problems-write ─────────────────────────────────────────────────────────
	case "pelangi_get_problem_summary":
		v, err := callSelfGet(ctx, "/api/problems/active")
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_report_problem":
		v, err := callSelfPost(ctx, "/api/problems", map[string]any{
			"unitNumber":  str("unitNumber"),
			"description": str("description"),
			"reportedBy":  str("reportedBy"),
		})
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_resolve_problem":
		id := str("problemId")
		if id == "" {
			return mcpToolErr("problemId is required")
		}
		data, _, err := callSelf(ctx, "PATCH", "/api/problems/"+id+"/resolve", map[string]any{"notes": str("notes")})
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var v any
		_ = json.Unmarshal(data, &v)
		return mcpToolText(v)

	case "pelangi_update_problem":
		id := str("problemId")
		if id == "" {
			return mcpToolErr("problemId is required")
		}
		data, _, err := callSelf(ctx, "PUT", "/api/problems/"+id, args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var v any
		_ = json.Unmarshal(data, &v)
		return mcpToolText(v)

	// ── reservations ───────────────────────────────────────────────────────────
	case "pelangi_list_reservations":
		qs := buildQS(
			"status", str("status"), "dateFrom", str("dateFrom"), "dateTo", str("dateTo"),
			"unitNumber", str("unitNumber"), "search", str("search"), "source", str("source"),
			"page", str("page"), "limit", str("limit"),
		)
		v, err := callSelfGet(ctx, "/api/reservations"+qs)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_get_reservation":
		id := str("reservationId")
		if id == "" {
			return mcpToolErr("reservationId is required")
		}
		v, err := callSelfGet(ctx, "/api/reservations/"+id)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_create_reservation":
		v, err := callSelfPost(ctx, "/api/reservations", args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_update_reservation":
		id := str("reservationId")
		if id == "" {
			return mcpToolErr("reservationId is required")
		}
		data, _, err := callSelf(ctx, "PUT", "/api/reservations/"+id, args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		var v any
		_ = json.Unmarshal(data, &v)
		return mcpToolText(v)

	case "pelangi_cancel_reservation":
		id := str("reservationId")
		if id == "" {
			return mcpToolErr("reservationId is required")
		}
		v, err := callSelfPost(ctx, "/api/reservations/"+id+"/cancel", map[string]any{"cancelReason": str("cancelReason")})
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_check_reservation_availability":
		ci, co := str("checkInDate"), str("checkOutDate")
		qs := buildQS("checkInDate", ci, "checkOutDate", co, "unitNumber", str("unitNumber"))
		v, err := callSelfGet(ctx, "/api/reservations/availability"+qs)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_list_today_arrivals":
		v, err := callSelfGet(ctx, "/api/reservations/arrivals/today")
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_list_upcoming_reservations":
		days := intVal("days", 7)
		qs := buildQS("days", strconv.Itoa(days))
		v, err := callSelfGet(ctx, "/api/reservations/upcoming"+qs)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_convert_reservation":
		id := str("reservationId")
		if id == "" {
			return mcpToolErr("reservationId is required")
		}
		v, err := callSelfPost(ctx, "/api/reservations/"+id+"/convert", args)
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	// ── settings ───────────────────────────────────────────────────────────────
	case "pelangi_get_unit_rules":
		v, err := callSelfGet(ctx, "/api/settings/unit-rules")
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	// ── units ──────────────────────────────────────────────────────────────────
	case "pelangi_list_units":
		v, err := callSelfGet(ctx, "/api/units")
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_get_occupancy":
		v, err := callSelfGet(ctx, "/api/occupancy")
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_check_availability":
		v, err := callSelfGet(ctx, "/api/units/available")
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	// ── units-write ────────────────────────────────────────────────────────────
	case "pelangi_mark_cleaned":
		unitNum := str("unitNumber")
		if unitNum == "" {
			return mcpToolErr("unitNumber is required")
		}
		v, err := callSelfPost(ctx, "/api/units/"+unitNum+"/mark-cleaned", map[string]any{})
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	case "pelangi_bulk_mark_cleaned":
		v, err := callSelfPost(ctx, "/api/units/mark-cleaned-all", map[string]any{})
		if err != nil {
			return mcpToolErr(err.Error())
		}
		return mcpToolText(v)

	// ── whatsapp ───────────────────────────────────────────────────────────────
	case "pelangi_whatsapp_status":
		v, err := callRainbow(ctx, "GET", "/api/rainbow/whatsapp/instances", nil)
		if err != nil {
			return mcpToolErr(fmt.Sprintf("Rainbow AI unavailable: %v", err))
		}
		return mcpToolText(v)

	case "pelangi_whatsapp_qrcode":
		v, err := callRainbow(ctx, "GET", "/api/rainbow/whatsapp/instances", nil)
		if err != nil {
			return mcpToolErr(fmt.Sprintf("Rainbow AI unavailable: %v", err))
		}
		return mcpToolText(map[string]any{
			"status":    v,
			"dashboard": rainbowBaseURL() + "/dashboard",
		})

	case "pelangi_whatsapp_send":
		phone, msg := str("phone"), str("message")
		if phone == "" || msg == "" {
			return mcpToolErr("phone and message are required")
		}
		body := map[string]any{"phone": phone, "message": msg}
		if inst := str("instance"); inst != "" {
			body["instance"] = inst
		}
		v, err := callRainbow(ctx, "POST", "/api/rainbow/whatsapp/send", body)
		if err != nil {
			return mcpToolErr(fmt.Sprintf("Rainbow AI unavailable: %v", err))
		}
		return mcpToolText(v)

	default:
		return mcpToolErr(fmt.Sprintf("unknown tool: %s", name))
	}
}

// ─── Direct-DB tools ──────────────────────────────────────────────────────────

func mcpGetDailyBriefing(ctx context.Context) mcpToolResult {
	pool, err := db.Pool(ctx)
	if err != nil {
		return mcpToolErr("database unavailable")
	}

	today := time.Now().UTC().Add(8 * time.Hour).Format("2006-01-02")

	type arrival struct {
		GuestName     string  `json:"guestName"`
		UnitNumber    *string `json:"unitNumber"`
		ReservationID string  `json:"reservationId"`
	}
	type departure struct {
		GuestName string `json:"guestName"`
		UnitNumber string `json:"unitNumber"`
	}
	type overdueGuest struct {
		GuestName  string `json:"guestName"`
		DaysOverdue int   `json:"daysOverdue"`
		UnitNumber string `json:"unitNumber"`
	}

	var arrivals []arrival
	rows, err := pool.Query(ctx,
		`SELECT guest_name, unit_number, id FROM reservations
		 WHERE check_in_date = $1 AND status = 'confirmed'`, today)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var a arrival
			_ = rows.Scan(&a.GuestName, &a.UnitNumber, &a.ReservationID)
			arrivals = append(arrivals, a)
		}
	}
	if arrivals == nil {
		arrivals = []arrival{}
	}

	var departures []departure
	rows2, err := pool.Query(ctx,
		`SELECT name, unit_number FROM guests
		 WHERE expected_checkout_date = $1 AND is_checked_in = true AND deleted_at IS NULL`, today)
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var d departure
			_ = rows2.Scan(&d.GuestName, &d.UnitNumber)
			departures = append(departures, d)
		}
	}
	if departures == nil {
		departures = []departure{}
	}

	var overdues []overdueGuest
	rows3, err := pool.Query(ctx,
		`SELECT name, unit_number, expected_checkout_date FROM guests
		 WHERE expected_checkout_date < $1 AND is_checked_in = true AND deleted_at IS NULL`, today)
	if err == nil {
		defer rows3.Close()
		for rows3.Next() {
			var coDate string
			var name, unit string
			_ = rows3.Scan(&name, &unit, &coDate)
			td, _ := time.Parse("2006-01-02", today)
			cd, _ := time.Parse("2006-01-02", coDate)
			days := int(math.Floor(td.Sub(cd).Hours() / 24))
			overdues = append(overdues, overdueGuest{GuestName: name, UnitNumber: unit, DaysOverdue: days})
		}
	}
	if overdues == nil {
		overdues = []overdueGuest{}
	}

	// Rooms to clean
	roomsToClean := 0
	err = pool.QueryRow(ctx, `SELECT COUNT(*) FROM unit_housekeeping_statuses WHERE status = 'DIRTY'`).Scan(&roomsToClean)
	if err != nil {
		_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM units WHERE cleaning_status = 'to_be_cleaned'`).Scan(&roomsToClean)
	}

	// Outstanding payments total
	var outstanding float64
	err = pool.QueryRow(ctx,
		`SELECT COALESCE(SUM(amount::numeric), 0) FROM folio_items`).Scan(&outstanding)
	if err != nil {
		_ = pool.QueryRow(ctx,
			`SELECT COALESCE(SUM(payment_amount::numeric), 0) FROM guests
			 WHERE is_paid = false AND deleted_at IS NULL`).Scan(&outstanding)
	}

	return mcpToolText(map[string]any{
		"date":                      today,
		"arrivals":                  arrivals,
		"departures":                departures,
		"overdue":                   overdues,
		"rooms_to_clean":            roomsToClean,
		"outstanding_payments_total": math.Round(outstanding*100) / 100,
	})
}

func mcpOperationalSnapshot(ctx context.Context) mcpToolResult {
	pool, err := db.Pool(ctx)
	if err != nil {
		return mcpToolErr("database unavailable")
	}
	today := time.Now().UTC().Add(8 * time.Hour).Format("2006-01-02")

	type guestRow struct {
		Name     string `json:"name"`
		Unit     string `json:"unit"`
		Checkout string `json:"checkout"`
		DaysLeft int    `json:"days_left"`
	}
	type unitRow struct {
		Number    string `json:"number"`
		Available bool   `json:"available"`
		ToRent    bool   `json:"toRent"`
	}

	// Q1: checked-in guests
	var checkedIn []guestRow
	rows, err := pool.Query(ctx,
		`SELECT name, unit_number, COALESCE(expected_checkout_date,'') FROM guests
		 WHERE is_checked_in = true AND deleted_at IS NULL`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var g guestRow
			_ = rows.Scan(&g.Name, &g.Unit, &g.Checkout)
			td, _ := time.Parse("2006-01-02", today)
			cd, _ := time.Parse("2006-01-02", g.Checkout)
			g.DaysLeft = int(math.Ceil(cd.Sub(td).Hours() / 24))
			checkedIn = append(checkedIn, g)
		}
	}
	if checkedIn == nil {
		checkedIn = []guestRow{}
	}

	// Q2: all units
	var allUnits []unitRow
	rows2, err := pool.Query(ctx, `SELECT number, is_available, to_rent FROM units`)
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var u unitRow
			_ = rows2.Scan(&u.Number, &u.Available, &u.ToRent)
			allUnits = append(allUnits, u)
		}
	}

	// Build occupied set
	occupied := map[string]bool{}
	for _, g := range checkedIn {
		occupied[g.Unit] = true
	}

	// Q3: today arrivals
	type simpleGuest struct {
		Name string `json:"name"`
		Unit string `json:"unit"`
	}
	var arrivals []simpleGuest
	rows3, err := pool.Query(ctx,
		`SELECT guest_name, COALESCE(unit_number,'') FROM reservations
		 WHERE check_in_date = $1 AND status = 'confirmed'`, today)
	if err == nil {
		defer rows3.Close()
		for rows3.Next() {
			var g simpleGuest
			_ = rows3.Scan(&g.Name, &g.Unit)
			arrivals = append(arrivals, g)
		}
	}
	if arrivals == nil {
		arrivals = []simpleGuest{}
	}

	// Q4: today departures
	var departures []simpleGuest
	rows4, err := pool.Query(ctx,
		`SELECT name, unit_number FROM guests
		 WHERE expected_checkout_date = $1 AND is_checked_in = true AND deleted_at IS NULL`, today)
	if err == nil {
		defer rows4.Close()
		for rows4.Next() {
			var g simpleGuest
			_ = rows4.Scan(&g.Name, &g.Unit)
			departures = append(departures, g)
		}
	}
	if departures == nil {
		departures = []simpleGuest{}
	}

	// Q5: overdue
	type overdueRow struct {
		Name    string `json:"name"`
		Unit    string `json:"unit"`
		WasDue  string `json:"was_due"`
		DaysOver int   `json:"days_over"`
	}
	var overdue []overdueRow
	rows5, err := pool.Query(ctx,
		`SELECT name, unit_number, expected_checkout_date FROM guests
		 WHERE expected_checkout_date < $1 AND is_checked_in = true AND deleted_at IS NULL`, today)
	if err == nil {
		defer rows5.Close()
		for rows5.Next() {
			var o overdueRow
			_ = rows5.Scan(&o.Name, &o.Unit, &o.WasDue)
			td, _ := time.Parse("2006-01-02", today)
			cd, _ := time.Parse("2006-01-02", o.WasDue)
			o.DaysOver = int(math.Floor(td.Sub(cd).Hours() / 24))
			overdue = append(overdue, o)
		}
	}
	if overdue == nil {
		overdue = []overdueRow{}
	}

	// Q6: cleaning
	needsCleaning := 0
	err = pool.QueryRow(ctx, `SELECT COUNT(*) FROM unit_housekeeping_statuses WHERE status = 'DIRTY'`).Scan(&needsCleaning)
	if err != nil {
		_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM units WHERE cleaning_status = 'to_be_cleaned'`).Scan(&needsCleaning)
	}

	// Compute occupancy
	rentableCount := 0
	occupiedCount := 0
	var availableUnits []string
	for _, u := range allUnits {
		if !u.ToRent {
			continue
		}
		rentableCount++
		if occupied[u.Number] {
			occupiedCount++
		} else {
			availableUnits = append(availableUnits, u.Number)
		}
	}
	rate := 0.0
	if rentableCount > 0 {
		rate = math.Round(float64(occupiedCount)/float64(rentableCount)*1000) / 10
	}
	if availableUnits == nil {
		availableUnits = []string{}
	}

	return mcpToolText(map[string]any{
		"ts":   time.Now().UTC().Format(time.RFC3339),
		"date": today,
		"occupancy": map[string]any{
			"occupied":  occupiedCount,
			"available": rentableCount - occupiedCount,
			"total":     rentableCount,
			"rate":      rate,
		},
		"checked_in":       checkedIn,
		"available_units":  availableUnits,
		"today_arrivals":   arrivals,
		"today_departures": departures,
		"overdue":          overdue,
		"needs_cleaning":   needsCleaning,
	})
}

func mcpLookupReservation(ctx context.Context, args map[string]any) mcpToolResult {
	pool, err := db.Pool(ctx)
	if err != nil {
		return mcpToolErr("database unavailable")
	}

	confNum, _ := args["confirmationNumber"].(string)
	guestName, _ := args["guestName"].(string)
	guestPhone, _ := args["guestPhone"].(string)

	type resRow struct {
		ID                 string  `json:"id"`
		ConfirmationNumber string  `json:"confirmationNumber"`
		GuestName          string  `json:"guestName"`
		GuestPhone         *string `json:"guestPhone"`
		UnitNumber         *string `json:"unitNumber"`
		CheckInDate        string  `json:"checkInDate"`
		CheckOutDate       string  `json:"checkOutDate"`
		Status             string  `json:"status"`
		TotalAmount        *string `json:"totalAmount"`
	}

	if confNum != "" {
		var row resRow
		err = pool.QueryRow(ctx,
			`SELECT id, confirmation_number, guest_name, guest_phone, unit_number,
			        check_in_date, check_out_date, status, total_amount::text
			 FROM reservations WHERE UPPER(confirmation_number) = $1 LIMIT 1`,
			strings.ToUpper(confNum),
		).Scan(&row.ID, &row.ConfirmationNumber, &row.GuestName, &row.GuestPhone,
			&row.UnitNumber, &row.CheckInDate, &row.CheckOutDate, &row.Status, &row.TotalAmount)
		if err != nil {
			return mcpToolText(map[string]any{"found": false})
		}
		return mcpToolText(map[string]any{"found": true, "reservations": []resRow{row}})
	}

	if guestName == "" && guestPhone == "" {
		return mcpToolErr("provide confirmationNumber, guestName, or guestPhone")
	}
	namePat := "%" + guestName + "%"
	phonePat := "%" + guestPhone + "%"
	rows, err := pool.Query(ctx,
		`SELECT id, confirmation_number, guest_name, guest_phone, unit_number,
		        check_in_date, check_out_date, status, total_amount::text
		 FROM reservations
		 WHERE (guest_name ILIKE $1 OR guest_phone ILIKE $2)
		   AND status != 'cancelled'
		 LIMIT 5`,
		namePat, phonePat)
	if err != nil {
		return mcpToolErr(err.Error())
	}
	defer rows.Close()
	var results []resRow
	for rows.Next() {
		var row resRow
		_ = rows.Scan(&row.ID, &row.ConfirmationNumber, &row.GuestName, &row.GuestPhone,
			&row.UnitNumber, &row.CheckInDate, &row.CheckOutDate, &row.Status, &row.TotalAmount)
		results = append(results, row)
	}
	if results == nil {
		results = []resRow{}
	}
	return mcpToolText(map[string]any{
		"found":        len(results) > 0,
		"count":        len(results),
		"reservations": results,
	})
}

// ─── Static tool list ─────────────────────────────────────────────────────────

func mcpToolList() []map[string]any {
	def := func(name, desc string, props map[string]any, required []string) map[string]any {
		return map[string]any{
			"name":        name,
			"description": desc,
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": props,
				"required":   required,
			},
		}
	}
	s := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	b := func(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }
	n := func(desc string) map[string]any { return map[string]any{"type": "number", "description": desc} }
	_ = b
	_ = n

	return []map[string]any{
		def("pelangi_unit_utilization", "Get unit utilization stats", map[string]any{}, []string{}),
		def("pelangi_guest_statistics", "Get guest statistics", map[string]any{}, []string{}),
		def("pelangi_export_guests_csv", "Export guests as CSV", map[string]any{"checkedIn": b("If true, export checked-in guests only")}, []string{}),
		def("pelangi_get_daily_briefing", "Get today's operational briefing", map[string]any{}, []string{}),
		def("pelangi_get_dashboard", "Get dashboard overview", map[string]any{}, []string{}),
		def("pelangi_get_overdue_guests", "Get overdue checked-in guests", map[string]any{}, []string{}),
		def("pelangi_operational_snapshot", "Get full operational snapshot", map[string]any{}, []string{}),
		def("pelangi_list_expenses", "List expenses", map[string]any{"page": n("Page"), "limit": n("Limit")}, []string{}),
		def("pelangi_create_expense", "Create an expense", map[string]any{"description": s("Description"), "amount": s("Amount"), "category": s("Category"), "date": s("Date"), "paymentMethod": s("Payment method"), "notes": s("Notes")}, []string{"description", "amount", "category", "date"}),
		def("pelangi_update_expense", "Update an expense", map[string]any{"expenseId": s("Expense ID"), "description": s("Description"), "amount": s("Amount"), "category": s("Category"), "date": s("Date")}, []string{"expenseId"}),
		def("pelangi_delete_expense", "Delete an expense", map[string]any{"expenseId": s("Expense ID")}, []string{"expenseId"}),
		def("pelangi_check_date_availability", "Check availability for dates", map[string]any{"checkInDate": s("Check-in date YYYY-MM-DD"), "checkOutDate": s("Check-out date YYYY-MM-DD")}, []string{"checkInDate", "checkOutDate"}),
		def("pelangi_get_rates", "Get rates for dates", map[string]any{"checkInDate": s("Check-in date"), "checkOutDate": s("Check-out date")}, []string{"checkInDate", "checkOutDate"}),
		def("pelangi_lookup_reservation", "Look up a reservation by number or guest name", map[string]any{"confirmationNumber": s("Confirmation number"), "guestName": s("Guest name"), "guestPhone": s("Guest phone")}, []string{}),
		def("pelangi_get_property_info", "Get property information", map[string]any{}, []string{}),
		def("pelangi_list_guests", "List currently checked-in guests", map[string]any{"page": n("Page"), "limit": n("Limit")}, []string{}),
		def("pelangi_get_guest", "Get a guest by IC/passport number", map[string]any{"guestId": s("IC or passport number")}, []string{"guestId"}),
		def("pelangi_search_guests", "Search guest history", map[string]any{"query": s("Search query"), "field": s("Field: name/unit/nationality")}, []string{"query"}),
		def("pelangi_checkin_guest", "Check in a new guest", map[string]any{"name": s("Full name"), "idNumber": s("IC/Passport"), "nationality": s("Nationality"), "phoneNumber": s("Phone"), "expectedCheckoutDate": s("Checkout date"), "paymentAmount": s("Payment amount"), "paymentMethod": s("Payment method"), "email": s("Email"), "unitNumber": s("Unit number")}, []string{"name", "idNumber", "nationality", "phoneNumber", "expectedCheckoutDate", "paymentAmount", "paymentMethod"}),
		def("pelangi_checkout_guest", "Check out a guest by IC/passport", map[string]any{"idNumber": s("IC/Passport number")}, []string{"idNumber"}),
		def("pelangi_bulk_checkout", "Bulk checkout guests", map[string]any{"type": s("overdue | today | all")}, []string{"type"}),
		def("pelangi_update_guest", "Update a guest record", map[string]any{"guestId": s("Guest UUID"), "name": s("Name"), "phoneNumber": s("Phone"), "email": s("Email"), "nationality": s("Nationality"), "expectedCheckoutDate": s("Checkout date"), "paymentAmount": s("Amount"), "paymentMethod": s("Method"), "isPaid": b("Is paid")}, []string{"guestId"}),
		def("pelangi_get_guest_folio", "Get folio items for a guest", map[string]any{"guestId": s("Guest UUID")}, []string{"guestId"}),
		def("pelangi_add_folio_charge", "Add a folio charge", map[string]any{"guestId": s("Guest UUID"), "description": s("Charge description"), "amount": s("Amount"), "category": s("Category"), "tax": s("Tax amount")}, []string{"guestId", "description", "amount"}),
		def("pelangi_ping", "Ping the server", map[string]any{}, []string{}),
		def("pelangi_list_problems", "List active maintenance problems", map[string]any{}, []string{}),
		def("pelangi_export_whatsapp_issues", "Export problems as WhatsApp text", map[string]any{}, []string{}),
		def("pelangi_get_problem_summary", "Get problem summary", map[string]any{}, []string{}),
		def("pelangi_report_problem", "Report a new problem", map[string]any{"unitNumber": s("Unit number"), "description": s("Description"), "reportedBy": s("Reported by")}, []string{"unitNumber", "description"}),
		def("pelangi_resolve_problem", "Resolve a problem", map[string]any{"problemId": s("Problem ID"), "notes": s("Resolution notes")}, []string{"problemId"}),
		def("pelangi_update_problem", "Update a problem", map[string]any{"problemId": s("Problem ID"), "unitNumber": s("Unit number"), "description": s("Description")}, []string{"problemId"}),
		def("pelangi_list_reservations", "List reservations", map[string]any{"status": s("Status filter"), "dateFrom": s("From date"), "dateTo": s("To date"), "unitNumber": s("Unit"), "search": s("Search"), "source": s("Source"), "page": n("Page"), "limit": n("Limit")}, []string{}),
		def("pelangi_get_reservation", "Get a reservation by ID", map[string]any{"reservationId": s("Reservation ID")}, []string{"reservationId"}),
		def("pelangi_create_reservation", "Create a reservation", map[string]any{"guestName": s("Guest name"), "checkInDate": s("Check-in date"), "checkOutDate": s("Check-out date"), "unitNumber": s("Unit"), "guestPhone": s("Phone"), "guestEmail": s("Email"), "totalAmount": s("Total"), "source": s("Source"), "specialRequests": s("Special requests")}, []string{"guestName", "checkInDate", "checkOutDate"}),
		def("pelangi_update_reservation", "Update a reservation", map[string]any{"reservationId": s("Reservation ID")}, []string{"reservationId"}),
		def("pelangi_cancel_reservation", "Cancel a reservation", map[string]any{"reservationId": s("Reservation ID"), "cancelReason": s("Reason")}, []string{"reservationId", "cancelReason"}),
		def("pelangi_check_reservation_availability", "Check reservation slot availability", map[string]any{"checkInDate": s("Check-in"), "checkOutDate": s("Check-out"), "unitNumber": s("Unit")}, []string{"checkInDate", "checkOutDate"}),
		def("pelangi_list_today_arrivals", "List today's arriving reservations", map[string]any{}, []string{}),
		def("pelangi_list_upcoming_reservations", "List upcoming reservations", map[string]any{"days": n("Days ahead (default 7)")}, []string{}),
		def("pelangi_convert_reservation", "Convert reservation to checked-in guest", map[string]any{"reservationId": s("Reservation ID"), "idNumber": s("IC/Passport"), "paymentAmount": s("Amount"), "paymentMethod": s("Method")}, []string{"reservationId", "idNumber", "paymentAmount", "paymentMethod"}),
		def("pelangi_get_unit_rules", "Get unit assignment rules", map[string]any{}, []string{}),
		def("pelangi_list_units", "List all units", map[string]any{}, []string{}),
		def("pelangi_get_occupancy", "Get current occupancy stats", map[string]any{}, []string{}),
		def("pelangi_check_availability", "Get available units", map[string]any{}, []string{}),
		def("pelangi_mark_cleaned", "Mark a unit as cleaned", map[string]any{"unitNumber": s("Unit number")}, []string{"unitNumber"}),
		def("pelangi_bulk_mark_cleaned", "Mark all units as cleaned", map[string]any{}, []string{}),
		def("pelangi_whatsapp_status", "Check WhatsApp connection status", map[string]any{}, []string{}),
		def("pelangi_whatsapp_qrcode", "Get WhatsApp QR code status", map[string]any{}, []string{}),
		def("pelangi_whatsapp_send", "Send a WhatsApp message", map[string]any{"phone": s("Phone number"), "message": s("Message text"), "instance": s("Instance ID (optional)")}, []string{"phone", "message"}),
	}
}

// suppress unused import linter for os
var _ = os.Stderr
