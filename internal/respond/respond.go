// Package respond mirrors server/lib/apiResponse.ts so ported Go endpoints emit
// the identical JSON envelope: { success, message?, data?, error? }.
//
// It reproduces Node's res.json / JSON.stringify output byte-for-byte: compact,
// HTML left unescaped, keys in declaration order, and NO trailing newline — so a
// ported endpoint can be verified against Node with a plain byte diff.
package respond

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
)

// errorBody mirrors sendError: { success:false, error, details? }.
type errorBody struct {
	Success bool   `json:"success"`
	Error   string `json:"error"`
	Details any    `json:"details,omitempty"`
}

// successBody mirrors sendSuccess: { success:true, message?, data? }.
type successBody struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
	Data    any    `json:"data,omitempty"`
}

// Error sends { success:false, error:message } (mirrors sendError).
func Error(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorBody{Success: false, Error: message})
}

// ErrorDetails sends { success:false, error:message, details } (sendError w/ details).
func ErrorDetails(w http.ResponseWriter, status int, message string, details any) {
	writeJSON(w, status, errorBody{Success: false, Error: message, Details: details})
}

// Success sends { success:true, message?, data? } (mirrors sendSuccess). Pass
// message=="" to omit it (Node omits undefined); pass data==nil to omit data.
func Success(w http.ResponseWriter, data any, message string) {
	writeJSON(w, http.StatusOK, successBody{Success: true, Message: message, Data: data})
}

// Created sends { success:true, data? } with HTTP 201 Created (for resource creation).
func Created(w http.ResponseWriter, data any) {
	writeJSON(w, http.StatusCreated, successBody{Success: true, Data: data})
}

// JSON sends an arbitrary value (for endpoints that return a raw shape, not the
// envelope). Pass a struct (not a map) to control key order for byte parity.
func JSON(w http.ResponseWriter, status int, v any) {
	writeJSON(w, status, v)
}

// writeJSON emits JSON identical to Node's res.json: compact, HTML unescaped,
// struct field order preserved, and no trailing newline. Content-Length is set
// explicitly so the response is not chunked.
func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"success":false,"error":"Internal Server Error"}`))
		return
	}
	b := bytes.TrimRight(buf.Bytes(), "\n")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
