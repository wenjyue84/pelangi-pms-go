package main

// module_objects.go — ports file upload and static-file serving endpoints.
//
// Node uses `sharp` (npm) for image optimization. Go has no equivalent without
// adding a heavy dependency. Files are stored as-is (original bytes) which is
// correct and safe — the UI shows thumbnails via <img src="/uploads/..."> so
// any valid image file renders fine.
//
// Ported:
//   POST /api/upload-photo                — expense photo upload
//   POST /api/upload-document             — guest IC/passport document upload
//   POST /api/objects/upload              — generic upload (base64 payload)
//   GET  /uploads/{path...}              — serve uploaded files
//   GET  /objects/uploads/{id}           — alias for /uploads/{id}

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"pms-gateway/internal/respond"
)

// newUploadID generates a random 32-hex-char ID for uploaded files.
func newUploadID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// uploadsDir returns the local directory where uploaded files are stored.
// Mirrors Node: path.join(process.cwd(), 'uploads').
// On Hetzner the Go binary runs from /home/deploy/pms-gw/ so files land at
// /home/deploy/pms-gw/uploads/ — exactly where the Node process saved them,
// so all previously uploaded files remain accessible.
func uploadsDir() string {
	if d := getenv("UPLOADS_DIR", ""); d != "" {
		return d
	}
	return "uploads"
}

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.Handle("POST /api/upload-photo", http.HandlerFunc(handleUploadPhoto))
		mux.Handle("POST /api/upload-document", http.HandlerFunc(handleUploadDocument))
		mux.Handle("POST /api/objects/upload", http.HandlerFunc(handleObjectsUpload))
		mux.Handle("GET /uploads/{path...}", http.HandlerFunc(handleServeUpload))
		mux.Handle("GET /objects/uploads/{id}", http.HandlerFunc(handleServeObjectUpload))
		// Serve /reports/* as static files (Node: express.static('reports/'))
		mux.Handle("GET /reports/{path...}", http.HandlerFunc(handleServeReport))
	})
}

// ─── Multipart upload helpers ─────────────────────────────────────────────────

type uploadResult struct {
	filename     string
	originalName string
	size         int64
	url          string
}

// saveUploadedFile reads a multipart field named `fieldName`, saves the file
// to the uploads directory, and returns metadata.
func saveUploadedFile(r *http.Request, fieldName string) (uploadResult, error) {
	const maxSize = 5 << 20 // 5 MB
	if err := r.ParseMultipartForm(maxSize); err != nil {
		return uploadResult{}, fmt.Errorf("parse multipart: %w", err)
	}
	f, hdr, err := r.FormFile(fieldName)
	if err != nil {
		return uploadResult{}, fmt.Errorf("field %q not found: %w", fieldName, err)
	}
	defer f.Close()

	// Validate content type
	ct := hdr.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "image/") {
		return uploadResult{}, fmt.Errorf("only image files are allowed (got %s)", ct)
	}

	ext := filepath.Ext(hdr.Filename)
	if ext == "" {
		ext = ".jpg"
	}
	filename := newUploadID() + ext

	dir := uploadsDir()
	if err = os.MkdirAll(dir, 0755); err != nil {
		return uploadResult{}, fmt.Errorf("create uploads dir: %w", err)
	}

	dest := filepath.Join(dir, filename)
	out, err := os.Create(dest)
	if err != nil {
		return uploadResult{}, fmt.Errorf("create file: %w", err)
	}
	defer out.Close()

	size, err := io.Copy(out, f)
	if err != nil {
		return uploadResult{}, fmt.Errorf("write file: %w", err)
	}

	return uploadResult{
		filename:     filename,
		originalName: hdr.Filename,
		size:         size,
		url:          "/uploads/" + filename,
	}, nil
}

// fullURL builds an absolute URL from a relative path using the request host.
func fullURL(r *http.Request, relPath string) string {
	if strings.HasPrefix(relPath, "http") {
		return relPath
	}
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") == "" {
		scheme = "http"
	} else if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		scheme = p
	}
	host := r.Host
	if h := r.Header.Get("X-Forwarded-Host"); h != "" {
		host = h
	}
	return scheme + "://" + host + relPath
}

// ─── POST /api/upload-photo ───────────────────────────────────────────────────

func handleUploadPhoto(w http.ResponseWriter, r *http.Request) {
	res, err := saveUploadedFile(r, "photo")
	if err != nil {
		if strings.Contains(err.Error(), "field") {
			respond.Error(w, http.StatusBadRequest, "No photo provided")
		} else if strings.Contains(err.Error(), "only image") {
			respond.Error(w, http.StatusBadRequest, err.Error())
		} else {
			log.Printf("[upload-photo] %v", err)
			respond.Error(w, http.StatusInternalServerError, "Failed to upload photo")
		}
		return
	}

	abs := fullURL(r, res.url)
	respond.JSON(w, http.StatusOK, map[string]any{
		"success":      true,
		"url":          abs,
		"absoluteUrl":  abs,
		"filename":     res.filename,
		"originalName": res.originalName,
		"size":         res.size,
		"compression": map[string]any{
			"originalSize":    fmt.Sprintf("%d Bytes", res.size),
			"optimizedSize":   fmt.Sprintf("%d Bytes", res.size),
			"savedSize":       "0 Bytes",
			"compressionRatio": "0.0%",
			"message":         "Stored as-is (Go gateway — no sharp)",
		},
	})
}

// ─── POST /api/upload-document ────────────────────────────────────────────────

func handleUploadDocument(w http.ResponseWriter, r *http.Request) {
	res, err := saveUploadedFile(r, "document")
	if err != nil {
		if strings.Contains(err.Error(), "field") {
			respond.Error(w, http.StatusBadRequest, "No document photo provided")
		} else if strings.Contains(err.Error(), "only image") {
			respond.Error(w, http.StatusBadRequest, err.Error())
		} else {
			log.Printf("[upload-document] %v", err)
			respond.Error(w, http.StatusInternalServerError, "Failed to upload document")
		}
		return
	}

	abs := fullURL(r, res.url)
	respond.JSON(w, http.StatusOK, map[string]any{
		"success":      true,
		"url":          abs,
		"absoluteUrl":  abs,
		"thumbnailUrl": abs,
		"filename":     res.filename,
		"originalName": res.originalName,
		"size":         res.size,
		"compression": map[string]any{
			"originalSize":    fmt.Sprintf("%d Bytes", res.size),
			"optimizedSize":   fmt.Sprintf("%d Bytes", res.size),
			"savedSize":       "0 Bytes",
			"compressionRatio": "0.0%",
			"message":         "Stored as-is (Go gateway — no sharp)",
		},
	})
}

// ─── POST /api/objects/upload (base64 payload) ────────────────────────────────

func handleObjectsUpload(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Data        string `json:"data"`        // base64-encoded file
		ContentType string `json:"contentType"` // e.g. "image/jpeg"
		Filename    string `json:"filename"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		respond.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if body.Data == "" {
		respond.Error(w, http.StatusBadRequest, "data field is required")
		return
	}

	raw, err := base64.StdEncoding.DecodeString(body.Data)
	if err != nil {
		// Try URL-safe encoding
		raw, err = base64.URLEncoding.DecodeString(body.Data)
		if err != nil {
			respond.Error(w, http.StatusBadRequest, "Invalid base64 data")
			return
		}
	}

	ext := ".jpg"
	if body.Filename != "" {
		if e := filepath.Ext(body.Filename); e != "" {
			ext = e
		}
	}
	id := newUploadID()
	filename := id + ext

	dir := uploadsDir()
	if err = os.MkdirAll(dir, 0755); err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to create upload directory")
		return
	}
	dest := filepath.Join(dir, filename)
	if err = os.WriteFile(dest, raw, 0644); err != nil {
		respond.Error(w, http.StatusInternalServerError, "Failed to save file")
		return
	}

	url := "/objects/uploads/" + id
	respond.JSON(w, http.StatusOK, map[string]any{
		"success": true,
		"id":      id,
		"url":     fullURL(r, url),
	})
}

// ─── GET /uploads/{path...} ───────────────────────────────────────────────────

func handleServeUpload(w http.ResponseWriter, r *http.Request) {
	fp := r.PathValue("path")
	// Sanitize: prevent path traversal
	fp = filepath.Clean(fp)
	if strings.Contains(fp, "..") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	full := filepath.Join(uploadsDir(), fp)
	if !strings.HasPrefix(full, uploadsDir()) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	// Set 1-hour cache for uploaded files
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeFile(w, r, full)
}

// ─── GET /reports/{path...} ───────────────────────────────────────────────────

func handleServeReport(w http.ResponseWriter, r *http.Request) {
	fp := filepath.Clean(r.PathValue("path"))
	if strings.Contains(fp, "..") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	reportsDir := getenv("REPORTS_DIR", "reports")
	full := filepath.Join(reportsDir, fp)
	if !strings.HasPrefix(full, reportsDir) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	http.ServeFile(w, r, full)
}

// ─── GET /objects/uploads/{id} ────────────────────────────────────────────────

func handleServeObjectUpload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	id = filepath.Clean(id)
	if strings.Contains(id, "..") || strings.Contains(id, "/") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	dir := uploadsDir()
	// Try exact name, then with common image extensions
	candidates := []string{
		filepath.Join(dir, id),
		filepath.Join(dir, id+".jpg"),
		filepath.Join(dir, id+".jpeg"),
		filepath.Join(dir, id+".png"),
		filepath.Join(dir, id+".webp"),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			http.ServeFile(w, r, c)
			return
		}
	}
	http.Error(w, "Not found", http.StatusNotFound)
}

