package main

// module_rainbow_notify.go — fire-and-forget Rainbow AI HTTP client.
//
// Mirrors server/lib/rainbow.ts notifyRainbow() — posts events to the Rainbow
// AI service (RAINBOW_URL env var) asynchronously so callers are never blocked.

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"
)

// rainbowNotify sends a fire-and-forget POST to Rainbow AI.
// It never blocks; errors are logged but not returned.
// path example: "/api/events/guest-checkin"
func rainbowNotify(path string, payload any) {
	url := os.Getenv("RAINBOW_URL")
	if url == "" {
		return
	}
	go func() {
		b, err := json.Marshal(payload)
		if err != nil {
			log.Printf("[rainbow] marshal error: %v", err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+path, bytes.NewReader(b))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			log.Printf("[rainbow] POST %s error: %v", path, err)
			return
		}
		_ = resp.Body.Close()
	}()
}

// rainbowGet sends a fire-and-forget GET to Rainbow AI.
func rainbowGet(path string) {
	url := os.Getenv("RAINBOW_URL")
	if url == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+path, nil)
		if err != nil {
			return
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return
		}
		_ = resp.Body.Close()
	}()
}
