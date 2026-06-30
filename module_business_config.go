package main

// Ports GET /api/business-config — unauthenticated, returns business identity
// from env vars with Pelangi Capsule Hostel fallbacks. Matches server/lib/business-config.ts
// (getBusinessConfig) and is mounted directly (not via express Router), so Node
// emits res.json(cfg) — no success envelope — which we mirror with respond.JSON.

import (
	"net/http"
	"os"
	"sync"

	"pms-gateway/internal/respond"
)

// businessConfig mirrors shared/business-config.ts BusinessConfig interface.
type businessConfig struct {
	Name              string `json:"name"`
	ShortName         string `json:"shortName"`
	Tagline           string `json:"tagline"`
	AccommodationType string `json:"accommodationType"`
	Address           string `json:"address"`
	Phone             string `json:"phone"`
	Email             string `json:"email"`
	Website           string `json:"website"`
	ReceiptPrefix     string `json:"receiptPrefix"`
	PrimaryColor      string `json:"primaryColor,omitempty"`
}

var (
	_bizCfg   *businessConfig
	_bizCfgMu sync.Once
)

// loadBusinessConfig is cached — env vars don't change at runtime.
func loadBusinessConfig() businessConfig {
	_bizCfgMu.Do(func() {
		e := func(key, def string) string {
			if v := os.Getenv(key); v != "" {
				return v
			}
			return def
		}
		_bizCfg = &businessConfig{
			Name:              e("BUSINESS_NAME", "Pelangi Capsule Hostel"),
			ShortName:         e("BUSINESS_SHORT_NAME", "Pelangi"),
			Tagline:           e("BUSINESS_TAGLINE", "Your Cozy Home in JB"),
			AccommodationType: e("ACCOMMODATION_TYPE", "capsule"),
			Address:           e("BUSINESS_ADDRESS", "26A, Jalan Perang, Taman Pelangi, 80400 Johor Bahru, Johor, Malaysia"),
			Phone:             e("BUSINESS_PHONE", "+60127088789"),
			Email:             e("BUSINESS_EMAIL", "info@pelangicapsulehostel.com"),
			Website:           e("BUSINESS_WEBSITE", "www.pelangicapsulehostel.com"),
			ReceiptPrefix:     e("RECEIPT_PREFIX", "PEL"),
			PrimaryColor:      e("BUSINESS_PRIMARY_COLOR", "#E11D48"),
		}
	})
	return *_bizCfg
}

func init() {
	registerPorted(func(mux RouteRegistry, fallback http.Handler) {
		mux.HandleFunc("GET /api/business-config", func(w http.ResponseWriter, r *http.Request) {
			respond.JSON(w, http.StatusOK, loadBusinessConfig())
		})
	})
}
