// Package kev checks whether CVE IDs appear in the CISA Known Exploited
// Vulnerabilities (KEV) catalog.
//
// The full catalog is downloaded as a single JSON blob from CISA and cached
// on disk as "kev/catalog.json" with the TTL from config.KEVConfig.CacheTTL.
// On a cache hit the catalog is read from disk; on a miss it is re-downloaded.
//
// Membership lookup is O(1) via an in-memory set built once per Enrich call.
package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/cache"
	"github.com/lakshy-sharma/lyntel/internal/config"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
)

const (
	kevCatalogURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	catalogKey    = "kev/catalog"
)

// kevCatalog is the shape of the CISA KEV JSON file.
type kevCatalog struct {
	Vulnerabilities []struct {
		CVEID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

// Enricher implements enricher.Enricher for the CISA KEV source.
type Enricher struct {
	cfg    config.KEVConfig
	cache  cache.Cache
	client HTTPClient
	logger *zap.Logger
}

// HTTPClient is the interface subset of *http.Client used internally,
// exposed so tests can inject a stub.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// New creates a ready-to-use KEV Enricher.
func New(cfg config.KEVConfig, c cache.Cache, logger *zap.Logger) *Enricher {
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	return &Enricher{
		cfg:    cfg,
		cache:  c,
		client: &http.Client{Timeout: timeout},
		logger: logger,
	}
}

// newWithClient is used by tests to inject a stub HTTP client.
func newWithClient(cfg config.KEVConfig, c cache.Cache, client HTTPClient, logger *zap.Logger) *Enricher {
	return &Enricher{cfg: cfg, cache: c, client: client, logger: logger}
}

func (e *Enricher) Name() string  { return "kev" }
func (e *Enricher) Enabled() bool { return e.cfg.Enabled }

// Enrich annotates each CVE ID with InKEV=true if it appears in the catalog.
func (e *Enricher) Enrich(ctx context.Context, cveIDs []string) (map[string]enricher.EnrichedCVE, error) {
	catalog, err := e.loadCatalog(ctx)
	if err != nil {
		return nil, fmt.Errorf("kev: load catalog: %w", err)
	}

	result := make(map[string]enricher.EnrichedCVE, len(cveIDs))
	for _, id := range cveIDs {
		result[id] = enricher.EnrichedCVE{
			CVEID: id,
			InKEV: catalog[id],
		}
	}
	return result, nil
}

// loadCatalog returns a set of CVE IDs from the KEV catalog.
// It tries the disk cache first; on a miss it downloads and caches.
func (e *Enricher) loadCatalog(ctx context.Context) (map[string]bool, error) {
	var cat kevCatalog
	if err := e.cache.Get(catalogKey, &cat); err == nil {
		return buildSet(cat), nil
	}

	cat, err := e.downloadCatalog(ctx)
	if err != nil {
		return nil, err
	}

	ttl := e.cfg.CacheTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if err := e.cache.Set(catalogKey, cat, ttl); err != nil {
		e.logger.Warn("kev: cache write failed", zap.Error(err))
	}

	return buildSet(cat), nil
}

// downloadCatalog fetches the KEV JSON from CISA.
func (e *Enricher) downloadCatalog(ctx context.Context) (kevCatalog, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, kevCatalogURL, nil)
	if err != nil {
		return kevCatalog{}, err
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return kevCatalog{}, fmt.Errorf("kev download: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return kevCatalog{}, fmt.Errorf("kev download: http %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return kevCatalog{}, fmt.Errorf("kev read body: %w", err)
	}

	var cat kevCatalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return kevCatalog{}, fmt.Errorf("kev decode: %w", err)
	}
	return cat, nil
}

func buildSet(cat kevCatalog) map[string]bool {
	set := make(map[string]bool, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		set[v.CVEID] = true
	}
	return set
}
