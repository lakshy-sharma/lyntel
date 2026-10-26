// Package nvd fetches CVE data from the NVD REST API v2.
//
// Rate limits (respected at all times):
//   - Without API key: 5 requests per 30 seconds
//   - With API key:   50 requests per 30 seconds
//
// The token-bucket limiter is initialised at construction and shared across
// all Enrich calls on a single Enricher instance.
//
// API key lookup order:
//  1. config.NVDConfig.APIKey   (viper: LYNTEL_SOURCES_NVD_API_KEY)
//  2. $NVD_API_KEY environment variable
package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/cache"
	"github.com/lakshy-sharma/lyntel/internal/config"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
	"github.com/lakshy-sharma/lyntel/internal/ratelimit"
)

const (
	nvdAPIBase = "https://services.nvd.nist.gov/rest/json/cves/2.0"

	// rate-limit windows per NVD documentation
	anonRequests = 5
	anonWindow   = 30 * time.Second
	keyRequests  = 50
	keyWindow    = 30 * time.Second
)

// Enricher implements enricher.Enricher for the NVD source.
type Enricher struct {
	cfg     config.NVDConfig
	cache   cache.Cache
	limiter *ratelimit.Limiter
	client  *http.Client
	logger  *zap.Logger
	apiKey  string
}

// New creates a ready-to-use NVD Enricher.
// If cfg.APIKey is empty it falls back to the NVD_API_KEY environment variable.
func New(cfg config.NVDConfig, c cache.Cache, logger *zap.Logger) *Enricher {
	apiKey := cfg.APIKey
	if apiKey == "" {
		apiKey = os.Getenv("NVD_API_KEY")
	}

	var lim *ratelimit.Limiter
	if apiKey != "" {
		lim = ratelimit.New(keyRequests, keyWindow)
	} else {
		lim = ratelimit.New(anonRequests, anonWindow)
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	return &Enricher{
		cfg:     cfg,
		cache:   c,
		limiter: lim,
		client:  &http.Client{Timeout: timeout},
		logger:  logger,
		apiKey:  apiKey,
	}
}

func (e *Enricher) Name() string    { return "nvd" }
func (e *Enricher) Enabled() bool   { return e.cfg.Enabled }

// Enrich fetches CVSS and description data for each CVE ID.
// Cache hits are served without a network call. On a full cache miss the NVD
// API is called; partial failures are logged and the successful entries are
// returned.
func (e *Enricher) Enrich(ctx context.Context, cveIDs []string) (map[string]enricher.EnrichedCVE, error) {
	result := make(map[string]enricher.EnrichedCVE, len(cveIDs))

	for _, id := range cveIDs {
		ecve, err := e.enrichOne(ctx, id)
		if err != nil {
			e.logger.Warn("nvd: failed to enrich CVE", zap.String("cve", id), zap.Error(err))
			continue
		}
		result[id] = ecve
	}
	return result, nil
}

func (e *Enricher) enrichOne(ctx context.Context, cveID string) (enricher.EnrichedCVE, error) {
	var cached enricher.EnrichedCVE
	if err := e.cache.Get("nvd/"+cveID, &cached); err == nil {
		return cached, nil
	}

	ecve, err := e.fetchFromAPI(ctx, cveID)
	if err != nil {
		return enricher.EnrichedCVE{}, err
	}

	_ = e.cache.Set("nvd/"+cveID, ecve, 24*time.Hour)

	return ecve, nil
}

// fetchFromAPI calls the NVD REST API v2 with retry on HTTP 429.
func (e *Enricher) fetchFromAPI(ctx context.Context, cveID string) (enricher.EnrichedCVE, error) {
	apiURL := nvdAPIBase + "?cveId=" + url.QueryEscape(cveID)

	maxRetry := e.cfg.MaxRetry
	if maxRetry <= 0 {
		maxRetry = 3
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetry; attempt++ {
		// Honour the rate limit before every attempt.
		if err := e.limiter.Wait(ctx); err != nil {
			return enricher.EnrichedCVE{}, fmt.Errorf("nvd rate limiter: %w", err)
		}

		ecve, retry, err := e.doRequest(ctx, apiURL, cveID, attempt)
		if !retry {
			return ecve, err
		}
		lastErr = err
	}

	return enricher.EnrichedCVE{}, fmt.Errorf("nvd: all retries exhausted: %w", lastErr)
}

// doRequest performs one HTTP attempt. Returns (result, retry=false) on
// success or permanent failure; (empty, retry=true) when a transient error
// warrants another attempt.
func (e *Enricher) doRequest(ctx context.Context, apiURL, cveID string, attempt int) (enricher.EnrichedCVE, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return enricher.EnrichedCVE{}, false, err
	}
	if e.apiKey != "" {
		req.Header.Set("apiKey", e.apiKey)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return enricher.EnrichedCVE{}, true, err // transient network error
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		wait := retryAfter(resp)
		e.logger.Warn("nvd: rate limited, backing off",
			zap.Duration("wait", wait),
			zap.Int("attempt", attempt),
		)
		select {
		case <-ctx.Done():
			return enricher.EnrichedCVE{}, false, ctx.Err()
		case <-time.After(wait):
		}
		return enricher.EnrichedCVE{}, true, fmt.Errorf("http 429")
	}
	if resp.StatusCode != http.StatusOK {
		return enricher.EnrichedCVE{}, true, fmt.Errorf("nvd http %d", resp.StatusCode)
	}

	var nvdResp nvdResponse
	if err := json.NewDecoder(resp.Body).Decode(&nvdResp); err != nil {
		return enricher.EnrichedCVE{}, false, fmt.Errorf("nvd decode: %w", err)
	}
	if nvdResp.TotalResults == 0 || len(nvdResp.Vulnerabilities) == 0 {
		// CVE not in NVD — return empty, not an error.
		return enricher.EnrichedCVE{CVEID: cveID}, false, nil
	}
	return toEnrichedCVE(nvdResp.Vulnerabilities[0].CVE), false, nil
}

// retryAfter reads the Retry-After header (integer seconds) or returns 30s.
func retryAfter(resp *http.Response) time.Duration {
	if h := resp.Header.Get("Retry-After"); h != "" {
		if secs, err := strconv.Atoi(h); err == nil {
			return time.Duration(secs) * time.Second
		}
	}
	return 30 * time.Second
}

// ── NVD response types ────────────────────────────────────────────────────────

type nvdResponse struct {
	TotalResults    int             `json:"totalResults"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
}

type vulnerability struct {
	CVE cveItem `json:"cve"`
}

type cveItem struct {
	ID           string       `json:"id"`
	Descriptions []langValue  `json:"descriptions"`
	Metrics      nvdMetrics   `json:"metrics"`
	References   []nvdRef     `json:"references"`
}

type langValue struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetrics struct {
	V40 []cvssMetric `json:"cvssMetricV40"`
	V31 []cvssMetric `json:"cvssMetricV31"`
	V30 []cvssMetric `json:"cvssMetricV30"`
	V2  []cvssMetric `json:"cvssMetricV2"`
}

type cvssMetric struct {
	CVSSData cvssData `json:"cvssData"`
}

type cvssData struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

type nvdRef struct {
	URL string `json:"url"`
}

// ── conversion ───────────────────────────────────────────────────────────────

// toEnrichedCVE maps an NVD cveItem to our internal type.
// CVSS preference: v4 > v3.1 > v3.0 > v2.
func toEnrichedCVE(item cveItem) enricher.EnrichedCVE {
	ecve := enricher.EnrichedCVE{CVEID: item.ID}

	for _, d := range item.Descriptions {
		if d.Lang == "en" {
			ecve.Description = d.Value
			break
		}
	}

	ecve.CVSS = pickCVSS(item.Metrics)

	for _, r := range item.References {
		if r.URL != "" {
			ecve.References = append(ecve.References, r.URL)
		}
	}

	return ecve
}

// pickCVSS returns the highest-preference CVSS entry, or nil.
func pickCVSS(m nvdMetrics) *enricher.CVSSData {
	if d := firstCVSS(m.V40); d != nil {
		return d
	}
	if d := firstCVSS(m.V31); d != nil {
		return d
	}
	if d := firstCVSS(m.V30); d != nil {
		return d
	}
	return firstCVSS(m.V2)
}

func firstCVSS(metrics []cvssMetric) *enricher.CVSSData {
	if len(metrics) == 0 {
		return nil
	}
	d := metrics[0].CVSSData
	return &enricher.CVSSData{
		Version:      d.Version,
		BaseSeverity: d.BaseSeverity,
		VectorString: d.VectorString,
		BaseScore:    d.BaseScore,
	}
}
