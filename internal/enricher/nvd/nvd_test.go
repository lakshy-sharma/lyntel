package nvd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/cache"
	"github.com/lakshy-sharma/lyntel/internal/config"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
)

// ── helpers ------------------------------------------------------------------

func newTestEnricher(t *testing.T, serverURL string) (*Enricher, *cache.Disk) {
	t.Helper()
	cfg := config.NVDConfig{
		Enabled:  true,
		MaxRetry: 1,
		Timeout:  5 * time.Second,
	}
	c := cache.NewDisk(t.TempDir(), "v0.1.0")
	e := New(cfg, c, zap.NewNop())
	// Point the HTTP client at the test server.
	e.client = &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{},
	}
	// Override the base URL by monkey-patching the test server URL into the
	// request. We do this by wrapping the client's Transport.
	e.client.Transport = &prefixTransport{prefix: serverURL}
	return e, c
}

// prefixTransport rewrites every request to the given server prefix.
type prefixTransport struct {
	prefix string
}

func (p *prefixTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req2 := req.Clone(req.Context())
	req2.URL.Host = req.URL.Host
	// Replace scheme+host with test server.
	newURL := p.prefix + req.URL.RequestURI()
	parsed, err := req.URL.Parse(newURL)
	if err != nil {
		return nil, err
	}
	req2.URL = parsed
	req2.Host = parsed.Host
	return http.DefaultTransport.RoundTrip(req2)
}

// nvdStubResponse builds a minimal NVD API v2 response for one CVE.
func nvdStubResponse(cveID, description string, baseScore float64, version string) nvdResponse {
	return nvdResponse{
		TotalResults: 1,
		Vulnerabilities: []vulnerability{
			{
				CVE: cveItem{
					ID: cveID,
					Descriptions: []langValue{
						{Lang: "en", Value: description},
					},
					Metrics: nvdMetrics{
						V31: []cvssMetric{
							{CVSSData: cvssData{
								Version:      version,
								BaseScore:    baseScore,
								BaseSeverity: "CRITICAL",
								VectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
							}},
						},
					},
				},
			},
		},
	}
}

// ── tests --------------------------------------------------------------------

func TestEnrich_HappyPath(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(nvdStubResponse("CVE-2023-38408", "OpenSSH vuln", 9.8, "3.1"))
	}))
	defer ts.Close()

	e, _ := newTestEnricher(t, ts.URL)
	result, err := e.Enrich(context.Background(), []string{"CVE-2023-38408"})
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}

	ecve, ok := result["CVE-2023-38408"]
	if !ok {
		t.Fatal("CVE-2023-38408 not in result")
	}
	if ecve.Description != "OpenSSH vuln" {
		t.Errorf("Description=%q", ecve.Description)
	}
	if ecve.CVSS == nil {
		t.Fatal("CVSS is nil")
	}
	if ecve.CVSS.BaseScore != 9.8 {
		t.Errorf("BaseScore=%v, want 9.8", ecve.CVSS.BaseScore)
	}
}

func TestEnrich_CacheHit(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(nvdStubResponse("CVE-2023-38408", "desc", 9.8, "3.1"))
	}))
	defer ts.Close()

	e, _ := newTestEnricher(t, ts.URL)

	// First call — should hit the API.
	e.Enrich(context.Background(), []string{"CVE-2023-38408"}) //nolint:errcheck

	// Second call — should be served from cache.
	e.Enrich(context.Background(), []string{"CVE-2023-38408"}) //nolint:errcheck

	if calls != 1 {
		t.Errorf("expected 1 API call, got %d", calls)
	}
}

func TestEnrich_CVENotFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(nvdResponse{TotalResults: 0})
	}))
	defer ts.Close()

	e, _ := newTestEnricher(t, ts.URL)
	result, err := e.Enrich(context.Background(), []string{"CVE-9999-0000"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ecve := result["CVE-9999-0000"]
	if ecve.CVSS != nil {
		t.Error("expected nil CVSS for unknown CVE")
	}
}

func TestEnrich_HTTP500Skipped(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	e, _ := newTestEnricher(t, ts.URL)
	// Should not return an error; failed CVE is silently skipped.
	result, err := e.Enrich(context.Background(), []string{"CVE-2023-0001"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := result["CVE-2023-0001"]; ok {
		t.Error("expected CVE-2023-0001 to be absent on API error")
	}
}

// ── pickCVSS preference ──────────────────────────────────────────────────────

func TestPickCVSS_PrefersV4(t *testing.T) {
	m := nvdMetrics{
		V40: []cvssMetric{{CVSSData: cvssData{Version: "4.0", BaseScore: 9.3}}},
		V31: []cvssMetric{{CVSSData: cvssData{Version: "3.1", BaseScore: 9.8}}},
	}
	got := pickCVSS(m)
	if got == nil || got.Version != "4.0" {
		t.Errorf("expected v4.0, got %+v", got)
	}
}

func TestPickCVSS_FallsToV31(t *testing.T) {
	m := nvdMetrics{
		V31: []cvssMetric{{CVSSData: cvssData{Version: "3.1", BaseScore: 7.5}}},
		V2:  []cvssMetric{{CVSSData: cvssData{Version: "2.0", BaseScore: 9.0}}},
	}
	got := pickCVSS(m)
	if got == nil || got.Version != "3.1" {
		t.Errorf("expected v3.1, got %+v", got)
	}
}

func TestPickCVSS_EmptyMetrics(t *testing.T) {
	got := pickCVSS(nvdMetrics{})
	if got != nil {
		t.Errorf("expected nil, got %+v", got)
	}
}

// ── Name / Enabled ────────────────────────────────────────────────────────────

func TestNameEnabled(t *testing.T) {
	cfg := config.NVDConfig{Enabled: true}
	e := New(cfg, cache.NewDisk(t.TempDir(), "dev"), zap.NewNop())
	if e.Name() != "nvd" {
		t.Errorf("Name=%q", e.Name())
	}
	if !e.Enabled() {
		t.Error("expected Enabled=true")
	}
}

func TestDisabled(t *testing.T) {
	cfg := config.NVDConfig{Enabled: false}
	e := New(cfg, cache.NewDisk(t.TempDir(), "dev"), zap.NewNop())
	if e.Enabled() {
		t.Error("expected Enabled=false")
	}
}

// compile-time interface check
var _ enricher.Enricher = (*Enricher)(nil)
