package kev

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/cache"
	"github.com/lakshy-sharma/lyntel/internal/config"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
)

// ── stub HTTP client ─────────────────────────────────────────────────────────

type stubHTTP struct {
	body       []byte
	statusCode int
	err        error
}

func (s *stubHTTP) Do(req *http.Request) (*http.Response, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &http.Response{
		StatusCode: s.statusCode,
		Body:       io.NopCloser(bytes.NewReader(s.body)),
	}, nil
}

func catalogJSON(cveIDs ...string) []byte {
	type entry struct {
		CVEID string `json:"cveID"`
	}
	type catalog struct {
		Vulnerabilities []entry `json:"vulnerabilities"`
	}
	var entries []entry
	for _, id := range cveIDs {
		entries = append(entries, entry{CVEID: id})
	}
	data, _ := json.Marshal(catalog{Vulnerabilities: entries})
	return data
}

// ── helpers ──────────────────────────────────────────────────────────────────

func newTestEnricher(t *testing.T, client HTTPClient) *Enricher {
	t.Helper()
	cfg := config.KEVConfig{
		Enabled:  true,
		CacheTTL: time.Hour,
		Timeout:  5 * time.Second,
	}
	c := cache.NewDisk(t.TempDir(), "v0.1.0")
	return newWithClient(cfg, c, client, zap.NewNop())
}

// ── tests ────────────────────────────────────────────────────────────────────

func TestEnrich_InKEV(t *testing.T) {
	client := &stubHTTP{
		statusCode: http.StatusOK,
		body:       catalogJSON("CVE-2021-3156", "CVE-2021-44228"),
	}
	e := newTestEnricher(t, client)

	result, err := e.Enrich(context.Background(), []string{"CVE-2021-3156", "CVE-2023-0001"})
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}

	if !result["CVE-2021-3156"].InKEV {
		t.Error("CVE-2021-3156 should be in KEV")
	}
	if result["CVE-2023-0001"].InKEV {
		t.Error("CVE-2023-0001 should NOT be in KEV")
	}
}

func TestEnrich_CatalogCached(t *testing.T) {
	calls := 0
	client := &countingHTTP{
		calls: &calls,
		body:  catalogJSON("CVE-2021-3156"),
	}
	e := newTestEnricher(t, client)

	e.Enrich(context.Background(), []string{"CVE-2021-3156"}) //nolint:errcheck
	e.Enrich(context.Background(), []string{"CVE-2021-3156"}) //nolint:errcheck

	if calls != 1 {
		t.Errorf("expected 1 HTTP call, got %d (catalog should be cached)", calls)
	}
}

type countingHTTP struct {
	calls *int
	body  []byte
}

func (c *countingHTTP) Do(req *http.Request) (*http.Response, error) {
	*c.calls++
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(c.body)),
	}, nil
}

func TestEnrich_HTTPError(t *testing.T) {
	client := &stubHTTP{err: errors.New("network failure")}
	e := newTestEnricher(t, client)

	_, err := e.Enrich(context.Background(), []string{"CVE-2023-0001"})
	if err == nil {
		t.Fatal("expected error on HTTP failure")
	}
}

func TestEnrich_Non200(t *testing.T) {
	client := &stubHTTP{statusCode: http.StatusServiceUnavailable, body: []byte{}}
	e := newTestEnricher(t, client)

	_, err := e.Enrich(context.Background(), []string{"CVE-2023-0001"})
	if err == nil {
		t.Fatal("expected error on non-200 status")
	}
}

func TestEnrich_EmptyCatalog(t *testing.T) {
	client := &stubHTTP{
		statusCode: http.StatusOK,
		body:       catalogJSON(), // no CVEs
	}
	e := newTestEnricher(t, client)

	result, err := e.Enrich(context.Background(), []string{"CVE-2021-3156"})
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if result["CVE-2021-3156"].InKEV {
		t.Error("should not be in KEV with empty catalog")
	}
}

func TestNameEnabled(t *testing.T) {
	e := newTestEnricher(t, &stubHTTP{statusCode: 200, body: catalogJSON()})
	if e.Name() != "kev" {
		t.Errorf("Name=%q", e.Name())
	}
	if !e.Enabled() {
		t.Error("expected Enabled=true")
	}
}

func TestDisabled(t *testing.T) {
	cfg := config.KEVConfig{Enabled: false}
	e := newWithClient(cfg, cache.NewDisk(t.TempDir(), "dev"), &stubHTTP{}, zap.NewNop())
	if e.Enabled() {
		t.Error("expected Enabled=false")
	}
}

// compile-time interface check
var _ enricher.Enricher = (*Enricher)(nil)
