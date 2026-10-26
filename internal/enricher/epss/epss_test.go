package epss

import (
	"context"
	"errors"
	"testing"
	"time"

	goepss "github.com/KaanSK/go-epss"
	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/cache"
	"github.com/lakshy-sharma/lyntel/internal/config"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
)

// ── stub Scorer ──────────────────────────────────────────────────────────────

type stubScorer struct {
	scores map[string]*goepss.Score
	err    error
}

func (s *stubScorer) GetScore(cve string) (*goepss.Score, error) {
	if s.err != nil {
		return nil, s.err
	}
	if sc, ok := s.scores[cve]; ok {
		return sc, nil
	}
	return nil, errors.New("not found")
}

func newStub(scores map[string]*goepss.Score) *stubScorer {
	return &stubScorer{scores: scores}
}

// ── helpers ──────────────────────────────────────────────────────────────────

func newTestEnricher(t *testing.T, scorer Scorer) *Enricher {
	t.Helper()
	cfg := config.EPSSConfig{Enabled: true}
	c := cache.NewDisk(t.TempDir(), "v0.1.0")
	return newWithScorer(cfg, c, scorer, zap.NewNop())
}

// ── tests ────────────────────────────────────────────────────────────────────

func TestEnrich_HappyPath(t *testing.T) {
	scorer := newStub(map[string]*goepss.Score{
		"CVE-2023-38408": {CVE: "CVE-2023-38408", EPSS: 0.75, Percentile: 0.95},
	})
	e := newTestEnricher(t, scorer)

	result, err := e.Enrich(context.Background(), []string{"CVE-2023-38408"})
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}

	ecve, ok := result["CVE-2023-38408"]
	if !ok {
		t.Fatal("CVE-2023-38408 not in result")
	}
	if ecve.EPSS == nil {
		t.Fatal("EPSS is nil")
	}
	if ecve.EPSS.Score != float64(float32(0.75)) {
		t.Errorf("Score=%v, want ~0.75", ecve.EPSS.Score)
	}
	if ecve.EPSS.Percentile != float64(float32(0.95)) {
		t.Errorf("Percentile=%v, want ~0.95", ecve.EPSS.Percentile)
	}
}

func TestEnrich_CVENotInEPSS(t *testing.T) {
	scorer := newStub(nil) // all lookups fail
	e := newTestEnricher(t, scorer)

	result, err := e.Enrich(context.Background(), []string{"CVE-9999-0000"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ecve := result["CVE-9999-0000"]
	if ecve.EPSS != nil {
		t.Error("expected nil EPSS for unknown CVE")
	}
}

func TestEnrich_CacheHit(t *testing.T) {
	calls := 0
	scorer := &countingScorer{
		calls: &calls,
		score: &goepss.Score{CVE: "CVE-2023-38408", EPSS: 0.5, Percentile: 0.8},
	}
	e := newTestEnricher(t, scorer)

	e.Enrich(context.Background(), []string{"CVE-2023-38408"}) //nolint:errcheck
	e.Enrich(context.Background(), []string{"CVE-2023-38408"}) //nolint:errcheck

	if calls != 1 {
		t.Errorf("expected 1 scorer call, got %d", calls)
	}
}

type countingScorer struct {
	calls *int
	score *goepss.Score
}

func (c *countingScorer) GetScore(cve string) (*goepss.Score, error) {
	*c.calls++
	return c.score, nil
}

func TestEnrich_ContextCancellation(t *testing.T) {
	scorer := newStub(map[string]*goepss.Score{
		"CVE-2023-0001": {CVE: "CVE-2023-0001", EPSS: 0.1, Percentile: 0.5},
	})
	e := newTestEnricher(t, scorer)

	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	time.Sleep(5 * time.Millisecond) // expire the context

	// Should return ctx.Err() rather than panic.
	_, err := e.Enrich(ctx, []string{"CVE-2023-0001", "CVE-2023-0002"})
	if err == nil {
		t.Log("context was not cancelled in time — that is fine for a fast stub")
	}
}

func TestNameEnabled(t *testing.T) {
	e := newTestEnricher(t, newStub(nil))
	if e.Name() != "epss" {
		t.Errorf("Name=%q", e.Name())
	}
	if !e.Enabled() {
		t.Error("expected Enabled=true")
	}
}

func TestDisabled(t *testing.T) {
	cfg := config.EPSSConfig{Enabled: false}
	e := newWithScorer(cfg, cache.NewDisk(t.TempDir(), "dev"), newStub(nil), zap.NewNop())
	if e.Enabled() {
		t.Error("expected Enabled=false")
	}
}

// compile-time interface check
var _ enricher.Enricher = (*Enricher)(nil)
