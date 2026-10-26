// Package epss enriches CVE IDs with EPSS scores via the go-epss library.
//
// go-epss downloads the full FIRST.org EPSS CSV dataset on the first
// GetScore call within a process.  For a CLI tool this means every
// cold-start run that has at least one cache miss will trigger a ~1 MB
// compressed download.  Our disk cache layer mitigates this: once all
// seen CVEs are cached, go-epss is never called at all.
//
// The go-epss client is initialised with a long update interval so it
// does not re-download the dataset mid-process.
package epss

import (
	"context"
	"time"

	goepss "github.com/KaanSK/go-epss"
	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/cache"
	"github.com/lakshy-sharma/lyntel/internal/config"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
)

// Scorer is the interface subset of *goepss.Client used internally.
// Exposed so tests can substitute a stub without depending on the real network.
type Scorer interface {
	GetScore(cve string) (*goepss.Score, error)
}

// compile-time proof that *goepss.Client satisfies Scorer.
var _ Scorer = (*goepss.Client)(nil)

// Enricher implements enricher.Enricher for the EPSS source.
type Enricher struct {
	cfg    config.EPSSConfig
	cache  cache.Cache
	scorer Scorer
	logger *zap.Logger
}

// New creates a ready-to-use EPSS Enricher.
// A 25-hour update interval prevents the in-process dataset from being
// re-downloaded mid-scan (CLI runs are far shorter than 25 h).
func New(cfg config.EPSSConfig, c cache.Cache, logger *zap.Logger) *Enricher {
	scorer := goepss.NewClient(goepss.WithUpdateInterval(25 * time.Hour))
	return &Enricher{cfg: cfg, cache: c, scorer: scorer, logger: logger}
}

// newWithScorer is used by tests to inject a stub Scorer.
func newWithScorer(cfg config.EPSSConfig, c cache.Cache, scorer Scorer, logger *zap.Logger) *Enricher {
	return &Enricher{cfg: cfg, cache: c, scorer: scorer, logger: logger}
}

func (e *Enricher) Name() string  { return "epss" }
func (e *Enricher) Enabled() bool { return e.cfg.Enabled }

// Enrich returns EPSS scores for each CVE ID.
// Cache hits skip the Scorer call entirely.
func (e *Enricher) Enrich(ctx context.Context, cveIDs []string) (map[string]enricher.EnrichedCVE, error) {
	result := make(map[string]enricher.EnrichedCVE, len(cveIDs))

	for _, id := range cveIDs {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}

		ecve, err := e.enrichOne(id)
		if err != nil {
			e.logger.Warn("epss: failed to enrich CVE", zap.String("cve", id), zap.Error(err))
			continue
		}
		result[id] = ecve
	}
	return result, nil
}

func (e *Enricher) enrichOne(cveID string) (enricher.EnrichedCVE, error) {
	var cached enricher.EnrichedCVE
	if err := e.cache.Get("epss/"+cveID, &cached); err == nil {
		return cached, nil
	}

	score, err := e.scorer.GetScore(cveID)
	if err != nil {
		// go-epss returns an error when the CVE is not in the EPSS dataset.
		// Treat as no data — not a hard failure.
		return enricher.EnrichedCVE{CVEID: cveID}, nil
	}

	ecve := enricher.EnrichedCVE{
		CVEID: cveID,
		EPSS: &enricher.EPSSData{
			Score:      float64(score.EPSS),
			Percentile: float64(score.Percentile),
		},
	}

	if err := e.cache.Set("epss/"+cveID, ecve, 24*time.Hour); err != nil {
		e.logger.Warn("epss: cache write failed", zap.String("cve", cveID), zap.Error(err))
	}

	return ecve, nil
}
