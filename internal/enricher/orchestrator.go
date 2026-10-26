package enricher

import (
	"context"
	"sync"

	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/mapper"
)

// ScoredFinding is a MappedFinding with enrichment results attached.
// This is the type the priority scorer and output formatters consume.
type ScoredFinding struct {
	mapper.MappedFinding
	EnrichedCVEs map[string]EnrichedCVE // CVE ID → merged enrichment
}

// Orchestrator runs all enabled enrichers concurrently and merges their
// results. It is the only place that knows about multiple enrichers.
// Individual enrichers know nothing about each other.
type Orchestrator struct {
	enrichers []Enricher
	logger    *zap.Logger
}

// NewOrchestrator creates an Orchestrator from a pre-built slice of enrichers.
// Callers (e.g. scan.go) are responsible for constructing the enrichers so
// that this package does not need to import the sub-packages (which would
// create an import cycle: enricher → epss → enricher).
func NewOrchestrator(enrichers []Enricher, logger *zap.Logger) *Orchestrator {
	return &Orchestrator{enrichers: enrichers, logger: logger}
}

// Enrich runs all registered enrichers against the CVE IDs extracted
// from findings, then attaches merged results to each finding.
func (o *Orchestrator) Enrich(ctx context.Context, findings []mapper.MappedFinding) ([]ScoredFinding, error) {
	// Collect all unique CVE IDs across all findings
	cveSet := make(map[string]struct{})
	for _, f := range findings {
		for _, id := range f.CVEIDs {
			cveSet[id] = struct{}{}
		}
	}
	cveIDs := make([]string, 0, len(cveSet))
	for id := range cveSet {
		cveIDs = append(cveIDs, id)
	}

	// Run each enricher in its own goroutine
	type enrichResult struct {
		name string
		data map[string]EnrichedCVE
		err  error
	}

	results := make(chan enrichResult, len(o.enrichers))
	var wg sync.WaitGroup

	for _, e := range o.enrichers {
		if !e.Enabled() {
			continue
		}
		wg.Add(1)
		go func(enr Enricher) {
			defer wg.Done()
			data, err := enr.Enrich(ctx, cveIDs)
			results <- enrichResult{name: enr.Name(), data: data, err: err}
		}(e)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	// Merge results — each enricher fills different fields
	merged := make(map[string]EnrichedCVE)
	var firstErr error

	for r := range results {
		if r.err != nil {
			o.logger.Warn("enricher failed", zap.String("enricher", r.name), zap.Error(r.err))
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		for cveID, partial := range r.data {
			existing := merged[cveID]
			merged[cveID] = mergeEnrichedCVE(existing, partial)
		}
	}

	// Attach merged CVE data to each finding
	scored := make([]ScoredFinding, 0, len(findings))
	for _, f := range findings {
		sf := ScoredFinding{
			MappedFinding: f,
			EnrichedCVEs:  make(map[string]EnrichedCVE),
		}
		for _, id := range f.CVEIDs {
			if e, ok := merged[id]; ok {
				sf.EnrichedCVEs[id] = e
			}
		}
		scored = append(scored, sf)
	}

	return scored, firstErr
}

// mergeEnrichedCVE merges a partial result into an existing record.
// Fields are only overwritten when the existing value is zero/nil.
func mergeEnrichedCVE(existing, partial EnrichedCVE) EnrichedCVE {
	if existing.CVEID == "" {
		existing.CVEID = partial.CVEID
	}
	if existing.Description == "" {
		existing.Description = partial.Description
	}
	if existing.CVSS == nil && partial.CVSS != nil {
		existing.CVSS = partial.CVSS
	}
	if existing.EPSS == nil && partial.EPSS != nil {
		existing.EPSS = partial.EPSS
	}
	if !existing.InKEV && partial.InKEV {
		existing.InKEV = true
	}
	existing.References = append(existing.References, partial.References...)
	return existing
}
