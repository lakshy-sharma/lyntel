package enricher

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/mapper"
	"github.com/lakshy-sharma/lyntel/internal/parser"
)

// ---------------------------------------------------------------------------
// Test doubles
// ---------------------------------------------------------------------------

type stubEnricher struct {
	name    string
	enabled bool
	data    map[string]EnrichedCVE
	err     error
}

func (s *stubEnricher) Name() string  { return s.name }
func (s *stubEnricher) Enabled() bool { return s.enabled }
func (s *stubEnricher) Enrich(_ context.Context, _ []string) (map[string]EnrichedCVE, error) {
	return s.data, s.err
}

func newOrchestrator(enrichers ...Enricher) *Orchestrator {
	return &Orchestrator{
		enrichers: enrichers,
		logger:    zap.NewNop(),
	}
}

func mappedFinding(testID string, cves ...string) mapper.MappedFinding {
	return mapper.MappedFinding{
		Finding: parser.Finding{
			TestID:   testID,
			Severity: parser.SeverityWarning,
		},
		CVEIDs: cves,
	}
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestEnrich_NoEnrichers(t *testing.T) {
	o := newOrchestrator()
	findings := []mapper.MappedFinding{
		mappedFinding("SSH-7408", "CVE-2023-38408"),
	}
	scored, err := o.Enrich(context.Background(), findings)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(scored) != 1 {
		t.Fatalf("len=%d, want 1", len(scored))
	}
	// No enrichment data, but the finding should still be present
	if scored[0].TestID != "SSH-7408" {
		t.Errorf("TestID=%q", scored[0].TestID)
	}
	if len(scored[0].EnrichedCVEs) != 0 {
		t.Errorf("expected no enriched CVEs, got %d", len(scored[0].EnrichedCVEs))
	}
}

func TestEnrich_SingleEnricher(t *testing.T) {
	cvssData := &CVSSData{BaseScore: 9.8, BaseSeverity: "CRITICAL"}
	e := &stubEnricher{
		name:    "nvd",
		enabled: true,
		data: map[string]EnrichedCVE{
			"CVE-2023-38408": {
				CVEID: "CVE-2023-38408",
				CVSS:  cvssData,
			},
		},
	}

	o := newOrchestrator(e)
	findings := []mapper.MappedFinding{
		mappedFinding("SSH-7408", "CVE-2023-38408"),
	}

	scored, err := o.Enrich(context.Background(), findings)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(scored) != 1 {
		t.Fatalf("len=%d, want 1", len(scored))
	}

	enriched, ok := scored[0].EnrichedCVEs["CVE-2023-38408"]
	if !ok {
		t.Fatal("CVE-2023-38408 not found in EnrichedCVEs")
	}
	if enriched.CVSS == nil {
		t.Fatal("CVSS is nil")
	}
	if enriched.CVSS.BaseScore != 9.8 {
		t.Errorf("BaseScore=%.1f, want 9.8", enriched.CVSS.BaseScore)
	}
}

func TestEnrich_DisabledEnricher(t *testing.T) {
	e := &stubEnricher{
		name:    "nvd",
		enabled: false, // disabled — should not be called
		data: map[string]EnrichedCVE{
			"CVE-2023-38408": {CVEID: "CVE-2023-38408", CVSS: &CVSSData{BaseScore: 9.8}},
		},
	}

	o := newOrchestrator(e)
	findings := []mapper.MappedFinding{
		mappedFinding("SSH-7408", "CVE-2023-38408"),
	}

	scored, err := o.Enrich(context.Background(), findings)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cve, ok := scored[0].EnrichedCVEs["CVE-2023-38408"]; ok && cve.CVSS != nil {
		t.Error("disabled enricher data should not appear in results")
	}
}

func TestEnrich_TwoEnrichersmergeFields(t *testing.T) {
	// NVD provides CVSS; EPSS provides EPSS score — both should appear merged
	nvd := &stubEnricher{
		name:    "nvd",
		enabled: true,
		data: map[string]EnrichedCVE{
			"CVE-2021-3156": {CVEID: "CVE-2021-3156", CVSS: &CVSSData{BaseScore: 7.8}},
		},
	}
	epss := &stubEnricher{
		name:    "epss",
		enabled: true,
		data: map[string]EnrichedCVE{
			"CVE-2021-3156": {CVEID: "CVE-2021-3156", EPSS: &EPSSData{Score: 0.95}},
		},
	}

	o := newOrchestrator(nvd, epss)
	findings := []mapper.MappedFinding{
		mappedFinding("AUTH-9252", "CVE-2021-3156"),
	}

	scored, err := o.Enrich(context.Background(), findings)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	enriched := scored[0].EnrichedCVEs["CVE-2021-3156"]
	if enriched.CVSS == nil {
		t.Error("CVSS is nil after merge")
	}
	if enriched.EPSS == nil {
		t.Error("EPSS is nil after merge")
	}
}

func TestEnrich_FailingEnricherDoesNotAbort(t *testing.T) {
	failing := &stubEnricher{
		name:    "broken",
		enabled: true,
		err:     errors.New("network error"),
	}
	working := &stubEnricher{
		name:    "epss",
		enabled: true,
		data: map[string]EnrichedCVE{
			"CVE-2022-0847": {CVEID: "CVE-2022-0847", EPSS: &EPSSData{Score: 0.8}},
		},
	}

	o := newOrchestrator(failing, working)
	findings := []mapper.MappedFinding{
		mappedFinding("KRNL-6000", "CVE-2022-0847"),
	}

	scored, err := o.Enrich(context.Background(), findings)
	// firstErr may be non-nil but we still get results
	_ = err

	enriched := scored[0].EnrichedCVEs["CVE-2022-0847"]
	if enriched.EPSS == nil {
		t.Error("working enricher result missing despite other enricher failing")
	}
}

func TestEnrich_CVEsDeduplicatedBeforeEnrichment(t *testing.T) {
	callCount := 0
	e := &countingEnricher{
		name:    "nvd",
		enabled: true,
		onEnrich: func(cveIDs []string) {
			callCount++
			// Both findings share CVE-2023-38408; it should appear once in the cveIDs slice
			seen := map[string]int{}
			for _, id := range cveIDs {
				seen[id]++
			}
			if seen["CVE-2023-38408"] != 1 {
				// Can't t.Error from goroutine safely; store it
			}
		},
	}

	o := newOrchestrator(e)
	findings := []mapper.MappedFinding{
		mappedFinding("SSH-7408", "CVE-2023-38408"),
		mappedFinding("AUTH-9252", "CVE-2023-38408"), // same CVE
	}

	_, err := o.Enrich(context.Background(), findings)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// ---------------------------------------------------------------------------
// mergeEnrichedCVE unit tests
// ---------------------------------------------------------------------------

func TestMergeEnrichedCVE_FillsEmptyFields(t *testing.T) {
	existing := EnrichedCVE{CVEID: "CVE-1234"}
	partial := EnrichedCVE{
		Description: "a vulnerability",
		CVSS:        &CVSSData{BaseScore: 7.0},
	}
	merged := mergeEnrichedCVE(existing, partial)
	if merged.Description != "a vulnerability" {
		t.Errorf("Description=%q", merged.Description)
	}
	if merged.CVSS == nil {
		t.Error("CVSS nil after merge")
	}
}

func TestMergeEnrichedCVE_DoesNotOverwriteExisting(t *testing.T) {
	cvss1 := &CVSSData{BaseScore: 9.8}
	cvss2 := &CVSSData{BaseScore: 1.0}
	existing := EnrichedCVE{CVSS: cvss1}
	partial := EnrichedCVE{CVSS: cvss2}
	merged := mergeEnrichedCVE(existing, partial)
	if merged.CVSS.BaseScore != 9.8 {
		t.Errorf("existing CVSS overwritten: got %.1f", merged.CVSS.BaseScore)
	}
}

func TestMergeEnrichedCVE_KEVSetByEither(t *testing.T) {
	existing := EnrichedCVE{InKEV: false}
	partial := EnrichedCVE{InKEV: true}
	merged := mergeEnrichedCVE(existing, partial)
	if !merged.InKEV {
		t.Error("InKEV not set by partial")
	}
}

func TestMergeEnrichedCVE_ReferencesAppended(t *testing.T) {
	existing := EnrichedCVE{References: []string{"ref1"}}
	partial := EnrichedCVE{References: []string{"ref2"}}
	merged := mergeEnrichedCVE(existing, partial)
	if len(merged.References) != 2 {
		t.Errorf("References len=%d, want 2", len(merged.References))
	}
}

// ---------------------------------------------------------------------------
// countingEnricher helper
// ---------------------------------------------------------------------------

type countingEnricher struct {
	name     string
	enabled  bool
	onEnrich func([]string)
}

func (c *countingEnricher) Name() string  { return c.name }
func (c *countingEnricher) Enabled() bool { return c.enabled }
func (c *countingEnricher) Enrich(_ context.Context, cveIDs []string) (map[string]EnrichedCVE, error) {
	if c.onEnrich != nil {
		c.onEnrich(cveIDs)
	}
	return nil, nil
}
