package enricher

import (
	"context"
)

// CVSSData holds CVSS scoring information for a CVE.
type CVSSData struct {
	Version      string // "3.1", "3.0", "2.0"
	BaseScore    float64
	BaseSeverity string // CRITICAL | HIGH | MEDIUM | LOW | NONE
	VectorString string
}

// EPSSData holds EPSS scoring for a CVE.
type EPSSData struct {
	Score      float64 // 0.0–1.0 probability of exploitation in next 30 days
	Percentile float64 // 0.0–1.0 relative to all CVEs
}

// EnrichedCVE is the merged output of all enrichers for one CVE ID.
// Fields are nil/zero when the relevant enricher was disabled or failed.
type EnrichedCVE struct {
	CVEID       string
	Description string
	CVSS        *CVSSData
	EPSS        *EPSSData
	InKEV       bool
	References  []string
}

// Enricher is the extension point for adding new data sources.
// Each source (NVD, EPSS, KEV, future sources) implements this interface.
type Enricher interface {
	// Name identifies the enricher, e.g. "nvd", "epss", "kev".
	Name() string

	// Enabled returns false when the enricher is disabled in config.
	// The orchestrator skips disabled enrichers entirely.
	Enabled() bool

	// Enrich takes a slice of CVE IDs and returns a map of CVE ID →
	// partial EnrichedCVE. Each enricher fills only its own fields —
	// the orchestrator merges results across enrichers.
	//
	// Enrich must not return a hard error for individual CVE failures;
	// it should skip failed CVEs and return what it has. A non-nil
	// error signals a systemic failure (e.g. network down).
	Enrich(ctx context.Context, cveIDs []string) (map[string]EnrichedCVE, error)
}
