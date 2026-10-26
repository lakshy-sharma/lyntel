package cleaner

import (
	"github.com/lakshy-sharma/lyntel/internal/parser"
)

// Cleaner normalises raw parser output before it reaches the orchestrator.
// Responsibilities:
//   - Deduplicate findings by TestID (Lynis emits SSH-7408 multiple times
//     for different settings; we want one enrichment call, not many)
//   - Merge severity: if the same TestID appears as both WARNING and
//     SUGGESTION, the WARNING wins
//   - Strip any findings with empty or invalid TestIDs (defensive)
//
// The Cleaner knows nothing about CVEs, enrichment, or output format.
// The orchestrator receives clean, deduplicated input and trusts it.
type Cleaner struct{}

// New returns a Cleaner.
func New() *Cleaner {
	return &Cleaner{}
}

// Clean deduplicates and normalises findings.
// The order of the returned slice is stable: first occurrence of each
// TestID wins for Description/Detail; severity is merged as above.
func (c *Cleaner) Clean(findings []parser.Finding) ([]parser.Finding, error) {
	seen := make(map[string]int) // TestID → index in result
	var result []parser.Finding

	for _, f := range findings {
		if f.TestID == "" {
			continue
		}

		if idx, exists := seen[f.TestID]; exists {
			// Merge: WARNING beats SUGGESTION
			if f.Severity == parser.SeverityWarning &&
				result[idx].Severity != parser.SeverityWarning {
				result[idx].Severity = parser.SeverityWarning
			}
			continue
		}

		seen[f.TestID] = len(result)
		result = append(result, f)
	}

	return result, nil
}
