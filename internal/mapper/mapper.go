package mapper

import (
	"github.com/lakshy-sharma/lyntel/internal/parser"
)

// MappedFinding extends a cleaned Finding with CVE IDs and search
// keywords from the local map. It is the input to the enricher.
type MappedFinding struct {
	parser.Finding

	// CVEIDs are the known CVEs associated with this test ID.
	// May be empty for tests not yet in the local map.
	CVEIDs []string

	// Keywords are NVD/EPSS search terms for this test ID.
	// Used by enrichers when CVEIDs is empty or dynamic_lookup is true.
	Keywords []string

	// SeverityHint is the worst-case severity from the local map,
	// used as a fallback when enrichment data is unavailable.
	SeverityHint string

	// InLocalMap is true if this TestID was found in testmap.json.
	InLocalMap bool
}

// Mapper resolves TestIDs to CVE IDs using the embedded local map.
type Mapper struct {
	store *testmapStore
}

// New loads the embedded testmap and returns a ready Mapper.
func New() (*Mapper, error) {
	store, err := loadTestmap()
	if err != nil {
		return nil, err
	}
	return &Mapper{store: store}, nil
}

// Map looks up each finding in the local testmap and returns
// MappedFindings. Findings not in the map are passed through with
// InLocalMap=false so enrichers can still attempt keyword searches.
func (m *Mapper) Map(findings []parser.Finding) []MappedFinding {
	result := make([]MappedFinding, 0, len(findings))

	for _, f := range findings {
		mf := MappedFinding{Finding: f}

		if entry, ok := m.store.lookup(f.TestID); ok {
			mf.CVEIDs = entry.CVEs
			mf.Keywords = entry.Keywords
			mf.SeverityHint = entry.SeverityHint
			mf.InLocalMap = true
		}

		result = append(result, mf)
	}

	return result
}
