package mapper

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed db/testmap.json
var embeddedTestmap []byte

// testmapEntry mirrors the JSON schema in db/testmap.json.
type testmapEntry struct {
	Title         string   `json:"title"`
	Description   string   `json:"description"`
	Keywords      []string `json:"keywords"`
	CVEs          []string `json:"cves"`
	References    []string `json:"references"`
	SeverityHint  string   `json:"severity_hint"`
	DynamicLookup bool     `json:"dynamic_lookup"`
}

type testmapFile struct {
	Meta  map[string]interface{}  `json:"_meta"`
	Tests map[string]testmapEntry `json:"tests"`
}

type testmapStore struct {
	entries map[string]testmapEntry
}

func (s *testmapStore) lookup(testID string) (testmapEntry, bool) {
	e, ok := s.entries[testID]
	return e, ok
}

func loadTestmap() (*testmapStore, error) {
	var tf testmapFile
	if err := json.Unmarshal(embeddedTestmap, &tf); err != nil {
		return nil, fmt.Errorf("failed to parse embedded testmap: %w", err)
	}
	return &testmapStore{entries: tf.Tests}, nil
}
