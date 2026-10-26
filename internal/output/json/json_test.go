package json

import (
	"bytes"
	gojson "encoding/json"
	"testing"
	"time"

	"github.com/lakshy-sharma/lyntel/internal/enricher"
	"github.com/lakshy-sharma/lyntel/internal/mapper"
	"github.com/lakshy-sharma/lyntel/internal/parser"
	"github.com/lakshy-sharma/lyntel/internal/priority"
)

func makeScoredFinding(testID string, score float64, label string) priority.ScoredFinding {
	return priority.ScoredFinding{
		ScoredFinding: enricher.ScoredFinding{
			MappedFinding: mapper.MappedFinding{
				Finding: parser.Finding{
					TestID:      testID,
					Severity:    parser.SeverityWarning,
					Description: "test description",
				},
				CVEIDs: []string{"CVE-2023-00001"},
			},
			EnrichedCVEs: map[string]enricher.EnrichedCVE{
				"CVE-2023-00001": {
					CVEID:       "CVE-2023-00001",
					Description: "A test CVE",
					CVSS:        &enricher.CVSSData{BaseScore: 7.8, BaseSeverity: "HIGH"},
					EPSS:        &enricher.EPSSData{Score: 0.5, Percentile: 0.9},
					InKEV:       true,
					References:  []string{"https://example.com"},
				},
			},
		},
		PriorityScore: score,
		PriorityLabel: label,
	}
}

func TestWrite_ValidJSON(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	meta := parser.ReportMetadata{
		Hostname:       "testhost",
		OS:             "Ubuntu 24.04",
		LynisVersion:   "3.1.1",
		HardeningIndex: 72,
		ScanTimestamp:  time.Date(2026, 10, 24, 9, 15, 0, 0, time.UTC),
	}

	findings := []priority.ScoredFinding{
		makeScoredFinding("SSH-7408", 8.5, "CRITICAL"),
	}

	if err := w.Write(meta, findings); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	var result map[string]interface{}
	if err := gojson.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
}

func TestWrite_MetaFields(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	meta := parser.ReportMetadata{
		Hostname:       "myserver",
		OS:             "Debian 12",
		LynisVersion:   "3.0.9",
		HardeningIndex: 55,
		ScanTimestamp:  time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}

	if err := w.Write(meta, nil); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	var result struct {
		Meta struct {
			Hostname       string `json:"hostname"`
			OS             string `json:"os"`
			LynisVersion   string `json:"lynis_version"`
			HardeningIndex int    `json:"hardening_index"`
			ScanTimestamp  string `json:"scan_timestamp"`
		} `json:"meta"`
	}
	if err := gojson.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if result.Meta.Hostname != "myserver" {
		t.Errorf("Hostname=%q", result.Meta.Hostname)
	}
	if result.Meta.HardeningIndex != 55 {
		t.Errorf("HardeningIndex=%d", result.Meta.HardeningIndex)
	}
	if result.Meta.ScanTimestamp == "" {
		t.Error("ScanTimestamp should be present")
	}
}

func TestWrite_FindingFields(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	findings := []priority.ScoredFinding{
		makeScoredFinding("SSH-7408", 9.0, "CRITICAL"),
	}

	if err := w.Write(parser.ReportMetadata{}, findings); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	var result struct {
		Findings []struct {
			TestID        string  `json:"test_id"`
			PriorityScore float64 `json:"priority_score"`
			PriorityLabel string  `json:"priority_label"`
			CVEs          []struct {
				ID        string  `json:"id"`
				CVSSScore float64 `json:"cvss_base_score"`
				EPSSScore float64 `json:"epss_score"`
				InKEV     bool    `json:"in_kev"`
			} `json:"cves"`
		} `json:"findings"`
	}

	if err := gojson.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if len(result.Findings) != 1 {
		t.Fatalf("findings len=%d", len(result.Findings))
	}

	f := result.Findings[0]
	if f.TestID != "SSH-7408" {
		t.Errorf("TestID=%q", f.TestID)
	}
	if f.PriorityLabel != "CRITICAL" {
		t.Errorf("PriorityLabel=%q", f.PriorityLabel)
	}
	if len(f.CVEs) != 1 {
		t.Fatalf("cves len=%d", len(f.CVEs))
	}
	if f.CVEs[0].CVSSScore != 7.8 {
		t.Errorf("CVSSScore=%.1f", f.CVEs[0].CVSSScore)
	}
	if !f.CVEs[0].InKEV {
		t.Error("InKEV should be true")
	}
}

func TestWrite_ZeroTimestampOmitted(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	meta := parser.ReportMetadata{Hostname: "host"} // zero ScanTimestamp

	if err := w.Write(meta, nil); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	var result struct {
		Meta map[string]interface{} `json:"meta"`
	}
	if err := gojson.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if _, present := result.Meta["scan_timestamp"]; present {
		t.Error("scan_timestamp should be omitted when zero")
	}
}

func TestWrite_EmptyFindings(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)
	if err := w.Write(parser.ReportMetadata{}, []priority.ScoredFinding{}); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if !gojson.Valid(buf.Bytes()) {
		t.Error("output is not valid JSON")
	}
}
