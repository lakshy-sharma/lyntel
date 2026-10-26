package table

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lakshy-sharma/lyntel/internal/enricher"
	"github.com/lakshy-sharma/lyntel/internal/mapper"
	"github.com/lakshy-sharma/lyntel/internal/parser"
	"github.com/lakshy-sharma/lyntel/internal/priority"
)

func makeFinding(testID, label string, score float64) priority.ScoredFinding {
	return priority.ScoredFinding{
		ScoredFinding: enricher.ScoredFinding{
			MappedFinding: mapper.MappedFinding{
				Finding: parser.Finding{
					TestID:   testID,
					Severity: parser.SeverityWarning,
				},
			},
			EnrichedCVEs: map[string]enricher.EnrichedCVE{},
		},
		PriorityScore: score,
		PriorityLabel: label,
	}
}

func TestWrite_ContainsTestID(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	findings := []priority.ScoredFinding{
		makeFinding("SSH-7408", "HIGH", 7.5),
	}

	if err := w.Write(parser.ReportMetadata{Hostname: "host"}, findings); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "SSH-7408") {
		t.Errorf("output does not contain TestID SSH-7408:\n%s", out)
	}
}

func TestWrite_ContainsPriorityLabel(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	findings := []priority.ScoredFinding{
		makeFinding("AUTH-9252", "CRITICAL", 9.5),
	}

	if err := w.Write(parser.ReportMetadata{}, findings); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	if !strings.Contains(buf.String(), "CRITICAL") {
		t.Error("output does not contain CRITICAL label")
	}
}

func TestWrite_ContainsHostname(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	meta := parser.ReportMetadata{Hostname: "myspecialhost"}
	if err := w.Write(meta, nil); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	if !strings.Contains(buf.String(), "myspecialhost") {
		t.Error("output does not contain hostname")
	}
}

func TestWrite_NoFindings(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	if err := w.Write(parser.ReportMetadata{}, nil); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	// Should not panic and should produce some output
	if buf.Len() == 0 {
		t.Error("expected non-empty output even with no findings")
	}
}

func TestWrite_FooterCounts(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	findings := []priority.ScoredFinding{
		makeFinding("A-001", "CRITICAL", 9.0),
		makeFinding("B-002", "CRITICAL", 8.5),
		makeFinding("C-003", "HIGH", 7.0),
		makeFinding("D-004", "MEDIUM", 5.0),
		makeFinding("E-005", "LOW", 2.0),
	}

	if err := w.Write(parser.ReportMetadata{}, findings); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "Total: 5") {
		t.Errorf("footer missing total count:\n%s", out)
	}
}

func TestWrite_CVSSDisplayed(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	f := priority.ScoredFinding{
		ScoredFinding: enricher.ScoredFinding{
			MappedFinding: mapper.MappedFinding{
				Finding: parser.Finding{TestID: "SSH-7408"},
				CVEIDs:  []string{"CVE-2023-38408"},
			},
			EnrichedCVEs: map[string]enricher.EnrichedCVE{
				"CVE-2023-38408": {
					CVEID: "CVE-2023-38408",
					CVSS:  &enricher.CVSSData{BaseScore: 9.8},
				},
			},
		},
		PriorityScore: 9.0,
		PriorityLabel: "CRITICAL",
	}

	if err := w.Write(parser.ReportMetadata{}, []priority.ScoredFinding{f}); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	if !strings.Contains(buf.String(), "9.8") {
		t.Errorf("CVSS score 9.8 not found in output:\n%s", buf.String())
	}
}

func TestWrite_KEVCheckmark(t *testing.T) {
	var buf bytes.Buffer
	w := New(&buf)

	f := priority.ScoredFinding{
		ScoredFinding: enricher.ScoredFinding{
			MappedFinding: mapper.MappedFinding{
				Finding: parser.Finding{TestID: "AUTH-9252"},
				CVEIDs:  []string{"CVE-2021-3156"},
			},
			EnrichedCVEs: map[string]enricher.EnrichedCVE{
				"CVE-2021-3156": {
					CVEID: "CVE-2021-3156",
					InKEV: true,
				},
			},
		},
		PriorityScore: 8.0,
		PriorityLabel: "CRITICAL",
	}

	if err := w.Write(parser.ReportMetadata{}, []priority.ScoredFinding{f}); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	if !strings.Contains(buf.String(), "✓") {
		t.Error("KEV checkmark ✓ not found in output")
	}
}
