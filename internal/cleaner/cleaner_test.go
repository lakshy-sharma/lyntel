package cleaner

import (
	"testing"

	"github.com/lakshy-sharma/lyntel/internal/parser"
)

func mkFinding(id string, sev parser.Severity) parser.Finding {
	return parser.Finding{TestID: id, Severity: sev}
}

func TestClean_Deduplication(t *testing.T) {
	c := New()
	in := []parser.Finding{
		mkFinding("SSH-7408", parser.SeverityWarning),
		mkFinding("SSH-7408", parser.SeverityWarning),
		mkFinding("AUTH-9252", parser.SeveritySuggestion),
	}
	out, err := c.Clean(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("len=%d, want 2", len(out))
	}
}

func TestClean_WarningBeatsSuggestion(t *testing.T) {
	c := New()
	// Suggestion first, then Warning for the same ID
	in := []parser.Finding{
		mkFinding("SSH-7408", parser.SeveritySuggestion),
		mkFinding("SSH-7408", parser.SeverityWarning),
	}
	out, err := c.Clean(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 {
		t.Fatalf("len=%d, want 1", len(out))
	}
	if out[0].Severity != parser.SeverityWarning {
		t.Errorf("Severity=%v, want Warning", out[0].Severity)
	}
}

func TestClean_WarningNotDowngradedToSuggestion(t *testing.T) {
	c := New()
	// Warning first, then Suggestion — Warning must survive
	in := []parser.Finding{
		mkFinding("SSH-7408", parser.SeverityWarning),
		mkFinding("SSH-7408", parser.SeveritySuggestion),
	}
	out, err := c.Clean(in)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Severity != parser.SeverityWarning {
		t.Errorf("Severity downgraded to %v", out[0].Severity)
	}
}

func TestClean_EmptyTestIDStripped(t *testing.T) {
	c := New()
	in := []parser.Finding{
		mkFinding("", parser.SeverityWarning),
		mkFinding("SSH-7408", parser.SeverityWarning),
	}
	out, err := c.Clean(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 {
		t.Fatalf("len=%d, want 1", len(out))
	}
	if out[0].TestID != "SSH-7408" {
		t.Errorf("unexpected TestID: %q", out[0].TestID)
	}
}

func TestClean_PreservesFirstOccurrenceDescription(t *testing.T) {
	c := New()
	in := []parser.Finding{
		{TestID: "SSH-7408", Severity: parser.SeverityWarning, Description: "first"},
		{TestID: "SSH-7408", Severity: parser.SeverityWarning, Description: "second"},
	}
	out, err := c.Clean(in)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Description != "first" {
		t.Errorf("Description=%q, want first", out[0].Description)
	}
}

func TestClean_OrderStable(t *testing.T) {
	c := New()
	in := []parser.Finding{
		mkFinding("KRNL-6000", parser.SeverityWarning),
		mkFinding("AUTH-9252", parser.SeverityWarning),
		mkFinding("SSH-7408", parser.SeverityWarning),
	}
	out, err := c.Clean(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"KRNL-6000", "AUTH-9252", "SSH-7408"}
	for i, id := range want {
		if out[i].TestID != id {
			t.Errorf("[%d] TestID=%q, want %q", i, out[i].TestID, id)
		}
	}
}

func TestClean_Empty(t *testing.T) {
	c := New()
	out, err := c.Clean(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Errorf("expected empty, got %d", len(out))
	}
}
