package mapper

import (
	"testing"

	"github.com/lakshy-sharma/lyntel/internal/parser"
)

func TestNew(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if m == nil {
		t.Fatal("New() returned nil")
	}
}

func TestMap_KnownTestID(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}

	findings := []parser.Finding{
		{TestID: "SSH-7408", Severity: parser.SeverityWarning},
	}

	mapped := m.Map(findings)
	if len(mapped) != 1 {
		t.Fatalf("len=%d, want 1", len(mapped))
	}

	mf := mapped[0]
	if !mf.InLocalMap {
		t.Error("InLocalMap=false, want true")
	}
	if len(mf.CVEIDs) == 0 {
		t.Error("expected CVEIDs for SSH-7408")
	}
	if len(mf.Keywords) == 0 {
		t.Error("expected Keywords for SSH-7408")
	}
	if mf.SeverityHint == "" {
		t.Error("expected SeverityHint for SSH-7408")
	}
}

func TestMap_UnknownTestID(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}

	findings := []parser.Finding{
		{TestID: "UNKN-9999", Severity: parser.SeverityWarning, Description: "unknown test"},
	}

	mapped := m.Map(findings)
	if len(mapped) != 1 {
		t.Fatalf("len=%d, want 1", len(mapped))
	}

	mf := mapped[0]
	if mf.InLocalMap {
		t.Error("InLocalMap=true for unknown ID, want false")
	}
	if len(mf.CVEIDs) != 0 {
		t.Errorf("expected no CVEIDs, got %v", mf.CVEIDs)
	}
	// Original finding fields must be preserved
	if mf.TestID != "UNKN-9999" {
		t.Errorf("TestID=%q, want UNKN-9999", mf.TestID)
	}
	if mf.Description != "unknown test" {
		t.Errorf("Description=%q, want 'unknown test'", mf.Description)
	}
}

func TestMap_PreservesOriginalFields(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}

	f := parser.Finding{
		TestID:      "AUTH-9252",
		Severity:    parser.SeverityWarning,
		Description: "original desc",
		Detail:      "original detail",
		Source:      "lynis",
	}
	mapped := m.Map([]parser.Finding{f})

	mf := mapped[0]
	if mf.TestID != f.TestID {
		t.Errorf("TestID=%q", mf.TestID)
	}
	if mf.Severity != f.Severity {
		t.Errorf("Severity=%v", mf.Severity)
	}
	if mf.Description != f.Description {
		t.Errorf("Description=%q", mf.Description)
	}
}

func TestMap_MultipleFindings(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}

	findings := []parser.Finding{
		{TestID: "SSH-7408"},
		{TestID: "AUTH-9252"},
		{TestID: "UNKN-0001"},
		{TestID: "KRNL-6000"},
	}

	mapped := m.Map(findings)
	if len(mapped) != 4 {
		t.Fatalf("len=%d, want 4", len(mapped))
	}

	inMap := 0
	for _, mf := range mapped {
		if mf.InLocalMap {
			inMap++
		}
	}
	if inMap != 3 {
		t.Errorf("inMap=%d, want 3 (SSH-7408, AUTH-9252, KRNL-6000)", inMap)
	}
}

func TestMap_Empty(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}

	mapped := m.Map(nil)
	if len(mapped) != 0 {
		t.Errorf("expected empty, got %d", len(mapped))
	}
}

func TestMap_OrderPreserved(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}

	ids := []string{"KRNL-6000", "SSH-7408", "AUTH-9252"}
	findings := make([]parser.Finding, len(ids))
	for i, id := range ids {
		findings[i] = parser.Finding{TestID: id}
	}

	mapped := m.Map(findings)
	for i, id := range ids {
		if mapped[i].TestID != id {
			t.Errorf("[%d] TestID=%q, want %q", i, mapped[i].TestID, id)
		}
	}
}
