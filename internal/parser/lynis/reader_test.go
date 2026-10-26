package lynis

import (
	"strings"
	"testing"

	"github.com/lakshy-sharma/lyntel/internal/parser"
)

const sampleDat = `hostname=testhost
os_fullname=Ubuntu 24.04 LTS
lynis_version=3.1.1
hardening_index=65
report_datetime_start=2026-10-24 09:15:00
warning[]=SSH-7408|AllowTcpForwarding enabled|check sshd_config|-|
warning[]=AUTH-9252|Sudoers misconfigured|NOPASSWD found|-|
suggestion[]=KRNL-6000|Review sysctl settings|-|-|
suggestion[]=SSH-7408|Consider disabling root login|-|-|
`

func TestReadReport(t *testing.T) {
	meta, findings, err := readReport(strings.NewReader(sampleDat))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// metadata
	if meta.Hostname != "testhost" {
		t.Errorf("Hostname=%q", meta.Hostname)
	}
	if meta.OS != "Ubuntu 24.04 LTS" {
		t.Errorf("OS=%q", meta.OS)
	}
	if meta.LynisVersion != "3.1.1" {
		t.Errorf("LynisVersion=%q", meta.LynisVersion)
	}
	if meta.HardeningIndex != 65 {
		t.Errorf("HardeningIndex=%d", meta.HardeningIndex)
	}
	if meta.ScanTimestamp.IsZero() {
		t.Error("ScanTimestamp not parsed")
	}

	// findings: 2 warnings + 2 suggestions = 4 total
	if len(findings) != 4 {
		t.Fatalf("len(findings)=%d, want 4", len(findings))
	}

	warnCount := 0
	suggCount := 0
	for _, f := range findings {
		switch f.Severity {
		case parser.SeverityWarning:
			warnCount++
		case parser.SeveritySuggestion:
			suggCount++
		}
	}
	if warnCount != 2 {
		t.Errorf("warnings=%d, want 2", warnCount)
	}
	if suggCount != 2 {
		t.Errorf("suggestions=%d, want 2", suggCount)
	}
}

func TestReadReport_EmptyInput(t *testing.T) {
	meta, findings, err := readReport(strings.NewReader(""))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
	_ = meta
}

func TestReadReport_SkipsMalformedLines(t *testing.T) {
	input := `hostname=valid
warning[]=BADID|description|detail|
warning[]=SSH-7408|valid warning|-|-|
this is not a key=value line at all
`
	_, findings, err := readReport(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Only SSH-7408 should survive; BADID is invalid
	if len(findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].TestID != "SSH-7408" {
		t.Errorf("unexpected TestID: %q", findings[0].TestID)
	}
}

func TestReadReport_BlankLinesSkipped(t *testing.T) {
	input := "\n\nwarning[]=SSH-7408|desc|-|-|\n\n"
	_, findings, err := readReport(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(findings))
	}
}

func TestReadReport_SourceIsLynis(t *testing.T) {
	input := "warning[]=SSH-7408|desc|-|-|\n"
	_, findings, err := readReport(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding")
	}
	if findings[0].Source != "lynis" {
		t.Errorf("Source=%q, want lynis", findings[0].Source)
	}
}
