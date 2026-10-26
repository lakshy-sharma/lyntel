package lynis

import (
	"testing"
	"time"

	"github.com/lakshy-sharma/lyntel/internal/parser"
)

// ---------------------------------------------------------------------------
// testIDPattern
// ---------------------------------------------------------------------------

func TestTestIDPattern(t *testing.T) {
	valid := []string{
		"SSH-7408",
		"AUTH-9252",
		"KRNL-6000",
		"AB-123",
		"ABCDEF-99999",
		"DEB-0001",
	}
	invalid := []string{
		"",
		"ssh-7408",       // lowercase
		"A-123",          // prefix too short (1 char)
		"ABCDEFG-1234",   // prefix too long (7 chars)
		"SSH-12",         // suffix too short (2 digits)
		"SSH-123456",     // suffix too long (6 digits)
		"SSH_7408",       // underscore not hyphen
		"SSH-740A",       // non-digit suffix
		" SSH-7408",      // leading space
		"SSH-7408 ",      // trailing space
		"SSH-7408-extra", // extra segment
	}

	for _, id := range valid {
		if !testIDPattern.MatchString(id) {
			t.Errorf("expected valid: %q", id)
		}
	}
	for _, id := range invalid {
		if testIDPattern.MatchString(id) {
			t.Errorf("expected invalid: %q", id)
		}
	}
}

// ---------------------------------------------------------------------------
// parseFindingLine
// ---------------------------------------------------------------------------

func TestParseFindingLine(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		sev      parser.Severity
		wantOK   bool
		wantID   string
		wantDesc string
		wantDet  string
	}{
		{
			name:     "full warning line",
			line:     "warning[]=SSH-7408|Weak SSH configuration|Port 22 open|Harden sshd_config|",
			sev:      parser.SeverityWarning,
			wantOK:   true,
			wantID:   "SSH-7408",
			wantDesc: "Weak SSH configuration",
			wantDet:  "Port 22 open",
		},
		{
			name:     "suggestion with placeholder detail",
			line:     "suggestion[]=AUTH-9252|Review sudoers|-|-|",
			sev:      parser.SeveritySuggestion,
			wantOK:   true,
			wantID:   "AUTH-9252",
			wantDesc: "Review sudoers",
			wantDet:  "", // "-" cleaned to ""
		},
		{
			name:   "missing test id",
			line:   "warning[]=|description|detail|",
			sev:    parser.SeverityWarning,
			wantOK: false,
		},
		{
			name:   "invalid test id lowercase",
			line:   "warning[]=ssh-7408|description|detail|",
			sev:    parser.SeverityWarning,
			wantOK: false,
		},
		{
			name:   "no equals sign",
			line:   "warning[]SSH-7408|description|",
			sev:    parser.SeverityWarning,
			wantOK: false,
		},
		{
			name:     "only test id no pipes",
			line:     "suggestion[]=KRNL-6000",
			sev:      parser.SeveritySuggestion,
			wantOK:   true,
			wantID:   "KRNL-6000",
			wantDesc: "",
			wantDet:  "",
		},
		{
			name:     "whitespace around test id",
			line:     "warning[]=  SSH-7408  |desc|detail|",
			sev:      parser.SeverityWarning,
			wantOK:   true,
			wantID:   "SSH-7408",
			wantDesc: "desc",
			wantDet:  "detail",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, ok := parseFindingLine(tt.line, tt.sev)
			if ok != tt.wantOK {
				t.Fatalf("parseFindingLine ok=%v, want %v", ok, tt.wantOK)
			}
			if !tt.wantOK {
				return
			}
			if f.TestID != tt.wantID {
				t.Errorf("TestID=%q, want %q", f.TestID, tt.wantID)
			}
			if f.Description != tt.wantDesc {
				t.Errorf("Description=%q, want %q", f.Description, tt.wantDesc)
			}
			if f.Detail != tt.wantDet {
				t.Errorf("Detail=%q, want %q", f.Detail, tt.wantDet)
			}
			if f.Severity != tt.sev {
				t.Errorf("Severity=%v, want %v", f.Severity, tt.sev)
			}
			if f.Source != "lynis" {
				t.Errorf("Source=%q, want lynis", f.Source)
			}
			if f.RawLine != tt.line {
				t.Errorf("RawLine not preserved")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// parseMetaLine
// ---------------------------------------------------------------------------

func TestParseMetaLine(t *testing.T) {
	t.Run("hostname", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("hostname=myserver", &m)
		if m.Hostname != "myserver" {
			t.Errorf("got %q", m.Hostname)
		}
	})

	t.Run("os_fullname", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("os_fullname=Ubuntu 24.04 LTS", &m)
		if m.OS != "Ubuntu 24.04 LTS" {
			t.Errorf("got %q", m.OS)
		}
	})

	t.Run("lynis_version", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("lynis_version=3.1.1", &m)
		if m.LynisVersion != "3.1.1" {
			t.Errorf("got %q", m.LynisVersion)
		}
	})

	t.Run("hardening_index valid", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("hardening_index=72", &m)
		if m.HardeningIndex != 72 {
			t.Errorf("got %d", m.HardeningIndex)
		}
	})

	t.Run("hardening_index invalid", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("hardening_index=notanumber", &m)
		if m.HardeningIndex != 0 {
			t.Errorf("expected 0, got %d", m.HardeningIndex)
		}
	})

	t.Run("report_datetime_start", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("report_datetime_start=2026-10-24 09:15:00", &m)
		want := time.Date(2026, 10, 24, 9, 15, 0, 0, time.UTC)
		if !m.ScanTimestamp.Equal(want) {
			t.Errorf("got %v, want %v", m.ScanTimestamp, want)
		}
	})

	t.Run("unknown key is ignored", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("some_future_key=value", &m)
		// no panic, no mutation
		if m.Hostname != "" || m.OS != "" {
			t.Error("unexpected mutation from unknown key")
		}
	})

	t.Run("no equals sign is ignored", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("malformed", &m)
	})

	t.Run("empty value is ignored", func(t *testing.T) {
		var m parser.ReportMetadata
		parseMetaLine("hostname=", &m)
		if m.Hostname != "" {
			t.Errorf("expected empty, got %q", m.Hostname)
		}
	})
}

// ---------------------------------------------------------------------------
// cleanField
// ---------------------------------------------------------------------------

func TestCleanField(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"hello", "hello"},
		{" trimmed ", "trimmed"},
		{"-", ""},
		{" - ", ""},
		{"", ""},
		{"not-a-placeholder", "not-a-placeholder"},
	}
	for _, tt := range tests {
		got := cleanField(tt.in)
		if got != tt.want {
			t.Errorf("cleanField(%q)=%q, want %q", tt.in, got, tt.want)
		}
	}
}

// ---------------------------------------------------------------------------
// fieldOrEmpty
// ---------------------------------------------------------------------------

func TestFieldOrEmpty(t *testing.T) {
	parts := []string{"a", "b", "c"}
	if got := fieldOrEmpty(parts, 0); got != "a" {
		t.Errorf("got %q", got)
	}
	if got := fieldOrEmpty(parts, 2); got != "c" {
		t.Errorf("got %q", got)
	}
	if got := fieldOrEmpty(parts, 5); got != "" {
		t.Errorf("expected empty, got %q", got)
	}
}
