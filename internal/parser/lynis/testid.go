package lynis

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lakshy-sharma/lyntel/internal/parser"
)

// testIDPattern matches Lynis test IDs: 2-6 uppercase letters, hyphen,
// 3-5 digits. e.g. SSH-7408, AUTH-9252, KRNL-6000.
var testIDPattern = regexp.MustCompile(`^[A-Z]{2,6}-[0-9]{3,5}$`)

// parseFindingLine parses a single warning[]= or suggestion[]= line.
//
// Format: PREFIX=TEST-ID|description|detail|solution|
// Fields after TEST-ID are optional and may be empty or "-".
//
// Returns (finding, true) on success, (zero, false) if the line is
// malformed or the test ID fails validation.
func parseFindingLine(line string, sev parser.Severity) (parser.Finding, bool) {
	// Strip the key prefix (everything up to and including the first "=")
	eq := strings.IndexByte(line, '=')
	if eq < 0 {
		return parser.Finding{}, false
	}
	raw := line[eq+1:]

	parts := strings.Split(raw, "|")
	if len(parts) < 1 || parts[0] == "" {
		return parser.Finding{}, false
	}

	testID := strings.TrimSpace(parts[0])
	if !testIDPattern.MatchString(testID) {
		return parser.Finding{}, false
	}

	desc := fieldOrEmpty(parts, 1)
	detail := fieldOrEmpty(parts, 2)

	return parser.Finding{
		TestID:      testID,
		Severity:    sev,
		Description: cleanField(desc),
		Detail:      cleanField(detail),
		Source:      "lynis",
		RawLine:     line,
	}, true
}

// parseMetaLine extracts known metadata key=value pairs into meta.
// Unknown keys are silently ignored — forward-compatible by design.
func parseMetaLine(line string, meta *parser.ReportMetadata) {
	key, val, ok := strings.Cut(line, "=")
	if !ok || val == "" {
		return
	}

	switch key {
	case "hostname":
		meta.Hostname = val
	case "os_fullname":
		meta.OS = val
	case "lynis_version":
		meta.LynisVersion = val
	case "hardening_index":
		if n, err := strconv.Atoi(val); err == nil {
			meta.HardeningIndex = n
		}
	case "report_datetime_start":
		// Lynis uses: 2026-10-24 09:15:00
		if t, err := time.Parse("2006-01-02 15:04:05", val); err == nil {
			meta.ScanTimestamp = t
		}
	}
}

// fieldOrEmpty returns parts[i] if i is in bounds, otherwise "".
func fieldOrEmpty(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return ""
}

// cleanField trims whitespace and replaces the Lynis placeholder "-"
// with an empty string so downstream code doesn't have to.
func cleanField(s string) string {
	s = strings.TrimSpace(s)
	if s == "-" {
		return ""
	}
	return s
}
