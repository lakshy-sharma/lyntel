package parser

import (
	"errors"
	"io"
	"time"
)

// ErrUnsupportedFormat is returned when no registered parser can handle
// a given file. Exported so callers can check with errors.Is().
var ErrUnsupportedFormat = errors.New("unsupported report format")

// Severity represents how the source tool classified a finding.
// We distinguish Warning from Suggestion because Lynis (and other tools)
// treat them differently: warnings are confirmed issues, suggestions are
// hardening advice.
type Severity string

const (
	SeverityWarning    Severity = "WARNING"
	SeverityInfo       Severity = "INFO" // alias for suggestion/low
	SeveritySuggestion Severity = "SUGGESTION"
)

// Finding is the normalised output of any parser.
// Downstream packages (cleaner, mapper, enricher) work with this type
// only — they never see tool-specific formats.
type Finding struct {
	// TestID is the tool-specific identifier, e.g. "SSH-7408".
	TestID string

	// Severity as reported by the source tool.
	Severity Severity

	// Description is the short human-readable text from the tool.
	Description string

	// Detail holds any additional context the tool provided.
	Detail string

	// Source identifies which tool produced this finding, e.g. "lynis".
	Source string

	// RawLine is the unmodified source line, kept for debugging and
	// auditability. Never used in business logic.
	RawLine string
}

// ReportMetadata holds host-level context captured from the report.
// Included in JSON output so every report is self-describing.
type ReportMetadata struct {
	Hostname       string
	OS             string
	LynisVersion   string
	HardeningIndex int
	ScanTimestamp  time.Time
}

// ParseResult is the complete output of a parser run.
type ParseResult struct {
	Metadata ReportMetadata
	Findings []Finding
}

// Parser is the extension point for adding new tool support.
// Each tool gets its own package under internal/parser/<toolname>/
// and implements this interface.
type Parser interface {
	// Name returns the tool identifier, e.g. "lynis".
	Name() string

	// Detect returns true if this parser believes it can handle the
	// file at the given path. Used by the registry for auto-detection.
	Detect(path string) bool

	// Parse reads from r and returns a ParseResult.
	// It must not return an error for individual bad lines — it should
	// log them and continue, returning whatever it successfully parsed.
	Parse(r io.Reader) (*ParseResult, error)
}

// Registry holds registered parsers and selects the right one.
type Registry struct {
	parsers []Parser
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// Register adds a parser to the registry.
func (r *Registry) Register(p Parser) {
	r.parsers = append(r.parsers, p)
}

// Detect returns the first parser that claims it can handle path.
// Returns ErrUnsupportedFormat if none match.
func (r *Registry) Detect(path string) (Parser, error) {
	for _, p := range r.parsers {
		if p.Detect(path) {
			return p, nil
		}
	}
	return nil, ErrUnsupportedFormat
}
