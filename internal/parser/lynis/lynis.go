package lynis

import (
	"io"
	"strings"

	"github.com/lakshy-sharma/lyntel/internal/parser"
)

// LynisParser implements parser.Parser for lynis-report.dat files.
type LynisParser struct{}

// New returns a ready LynisParser.
func New() *LynisParser {
	return &LynisParser{}
}

func (p *LynisParser) Name() string { return "lynis" }

// Detect returns true if the file looks like a lynis-report.dat.
// We check for the lynis_version= key which is always present.
func (p *LynisParser) Detect(path string) bool {
	// TODO: open first 512 bytes and check for "lynis_version="
	_ = path
	return strings.HasSuffix(path, ".dat")
}

// Parse reads a lynis-report.dat from r and returns a ParseResult.
// Bad lines are skipped — parse errors are never fatal.
func (p *LynisParser) Parse(r io.Reader) (*parser.ParseResult, error) {
	meta, findings, err := readReport(r)
	if err != nil {
		return nil, err
	}
	return &parser.ParseResult{
		Metadata: meta,
		Findings: findings,
	}, nil
}
