package output

import (
	"fmt"
	"io"
	"os"

	"github.com/lakshy-sharma/lyntel/internal/parser"
	"github.com/lakshy-sharma/lyntel/internal/priority"
)

// Writer is the extension point for output formats.
type Writer interface {
	Write(meta parser.ReportMetadata, findings []priority.ScoredFinding) error
}

// NewWriter returns the right Writer for the given format string and
// optional file path (stdout if empty).
func NewWriter(format, outPath string) (Writer, error) {
	var dest io.Writer = os.Stdout
	if outPath != "" {
		f, err := os.Create(outPath)
		if err != nil {
			return nil, fmt.Errorf("cannot open output file: %w", err)
		}
		dest = f
		// Note: caller owns closing; for now acceptable for a CLI tool
	}

	switch format {
	case "table", "":
		return newTableWriter(dest), nil
	case "json":
		return newJSONWriter(dest), nil
	case "markdown":
		return newMarkdownWriter(dest), nil
	default:
		return nil, fmt.Errorf("unknown output format %q (want: table|json|markdown)", format)
	}
}
